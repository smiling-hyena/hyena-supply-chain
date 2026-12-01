"""Tell a Discord channel when a report needs a person.

The dashboard shows every report the moment it is written, but only to someone who is
looking. In a 24-hour run nobody is, so the reports that need review have to come to the
reviewers. This is that, and deliberately nothing more:

* **A malicious verdict is sent on the pass that sees it.** A suspicious verdict is
  collected into a digest instead. A live stream produces many suspicious reports,
  and a channel that pings for each one is a channel people mute.
* **Names, verdicts and times only.** Ecosystem, package, version, the final label with
  its probability, the rules that decided it, when the registry published the version,
  when it was collected and when the verdict was written, and a link to the report. The
  times are there because the goal is detection within a day of publication, and the
  gap is the number that says whether that happened. No evidence excerpt and no model
  rationale: those quote attack code, and a chat server is not where that should be
  copied.
* **How many people would be hit.** A weekly download count is asked of the registry's
  own statistics service when a message is built, because "malicious" reads differently
  for a package nobody installs and for one a thousand builds pull every week. It is the
  only outbound call this role makes; it carries no package bytes, and a failure or a
  slow answer leaves the line out rather than delaying the message. The services rate
  limit, so questions are spaced, bounded per pass, and stopped for a while when one
  refuses -- a missing count is never worth a stream of refusals. PyPI's service is the
  strict one and gets a single question per pass, so its counts fill in over minutes
  rather than all at once.
* **Package text is hostile.** A package name is chosen by whoever published it. It is
  put in a code span, stripped of the characters that could break out of one, and the
  message forbids every mention, so a package named ``@everyone`` pings nobody.
* **Separate from the analysis.** This runs as its own role on its own cadence and only
  reads the report tree. A slow or unreachable Discord delays a message, never a
  verdict.
* **At least once, never a backlog flood.** A report is recorded as sent only after
  Discord accepted the message. The first pass on a tree that already holds reports
  records them without sending, so turning notifications on in the middle of a run does
  not replay it.

The webhook URL is a credential -- anyone holding it can post to the channel -- so it is
read from a file, never put on a command line, and never logged.
"""

from __future__ import annotations

import json
import logging
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from typing import Any

LOGGER = logging.getLogger("hyena.worker.notify")

IMMEDIATE_LABELS = frozenset({"malicious"})
DIGEST_LABELS = frozenset({"suspicious"})

# Discord refuses message content over 2,000 characters. Kept under it with room for the
# header line a chunk carries.
MAX_MESSAGE_CHARS = 1_900
# A digest names this many packages and counts the rest.
MAX_DIGEST_NAMES = 20
# More malicious reports than this in one pass is a backlog, not a detection stream: the
# notifier was off while a batch ran, or the analysis caught up after a stall. A
# notifier turned back on after a backlog would send one alert per package. Past this, one summary
# is sent instead.
MAX_IMMEDIATE_PER_PASS = 10
# A package name or version longer than this is cut; nothing a person reads needs more.
MAX_FIELD_CHARS = 120
# Times are shown in Korean time. A fixed offset rather than a zone database: Korea has
# no daylight saving, and the pod image carries no tzdata to look a zone up in.
KST = timezone(timedelta(hours=9), "KST")
LABEL_NAMES = {"malicious": "Malicious", "suspicious": "suspicious"}
WEBHOOK_PREFIXES = ("https://discord.com/api/webhooks/", "https://discordapp.com/api/webhooks/")
# Discord's edge rejects urllib's default agent.
USER_AGENT = "hyena-notify/1.0"
# Where a week's downloads are counted. Both are the registries' own statistics services
# and take a package name only -- no version, nothing about this deployment.
DOWNLOAD_ENDPOINTS = {
    "npm": "https://api.npmjs.org/downloads/point/last-week/{name}",
    "pypi": "https://pypistats.org/api/packages/{name}/recent",
}
# The count changes daily at most, and a digest asks for many packages at once.
DOWNLOADS_CACHE_SECONDS = 6 * 3600.0
# "This service has no count for that name" is worth remembering for less long. The
# packages this pipeline sees are new, and a service that has no figure for a package
# published an hour ago usually has one the next day.
DOWNLOADS_UNKNOWN_CACHE_SECONDS = 2 * 3600.0
DOWNLOADS_TIMEOUT_SECONDS = 5.0
# Old entries are dropped so the state file cannot grow with every package ever seen.
MAX_DOWNLOADS_CACHE = 500
# What the statistics services put up with: api.npmjs.org takes questions asked back
# to back, while pypistats.org refuses requests asked a few seconds apart. It sends no
# Retry-After and no rate-limit headers, so the pace is the measurement.
DOWNLOADS_SPACING_SECONDS = {"pypi": 30.0, "npm": 0.2}
MAX_DOWNLOADS_PER_PASS = 12
# Per ecosystem, so one slow service cannot hold up a pass. PyPI gets one question per
# pass: passes are a minute apart, which is the gap that service wants anyway, and the
# alternative -- sleeping 30 seconds inside the pass -- delays a malicious verdict by
# as long as it waits. A count is worth less than the message being on time.
MAX_DOWNLOADS_PER_PASS_BY_ECOSYSTEM = {"pypi": 1}
# A service that says "stop" is left alone for a while; a digest that asked too fast
# must not spend the next passes collecting refusals.
DOWNLOADS_COOLDOWN_SECONDS = 900.0


class NotifyError(RuntimeError):
    """A message was not delivered. The reports it carried stay unsent."""


@dataclass(frozen=True, slots=True)
class NotifyConfig:
    reports_root: Path
    state_path: Path
    webhook_file: Path
    # The dashboard's public address. Without it the message carries no link.
    dashboard_url: str | None = None
    digest_every_seconds: float = 3600.0
    # Ask the registry how many times the package was downloaded last week.
    downloads: bool = True

    def __post_init__(self) -> None:
        if self.digest_every_seconds <= 0:
            raise ValueError("digest interval must be positive")
        if self.dashboard_url is not None and not self.dashboard_url.startswith("https://"):
            raise ValueError("dashboard URL must be https")


@dataclass(slots=True)
class NotifyState:
    # Report file name -> [size, mtime_ns] at the time it was handled.
    seen: dict[str, list[int]] = field(default_factory=dict)
    # "<ecosystem>:<name>" -> [weekly downloads or -1 when unknown, asked at (epoch)].
    downloads: dict[str, list[float]] = field(default_factory=dict)
    # Ecosystem -> the moment its statistics service may be asked again.
    download_cooldowns: dict[str, float] = field(default_factory=dict)
    # Suspicious reports waiting for the next digest, oldest first.
    pending_digest: list[dict[str, Any]] = field(default_factory=list)
    last_digest_at: float | None = None
    initialised: bool = False


@dataclass(frozen=True, slots=True)
class NotifyResult:
    sent_immediate: int
    queued_for_digest: int
    digest_sent: int
    baseline: int


def read_webhook(path: Path) -> str:
    url = path.read_text(encoding="utf-8").strip()
    if not url.startswith(WEBHOOK_PREFIXES):
        # The message does not echo the value: a mistyped URL is still a credential.
        raise ValueError(f"{path} does not hold a Discord webhook URL")
    return url


def load_state(path: Path) -> NotifyState:
    if not path.exists():
        return NotifyState()
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        # Unreadable state is treated as a fresh start, which records the tree without
        # sending: a lost state file costs missed messages, never a replayed backlog.
        LOGGER.warning("notify state at %s is unreadable; starting from the current tree", path)
        return NotifyState()
    if not isinstance(raw, dict):
        return NotifyState()
    seen = raw.get("seen")
    pending = raw.get("pending_digest")
    last = raw.get("last_digest_at")
    return NotifyState(
        seen={str(k): list(v) for k, v in seen.items() if isinstance(v, list)}
        if isinstance(seen, dict)
        else {},
        pending_digest=[item for item in pending if isinstance(item, dict)]
        if isinstance(pending, list)
        else [],
        last_digest_at=float(last) if isinstance(last, (int, float)) else None,
        downloads={
            str(k): [float(v[0]), float(v[1])]
            for k, v in (raw.get("downloads") or {}).items()
            if isinstance(v, list) and len(v) == 2
        }
        if isinstance(raw.get("downloads"), dict)
        else {},
        download_cooldowns={
            str(k): float(v)
            for k, v in (raw.get("download_cooldowns") or {}).items()
            if isinstance(v, (int, float))
        }
        if isinstance(raw.get("download_cooldowns"), dict)
        else {},
        initialised=bool(raw.get("initialised")),
    )


def save_state(path: Path, state: NotifyState) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    scratch = path.with_suffix(path.suffix + ".tmp")
    scratch.write_text(
        json.dumps(
            {
                "seen": state.seen,
                "pending_digest": state.pending_digest,
                "last_digest_at": state.last_digest_at,
                "downloads": state.downloads,
                "download_cooldowns": state.download_cooldowns,
                "initialised": state.initialised,
            },
            sort_keys=True,
        ),
        encoding="utf-8",
    )
    scratch.replace(path)


def _fingerprint(path: Path) -> list[int]:
    stat = path.stat()
    return [stat.st_size, stat.st_mtime_ns]


@dataclass(frozen=True, slots=True)
class Downloads:
    """What a statistics service said.

    ``count`` is None when the service answered but has no count for the package --
    that answer is worth remembering. ``slow_down`` means it refused because we asked
    too fast or it is unwell; nothing was learned about the package, and the ecosystem
    is left alone for a while.
    """

    count: int | None = None
    slow_down: bool = False


def registry_name(ecosystem: str, name: str) -> str:
    """The name as that registry's statistics service spells it.

    PyPI treats "Fink_Client" and "fink-client" as the same project (PEP 503), and the
    statistics service only knows the normalised form.
    """

    if ecosystem != "pypi":
        return name
    return re.sub(r"[-_.]+", "-", name).lower()


def fetch_downloads(
    ecosystem: str,
    name: str,
    *,
    opener: Any = urllib.request.urlopen,
) -> Downloads:
    """Last week's downloads from the registry's statistics service."""

    template = DOWNLOAD_ENDPOINTS.get(ecosystem)
    if not template or not name:
        return Downloads()
    url = template.format(name=urllib.parse.quote(registry_name(ecosystem, name), safe="@/"))
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with opener(request, timeout=DOWNLOADS_TIMEOUT_SECONDS) as response:
            payload = json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as error:
        # 404 is an answer: this service has no count for that name. 429 and the 5xx
        # family are the service telling us to stop asking.
        LOGGER.info("weekly downloads for %s: HTTP %d", ecosystem, error.code)
        return Downloads(slow_down=error.code == 429 or error.code >= 500)
    except (urllib.error.URLError, OSError, ValueError, TimeoutError) as error:
        # A timeout or a broken connection says nothing about the package either.
        LOGGER.info("weekly downloads not available for %s: %s", ecosystem, type(error).__name__)
        return Downloads(slow_down=True)
    if not isinstance(payload, dict):
        return Downloads()
    if ecosystem == "npm":
        count = payload.get("downloads")
    else:
        data = payload.get("data")
        count = data.get("last_week") if isinstance(data, dict) else None
    if isinstance(count, bool) or not isinstance(count, (int, float)):
        return Downloads()
    return Downloads(count=int(count) if count >= 0 else None)


def downloads_for(
    state: NotifyState,
    items: Iterable[dict[str, Any]],
    *,
    now: float,
    fetch: Callable[[str, str], Downloads] = fetch_downloads,
    pause: Callable[[float], None] = time.sleep,
) -> None:
    """Fill each item's ``downloads`` from the cache, asking the service when stale.

    A pass asks a bounded number of questions, spaces them, and stops asking an
    ecosystem that refused. What it could not ask keeps its line out of this message
    and is asked again in a later pass.
    """

    asked = 0
    asked_per_ecosystem: dict[str, int] = {}
    for item in items:
        ecosystem, name = str(item.get("ecosystem") or ""), str(item.get("name") or "")
        key = f"{ecosystem}:{name}"
        cached = state.downloads.get(key)
        if cached is None:
            stale = True
        else:
            keep = DOWNLOADS_CACHE_SECONDS if cached[0] >= 0 else DOWNLOADS_UNKNOWN_CACHE_SECONDS
            stale = now - cached[1] > keep
        here = asked_per_ecosystem.get(ecosystem, 0)
        room = MAX_DOWNLOADS_PER_PASS_BY_ECOSYSTEM.get(ecosystem, MAX_DOWNLOADS_PER_PASS)
        if (
            stale
            and asked < MAX_DOWNLOADS_PER_PASS
            and here < room
            and now >= state.download_cooldowns.get(ecosystem, 0.0)
        ):
            spacing = DOWNLOADS_SPACING_SECONDS.get(ecosystem, 1.0)
            if here and spacing > 0:
                pause(spacing)
            asked_per_ecosystem[ecosystem] = here + 1
            asked += 1
            answer = fetch(ecosystem, name)
            if answer.slow_down:
                state.download_cooldowns[ecosystem] = now + DOWNLOADS_COOLDOWN_SECONDS
            else:
                state.downloads[key] = [
                    -1.0 if answer.count is None else float(answer.count),
                    now,
                ]
        value = state.downloads.get(key, [-1.0, now])[0]
        item["downloads"] = None if value < 0 else int(value)
    if len(state.downloads) > MAX_DOWNLOADS_CACHE:
        for key, _ in sorted(state.downloads.items(), key=lambda pair: pair[1][1])[
            : len(state.downloads) - MAX_DOWNLOADS_CACHE
        ]:
            state.downloads.pop(key, None)


def downloads_text(value: object) -> str | None:
    """`12,345/week`, or None when the service did not answer."""

    if not isinstance(value, int) or isinstance(value, bool) or value < 0:
        return None
    return f"{value:,}/week"


def clean(value: object, *, limit: int = MAX_FIELD_CHARS) -> str:
    """Package-supplied text made safe to put inside a Discord code span."""

    text = "" if value is None else str(value)
    # Backticks would close the span; newlines and control characters would start a new
    # line of markdown outside it.
    text = "".join(" " if ch == "`" or ord(ch) < 32 or ord(ch) == 127 else ch for ch in text)
    text = text.strip() or "?"
    return text if len(text) <= limit else text[: limit - 1] + "…"


def summarise(report: dict[str, Any], name: str) -> dict[str, Any] | None:
    """The fields a message carries, or None for a file that is not a report."""

    artifact = report.get("artifact")
    final = report.get("final_verdict")
    if not isinstance(artifact, dict) or not isinstance(final, dict):
        return None
    found = artifact.get("package")
    package: dict[str, Any] = found if isinstance(found, dict) else {}
    rules = [
        str(record.get("rule_id"))
        for record in report.get("adjudication_records") or []
        if isinstance(record, dict) and record.get("applied") and record.get("rule_id")
    ]
    raw = report.get("raw_llm_verdict")
    reference = artifact.get("artifact_reference")
    collected = artifact.get("collected_at") or (
        reference.get("collected_at") if isinstance(reference, dict) else None
    )
    return {
        "file": name,
        "report_id": str(report.get("report_id") or name.removesuffix(".json")),
        "ecosystem": clean(package.get("ecosystem"), limit=16),
        "name": clean(package.get("name")),
        "version": clean(package.get("version"), limit=40),
        "label": str(final.get("label") or ""),
        "raw_label": str(raw.get("label") or "") if isinstance(raw, dict) else "",
        "rules": rules[:4],
        # Kept as ISO strings: the digest queue is JSON on disk.
        "published_at": _iso(artifact.get("published_at")),
        "collected_at": _iso(collected),
        "completed_at": _iso(report.get("created_at")),
        "probability": _number(final.get("probability_score")),
        # The adjudicated risk, shown as 0-100, so a reviewer can
        # tell at a glance which alert to look at first.
        "risk": _number(final.get("risk_score")),
        "processing_seconds": _number(report.get("total_processing_seconds")),
    }


def _number(value: object) -> float | None:
    if isinstance(value, bool) or not isinstance(value, int | float):
        return None
    return float(value)


def _iso(value: object) -> str | None:
    moment = parse_time(value)
    return moment.isoformat() if moment else None


def parse_time(value: object) -> datetime | None:
    """A report timestamp, or None. A value without a zone is not guessed at."""

    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo is not None else None


def kst(moment: datetime) -> str:
    return moment.astimezone(KST).strftime("%Y-%m-%d %H:%M:%S KST")


def duration(seconds: float) -> str:
    """A time gap as a person reads it: 34 s, 2 min 9 s, 1 h 5 min, 2 d 3 h."""

    total = max(0, round(seconds))
    days, rest = divmod(total, 86_400)
    hours, rest = divmod(rest, 3_600)
    minutes, secs = divmod(rest, 60)
    if days:
        return f"{days}d {hours}h" if hours else f"{days}d"
    if hours:
        return f"{hours}h {minutes}m" if minutes else f"{hours}h"
    if minutes:
        return f"{minutes}m {secs}s" if secs else f"{minutes}m"
    return f"{secs}s"


def _since(later: datetime | None, earlier: datetime | None) -> str | None:
    if later is None or earlier is None:
        return None
    return duration((later - earlier).total_seconds())


def _link(config: NotifyConfig, report_id: str) -> str | None:
    if not config.dashboard_url:
        return None
    return f"{config.dashboard_url.rstrip('/')}/#/report/{report_id}"


def immediate_block(config: NotifyConfig, item: dict[str, Any]) -> str:
    """One malicious report as a few lines: grade, the three times, the rules, the link."""

    label = str(item.get("label") or "")
    title = LABEL_NAMES.get(label) or clean(label, limit=24)
    published = parse_time(item.get("published_at"))
    collected = parse_time(item.get("collected_at"))
    completed = parse_time(item.get("completed_at"))

    risk = item.get("risk")
    score = f" · risk {round(risk * 100)}" if isinstance(risk, int | float) else ""
    lines = [f"🚨 **{title}{score}** · {item['ecosystem']} `{item['name']}` `{item['version']}`"]
    grade = [title]
    if item.get("probability") is not None:
        grade.append(f"Probability {item['probability']:.2f}")
    if item.get("raw_label"):
        grade.append(f"raw verdict {clean(item['raw_label'], limit=24)}")
    lines.append("Grade  " + " · ".join(grade))
    weekly = downloads_text(item.get("downloads"))
    if weekly:
        lines.append(f"Weekly installs  {weekly}")
    lines.append(f"Published  {kst(published)}" if published else "Published  (no time)")
    if collected:
        gap = _since(collected, published)
        lines.append(f"Collected  {kst(collected)}" + (f" ({gap} after publish)" if gap else ""))
    if completed:
        notes = []
        gap = _since(completed, published)
        if gap:
            notes.append(f"{gap} after publish")
        if item.get("processing_seconds") is not None:
            notes.append(f"analysis {duration(item['processing_seconds'])}")
        lines.append(f"Done  {kst(completed)}" + (f" ({' · '.join(notes)})" if notes else ""))
    if item.get("rules"):
        lines.append("Evidence  " + ", ".join(clean(rule, limit=60) for rule in item["rules"]))
    link = _link(config, item["report_id"])
    if link:
        # Angle brackets keep Discord from unfurling a preview of the dashboard.
        lines.append(f"<{link}>")
    return "\n".join(lines)


def backlog_text(config: NotifyConfig, items: list[dict[str, Any]]) -> str:
    """Many malicious reports at once, as one message that says it is a backlog."""

    lines = [
        f"🚨 **{len(items)} malicious reports arrived at once** · They piled up while alerts "
        f"were off, or analysis fell behind and caught up. Check the dashboard"
    ]
    for item in items[:MAX_DIGEST_NAMES]:
        completed = parse_time(item.get("completed_at"))
        entry = f"· {item['ecosystem']} `{item['name']}` `{item['version']}`"
        weekly = downloads_text(item.get("downloads"))
        if weekly:
            entry += f" · {weekly}"
        if completed:
            entry += f" · Done {kst(completed)}"
        link = _link(config, item["report_id"])
        if link:
            entry += f" <{link}>"
        lines.append(entry)
    if len(items) > MAX_DIGEST_NAMES:
        lines.append(f"· and {len(items) - MAX_DIGEST_NAMES} more")
    return "\n".join(lines)


def digest_text(
    config: NotifyConfig, items: list[dict[str, Any]], window_start: float, window_end: float
) -> str:
    start = datetime.fromtimestamp(window_start, UTC).astimezone(KST)
    end = datetime.fromtimestamp(window_end, UTC).astimezone(KST)
    if start.date() == end.date():
        span = f"{end:%Y-%m-%d} {start:%H:%M} ~ {end:%H:%M} KST"
    else:
        span = f"{start:%Y-%m-%d %H:%M} ~ {end:%Y-%m-%d %H:%M} KST"
    lines = [f"🟡 **{len(items)} suspicious** · {span} · awaiting review"]
    for item in items[:MAX_DIGEST_NAMES]:
        published = parse_time(item.get("published_at"))
        completed = parse_time(item.get("completed_at"))
        entry = f"· {item['ecosystem']} `{item['name']}` `{item['version']}`"
        weekly = downloads_text(item.get("downloads"))
        if weekly:
            entry += f" · {weekly}"
        entry += f" · Published {_clock(published, end)}" if published else " · no publish time"
        if completed:
            gap = _since(completed, published)
            entry += f" · Done {_clock(completed, end)}" + (f" ({gap})" if gap else "")
        link = _link(config, item["report_id"])
        if link:
            entry += f" <{link}>"
        lines.append(entry)
    if len(items) > MAX_DIGEST_NAMES:
        lines.append(f"· and {len(items) - MAX_DIGEST_NAMES} more. See the dashboard")
    return "\n".join(lines)


def _clock(moment: datetime, reference: datetime) -> str:
    """HH:MM on the digest's own day in KST, MM-DD HH:MM otherwise."""

    local = moment.astimezone(KST)
    if local.date() == reference.astimezone(KST).date():
        return f"{local:%H:%M}"
    return f"{local:%m-%d %H:%M}"


def chunks(lines: Iterable[str], limit: int = MAX_MESSAGE_CHARS) -> list[str]:
    """Lines packed into messages under Discord's content limit, never splitting a line."""

    return [message for message, _ in pack(lines, limit=limit, separator="\n")]


def pack(
    blocks: Iterable[str], *, limit: int = MAX_MESSAGE_CHARS, separator: str = "\n\n"
) -> list[tuple[str, int]]:
    """Blocks packed into messages under the limit, with how many blocks each carries.

    A block is never split across messages, so the blocks a delivered message carries
    are exactly the reports it delivered.
    """

    messages: list[tuple[str, int]] = []
    current, count = "", 0
    for block in blocks:
        block = block if len(block) <= limit else block[: limit - 1] + "…"
        candidate = f"{current}{separator}{block}" if current else block
        if len(candidate) > limit:
            messages.append((current, count))
            current, count = block, 1
        else:
            current, count = candidate, count + 1
    if current:
        messages.append((current, count))
    return messages


Poster = Callable[[str, str], None]


def post(webhook: str, content: str, *, opener: Any = urllib.request.urlopen) -> None:
    """One message. Mentions of any kind are disabled whatever the content says."""

    body = json.dumps({"content": content, "allowed_mentions": {"parse": []}}).encode("utf-8")
    request = urllib.request.Request(
        webhook,
        data=body,
        method="POST",
        headers={"Content-Type": "application/json", "User-Agent": USER_AGENT},
    )
    try:
        with opener(request, timeout=30) as response:
            response.read()
    except urllib.error.HTTPError as error:
        # HTTPError's text is the status line; the URL is never part of what is raised.
        retry = error.headers.get("Retry-After") if error.headers else None
        detail = f" (retry after {retry}s)" if retry else ""
        raise NotifyError(f"Discord refused the message: HTTP {error.code}{detail}") from None
    except (urllib.error.URLError, TimeoutError, OSError) as error:
        reason = getattr(error, "reason", None) or type(error).__name__
        raise NotifyError(f"Discord unreachable: {reason}") from None


def notify_once(
    config: NotifyConfig,
    *,
    poster: Poster | None = None,
    now: Callable[[], float] = time.time,
    fetch_weekly_downloads: Callable[[str, str], Downloads] = fetch_downloads,
    pause: Callable[[float], None] = time.sleep,
) -> NotifyResult:
    """One pass: send what is new and malicious, fold suspicious into the digest."""

    webhook = read_webhook(config.webhook_file)
    send: Poster = poster or (lambda url, content: post(url, content))
    state = load_state(config.state_path)
    reports = sorted(config.reports_root.glob("*.json")) if config.reports_root.is_dir() else []

    if not state.initialised:
        for path in reports:
            state.seen[path.name] = _fingerprint(path)
        state.initialised = True
        state.last_digest_at = now()
        save_state(config.state_path, state)
        LOGGER.info("notify starts from %d existing report(s) without sending them", len(reports))
        return NotifyResult(0, 0, 0, baseline=len(reports))

    immediate: list[tuple[str, list[int], dict[str, Any]]] = []
    queued = 0
    for path in reports:
        fingerprint = _fingerprint(path)
        if state.seen.get(path.name) is not None:
            # A report is notified once. A rewrite of the same file does not ping again.
            continue
        try:
            report = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            # Possibly still being written; the next pass reads it again.
            continue
        item = summarise(report, path.name) if isinstance(report, dict) else None
        if item is None or item["label"] not in IMMEDIATE_LABELS | DIGEST_LABELS:
            state.seen[path.name] = fingerprint
            continue
        if item["label"] in IMMEDIATE_LABELS:
            immediate.append((path.name, fingerprint, item))
        else:
            state.pending_digest.append(item)
            state.seen[path.name] = fingerprint
            queued += 1
    # Queued digest entries are durable before anything is sent.
    save_state(config.state_path, state)

    moment = now()
    if config.downloads:
        # A pass asks for what it is about to write and for what is waiting in the
        # digest. Asking only when the digest is due wasted the whole hour between
        # digests: PyPI takes one question a pass, so its hourly digest went out with a
        # count for one package and none for the rest. Waiting
        # entries are asked minute by minute instead, and the digest finds them ready.
        # The malicious reports come first in the list: whoever gets the pass's one
        # PyPI question, it is the message going out now.
        about_to_send = [item for _, _, item in immediate] + state.pending_digest
        downloads_for(state, about_to_send, now=moment, fetch=fetch_weekly_downloads, pause=pause)
        save_state(config.state_path, state)

    sent = 0
    if len(immediate) > MAX_IMMEDIATE_PER_PASS:
        text = backlog_text(config, [item for _, _, item in immediate])
        for message in chunks(text.split("\n")):
            send(webhook, message)
        for name, fingerprint, _ in immediate:
            state.seen[name] = fingerprint
        sent = len(immediate)
        save_state(config.state_path, state)
    elif immediate:
        blocks = [immediate_block(config, item) for _, _, item in immediate]
        for message, count in pack(blocks):
            send(webhook, message)
            # Mark exactly the reports whose blocks have been delivered.
            for name, fingerprint, _ in immediate[sent : sent + count]:
                state.seen[name] = fingerprint
            sent += count
            save_state(config.state_path, state)

    digest_sent = 0
    current = now()
    last = state.last_digest_at if state.last_digest_at is not None else current
    if state.pending_digest and current - last >= config.digest_every_seconds:
        text = digest_text(config, state.pending_digest, last, current)
        for message in chunks(text.split("\n")):
            send(webhook, message)
        digest_sent = len(state.pending_digest)
        state.pending_digest = []
        state.last_digest_at = current
        save_state(config.state_path, state)
    elif not state.pending_digest and current - last >= config.digest_every_seconds:
        # Nothing to report: move the window so the next digest covers only what follows.
        state.last_digest_at = current
        save_state(config.state_path, state)

    if sent or queued or digest_sent:
        LOGGER.info(
            "notified %d malicious, queued %d suspicious, sent a digest of %d",
            sent,
            queued,
            digest_sent,
        )
    return NotifyResult(sent, queued, digest_sent, baseline=0)
