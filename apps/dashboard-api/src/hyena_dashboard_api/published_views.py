"""Small public views prepared beside the index and restored before it warms."""

from __future__ import annotations

import gzip
import hashlib
import html
import json
import logging
import os
import time
from contextlib import suppress
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlsplit

OVERVIEW_FILTERS = {
    "period": "all",
    "eco": "all",
    "date_basis": "created",
    "insights": "registrations",
}
LIST_FILTERS = {"period": "30", "eco": "all", "group": "reports", "sort": "newest"}
MAX_BYTES = 1024 * 1024


class PublishedViews:
    def __init__(self, path: Path | None, source: str) -> None:
        self.path, self.source = path, source
        self.data: dict[str, Any] | None = None
        self.template: bytes | None = None
        self._document: tuple[dict[str, Any], bytes, bytes, str] | None = None
        if path is not None:
            try:
                if not path.is_symlink() and path.stat().st_size <= MAX_BYTES:
                    value = json.loads(path.read_bytes())
                    if (
                        value.get("version") == 1
                        and value.get("source") == source
                        and isinstance(value.get("views"), dict)
                        and all(
                            isinstance(value["views"].get(key), dict)
                            for key in ("overview", "reports", "packages")
                        )
                        and isinstance(value["views"]["overview"].get("items"), list)
                        and isinstance(value["views"]["overview"].get("insights"), dict)
                        and isinstance(value.get("published_at"), (int, float))
                        and 0 <= time.time() - value["published_at"] < 86400
                    ):
                        self.data = value
            except (OSError, ValueError, TypeError, AttributeError):
                pass

    def publish(self, views: dict[str, Any], published_at: float, review_digest: str = "") -> None:
        value = {
            "version": 1,
            "source": self.source,
            "published_at": published_at,
            "views": views,
            "review_digest": review_digest,
        }
        raw = json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode()
        if len(raw) > MAX_BYTES:
            return
        document = self._prepare_document(value) if self.template is not None else None
        self._document = document
        self.data = value
        if self.path is not None:
            temporary = self.path.with_suffix(self.path.suffix + ".tmp")
            try:
                self.path.parent.mkdir(parents=True, exist_ok=True)
                temporary.write_bytes(raw)
                os.replace(temporary, self.path)
            except OSError as exc:
                with suppress(OSError):
                    temporary.unlink(missing_ok=True)
                logging.getLogger(__name__).warning(
                    "public view persistence failed: %s", type(exc).__name__
                )

    def view(self, name: str) -> dict[str, Any] | None:
        data = self.data
        if data is None or name not in data["views"]:
            return None
        return {
            **data["views"][name],
            "snapshot_at": datetime.fromtimestamp(data["published_at"], UTC).isoformat(),
            "snapshot_age_seconds": round(max(0, time.time() - data["published_at"]), 1),
        }

    def matches(self, name: str, filters: dict[str, str], page: int, limit: int) -> bool:
        expected = OVERVIEW_FILTERS if name == "overview" else LIST_FILTERS
        if name not in {"overview", "reports", "packages"} or page != 1:
            return False
        if name != "overview" and limit != 10:
            return False
        if name == "overview" and filters.get("insights") != "registrations":
            return False
        for key, value in filters.items():
            if key in {"page", "limit"}:
                continue
            if key == "date_basis" and value == "created":
                continue
            if key == "group" and name == "packages" and value == "packages":
                continue
            if expected.get(key) != value:
                return False
        return filters.get("period", "30") == expected["period"]

    def set_template(self, template: bytes) -> None:
        self.template = template
        self._document = self._prepare_document(self.data) if self.data is not None else None

    def _prepare_document(self, data: dict[str, Any]) -> tuple[dict[str, Any], bytes, bytes, str]:
        assert self.template is not None
        body = self._render_document(self.template, data)
        return (
            data,
            body,
            gzip.compress(body, compresslevel=6, mtime=0),
            hashlib.sha256(body).hexdigest(),
        )

    def document(self, template: bytes | None = None) -> bytes:
        if template is not None and template != self.template:
            self.set_template(template)
        prepared = self._document
        if prepared is not None and prepared[0] is self.data:
            return prepared[1]
        return self.template or b""

    def encoded_document(self) -> tuple[bytes, str] | None:
        prepared = self._document
        return (
            (prepared[2], prepared[3])
            if prepared is not None and prepared[0] is self.data
            else None
        )

    @staticmethod
    def _render_document(template: bytes, data: dict[str, Any]) -> bytes:
        def view(name: str) -> dict[str, Any]:
            return {
                **data["views"][name],
                "snapshot_at": datetime.fromtimestamp(data["published_at"], UTC).isoformat(),
                "snapshot_age_seconds": round(max(0, time.time() - data["published_at"]), 1),
            }

        overview = view("overview")
        bootstrap = (
            json.dumps(
                {
                    "overview": overview,
                    "reports": view("reports"),
                    "packages": view("packages"),
                },
                ensure_ascii=False,
                separators=(",", ":"),
            )
            .replace("<", "\\u003c")
            .replace("\u2028", "\\u2028")
            .replace("\u2029", "\\u2029")
        )
        return template.replace(
            b'<script id="hyena-bootstrap" type="application/json">null</script>',
            (
                '<script id="hyena-bootstrap" type="application/json">' + bootstrap + "</script>"
            ).encode(),
        ).replace(b"<!-- overview-bootstrap -->", render_overview(overview).encode())


def _e(value: Any) -> str:
    return html.escape(str(value or ""), quote=True)


def _icon(ecosystem: str) -> str:
    if ecosystem not in {"npm", "pypi"}:
        return ""
    return (
        f'<span class="eco-icon {ecosystem}"><img src="assets/brands/{ecosystem}.svg" '
        f'alt="{ecosystem}" width="28" height="28"></span>'
    )


def _date(value: str | None) -> str:
    try:
        return (datetime.fromisoformat(value or "") + timedelta(hours=9)).strftime("%Y.%m.%d %H:%M")
    except ValueError:
        return "No information"


def render_overview(data: dict[str, Any]) -> str:
    """Progressive HTML: real public content is readable before dashboard scripts run."""
    registry = data.get("insights", {}).get("registrations", {})
    records = {r["id"]: r for r in registry.get("records", []) if not r.get("withdrawn")}
    labels = {
        "malicious": "Malicious",
        "suspicious": "suspicious",
        "benign": "Benign",
        "insufficient_evidence": "Insufficient evidence",
        "inconclusive": "Undecidable",
    }
    recent = []
    for row in data.get("items", []):
        label = row.get("final_label")
        if row.get("review_status") == "completed":
            label = {"confirmed_malicious": "malicious", "false_positive": "benign"}.get(
                row.get("review_outcome"), label
            )
        recent.append(
            f'<a class="landing-recent-record" href="#/report/{_e(row["report_id"])}">'
            f"{_icon(row['ecosystem'])}"
            f'<span class="landing-recent-package">'
            f'<strong translate="no">{_e(row["name"])}</strong>'
            f"<small>v{_e(row.get('version'))}</small>"
            f"</span>"
            f'<span class="landing-recent-result">'
            f'<span class="landing-recent-verdict">'
            f'<span class="verdict {_e(label)}">{labels.get(str(label), "No information")}</span>'
            f"</span>"
            f"<time>{_date(row.get('created_at'))}</time></span></a>"
        )
    registered = []
    for record in records.values():
        url = "https://osv.dev/vulnerability/" + quote(record["id"], safe="")
        supplied = urlsplit(record.get("url") or "")
        if (
            supplied.scheme == "https"
            and supplied.hostname == "github.com"
            and not supplied.username
            and not supplied.password
            and supplied.path.startswith("/ossf/malicious-packages/blob/")
        ):
            url = supplied.geturl()
        registered.append(
            f'<a class="landing-mal-record" href="{_e(url)}" target="_blank" '
            f'rel="noopener noreferrer">{_icon(record["ecosystem"])}'
            f'<span class="landing-mal-copy">'
            f'<span class="landing-mal-name">{_e(record["name"])}</span>'
            f'<span class="landing-mal-id">{_e(record["id"])}</span>'
            f"</span>"
            f'<span aria-hidden="true">↗</span>'
            f"</a>"
        )
    charts = []
    points = data.get("trend") or []
    maximum = (
        max(
            (
                p.get("ecosystems", {}).get(eco, {}).get("malicious", 0)
                for p in points
                for eco in ("npm", "pypi")
            ),
            default=1,
        )
        or 1
    )
    for eco, name in (("npm", "npm"), ("pypi", "PyPI")):
        bars = []
        total = 0
        for i, point in enumerate(points):
            count = point.get("ecosystems", {}).get(eco, {}).get("malicious", 0)
            total += count
            step = 508 / max(1, len(points))
            x, height = 42 + (i + 0.5) * step, count / maximum * 104
            bars.append(
                f'<rect class="landing-chart-bar malicious" x="{x - step * 0.25}" '
                f'y="{140 - height}" width="{step * 0.5}" height="{height}" rx="2"/>'
            )
            if i == 0 or i == len(points) - 1 or (i + 1) % 5 == 0:
                anchor = "start" if i == 0 else "end" if i == len(points) - 1 else "middle"
                label_x = 42 if i == 0 else 550 if i == len(points) - 1 else x
                bars.append(
                    f'<text class="landing-chart-date" x="{label_x}" y="166" '
                    f'text-anchor="{anchor}">{_e(point["date"][5:].replace("-", "."))}</text>'
                )
        charts.append(
            f'<div class="landing-trend-series {eco}"><div class="landing-trend-label"><h3>'
            f'{name}</h3><span class="landing-trend-total malicious">Malicious <strong>'
            f'{total:,}</strong></span></div><div class="landing-chart-scroll"><svg '
            f'class="landing-trend-chart" viewBox="0 0 560 180" role="img" aria-label="{name} '
            f'malicious, last 30 days: {total}">{"".join(bars)}</svg></div></div>'
        )
    content = (
        '<div class="team-landing"><section class="landing-hero"><div class="landing-copy"><p '
        'class="landing-kicker">Open-source package security</p><h1 class="landing-wordmark" '
        'translate="no"><span>smiling</span> <span>hyena</span></h1><p '
        'class="landing-intro">Finding and reporting malicious packages on npm and PyPI</p><a '
        'class="landing-report-link" href="#/reports?period=30&amp;eco=all">View reports '
        '→</a></div><div class="landing-emblem"><img src="assets/brands/smile-hyena-mark.svg" '
        'alt="" width="256" height="256"></div></section><section '
        'class="landing-trend"><header class="landing-section-head"><h2>Malicious verdict '
        'trend</h2><span class="landing-trend-period">Last 30 days</span></header><p '
        'class="landing-trend-caption">Reports per day (count)</p><div '
        'class="landing-trend-charts">'
        + "".join(charts)
        + '</div></section><div class="landing-activity"><section class="landing-recent"><header'
        ' class="landing-section-head"><h2>Recent analyses</h2><a class="landing-all-link" '
        'href="#/reports?period=all&amp;eco=all&amp;sort=newest">View all →</a></header><div '
        'class="landing-recent-list">'
        + "".join(recent)
        + '</div></section><section class="landing-registrations"><header '
        'class="landing-section-head"><h2>MAL ID registrations</h2></header><div '
        'class="landing-mal-list">'
        + "".join(registered)
        + f'</div></section></div><p class="landing-updated">Updated '
        f"{_date(data.get('snapshot_at'))} KST</p></div>"
    )
    return (
        '<div class="shell" data-server-overview><header class="topbar"><a class="brand" '
        'href="#/overview"><img class="brand-mark" src="assets/brands/smile-hyena-mark.svg" '
        'alt="" width="32" height="32"><span>smiling hyena</span></a><span '
        'class="product-name">Package security analysis</span></header><aside '
        'class="sidebar"><nav class="side-navigation" aria-label="Main menu"><a '
        'class="nav-item active" href="#/overview">Overview</a><a class="nav-item" '
        'href="#/reports">Packages · Reports</a><a class="nav-item" href="#/pipeline">Pipeline'
        ' wiki</a></nav></aside><main class="content" id="main" data-view="overview" '
        'tabindex="-1">' + content + "</main></div>"
    )
