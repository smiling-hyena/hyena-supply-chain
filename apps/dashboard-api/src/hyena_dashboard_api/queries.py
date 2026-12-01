"""Bounded dashboard queries over an immutable report-summary index.

This is a presentation adapter, not a second AnalysisReport contract. Rows retain
existing summary fields; private review notes and submission drafts never enter it.
"""

from __future__ import annotations

import hashlib
import json
import logging
import math
import time
from collections import Counter, OrderedDict, defaultdict
from collections.abc import Callable
from contextlib import AbstractContextManager
from datetime import UTC, date, datetime, timedelta
from threading import Event, Lock
from typing import Any

Row = dict[str, Any]
LABELS = ("benign", "suspicious", "malicious", "insufficient_evidence", "inconclusive")
REVIEWS = ("pending", "in_progress", "completed", "not_required")
# Display filters over the suspicious label: in the review queue, or kept out of it.
SUSPICIOUS_SPLIT = ("suspicious_queue", "suspicious_low")
BASIS = ("no_observation", "weak_signals")
KST = timedelta(hours=9)


def day(value: str | None) -> str | None:
    if not value:
        return None
    try:
        return (datetime.fromisoformat(value).astimezone(UTC) + KST).date().isoformat()
    except ValueError:
        return None


def timestamp(value: str | None) -> float:
    try:
        return datetime.fromisoformat(value or "").timestamp()
    except ValueError:
        return float("-inf")


def package_key(r: Row) -> tuple[str, str]:
    return r["ecosystem"], r["name"]


def target(r: Row) -> tuple[Any, ...]:
    keys = ("ecosystem", "name", "version", "sha256", "dast_profile")
    return tuple(r.get(k) for k in keys) if all(r.get(k) for k in keys) else (r["report_id"],)


def score(r: Row) -> float | None:
    value = r.get("risk_score")
    return (
        math.floor(value * 10000 + 0.5) / 100
        if isinstance(value, (int, float)) and math.isfinite(value) and 0 <= value <= 1
        else None
    )


def outcome(r: Row, value: str) -> bool:
    return r.get("review_status") == "completed" and r.get("review_outcome") == value


def label(r: Row) -> str | None:
    if outcome(r, "false_positive"):
        return "benign"
    if outcome(r, "confirmed_malicious"):
        return "malicious"
    return r.get("final_label")


# A fixed 1% of the reports kept out of the queue stays in it, so the reviews keep
# measuring what the gate leaves out. Chosen by the
# report id alone, so a report never moves in or out of the sample.
QUEUE_SAMPLE_PERCENT = 1


def queue_sampled(r: Row) -> bool:
    if r.get("review_priority") != "low":
        return False
    digest = hashlib.sha256(str(r.get("report_id") or "").encode()).digest()
    return int.from_bytes(digest[:4], "big") % 100 < QUEUE_SAMPLE_PERCENT


def in_queue(r: Row) -> bool:
    """A report a reviewer is asked to look at: every malicious one, a suspicious one unless
    its priority is "low" (`hyena_contracts.observations.review_priority`; the fixed sample
    stays in), and an insufficient_evidence one that review_priority gave a priority.
    Labels are unchanged and every report is still listed.
    """

    label = r.get("final_label")
    if label == "malicious":
        return True
    if label == "insufficient_evidence":
        # Only with install- or build-time code graded above context (review_priority).
        return r.get("review_priority") in ("high", "normal")
    return label == "suspicious" and (r.get("review_priority") != "low" or queue_sampled(r))


def required(r: Row) -> bool:
    return r.get("review_status") in ("pending", "in_progress") and in_queue(r)


def changed(r: Row) -> bool:
    return (
        r.get("raw_label") is not None
        and r.get("final_label") is not None
        and r["raw_label"] != r["final_label"]
    )


def limited(r: Row) -> bool:
    return bool(
        r.get("limitations")
        or r.get("error_stages")
        or r.get("dast_error")
        or any(
            r.get(k) in ("partial", "failed", "skipped", "unsupported", "blocked", "rejected")
            for k in ("sast_outcome", "dast_outcome")
        )
    )


def date_range(f: Row) -> tuple[str | None, str | None]:
    today = (datetime.now(UTC) + KST).date()
    if f.get("period") == "all":
        return None, None
    if f.get("period") == "custom":
        return f.get("from") or None, f.get("to") or None
    return (
        today - timedelta(days=6 if f.get("period") == "7" else 29)
    ).isoformat(), today.isoformat()


def ordered(rows: list[Row], sort: str = "newest") -> list[Row]:
    def key(r: Row) -> tuple[Any, ...]:
        time = r["_time"] * (1 if sort == "oldest" else -1)
        base = (not math.isfinite(r["_time"]), time, r["report_id"])
        if sort == "priority":
            rank = {"high": 0, "low": 2}.get(r.get("review_priority") or "", 1)
            first = r.get("final_label") != "malicious"
            return (rank, first, -(r.get("review_score") or 0), *base)
        if sort.startswith("risk"):
            risk = score(r)
            return (risk is None, (risk or 0) * (1 if sort == "risk_asc" else -1), *base)
        return base

    return sorted(rows, key=key)


def summarize(rows: list[Row]) -> Row:
    verdicts: Counter[Any] = Counter()
    counted: Counter[Any] = Counter()
    reviews: Counter[Any] = Counter()
    basis: Counter[Any] = Counter()
    false_positives: Counter[str] = Counter()
    packages = set()
    promoted = required_count = changed_count = outside_queue = 0
    split: Counter[str] = Counter()
    for row in rows:
        final = row.get("final_label")
        status = row.get("review_status")
        decision = row.get("review_outcome") if status == "completed" else None
        verdicts[final] += 1
        reviews[status] += 1
        counted[
            "benign"
            if decision == "false_positive"
            else "malicious"
            if decision == "confirmed_malicious"
            else final
        ] += 1
        packages.add(package_key(row))
        if final == "insufficient_evidence":
            basis[row.get("evidence_basis")] += 1
        if decision == "false_positive":
            false_positives[final or "unknown"] += 1
        promoted += decision == "confirmed_malicious" and final != "malicious"
        required_count += required(row)
        if label(row) == "suspicious":
            split["suspicious_queue" if in_queue(row) else "suspicious_low"] += 1
        outside_queue += (
            status in ("pending", "in_progress") and final == "suspicious" and (not in_queue(row))
        )
        changed_count += changed(row)
    return dict(
        packages=len(packages),
        reports=len(rows),
        verdicts={k: verdicts[k] for k in LABELS},
        counted={k: counted[k] for k in LABELS},
        reviews={k: reviews[k] for k in REVIEWS},
        basis={k: basis[k] for k in BASIS},
        unknownVerdicts=sum(v for k, v in verdicts.items() if k not in LABELS),
        unknownReviews=sum(v for k, v in reviews.items() if k not in REVIEWS),
        falsePositives=sum(false_positives.values()),
        falsePositivesByVerdict=dict(false_positives),
        promoted=promoted,
        required=required_count,
        outsideQueue=outside_queue,
        suspiciousSplit={k: split[k] for k in SUSPICIOUS_SPLIT},
        changed=changed_count,
    )


RESPONSE_CACHE_ENTRIES = 64
SELECTION_CACHE_ENTRIES = 6
ACTIVE_QUERY_SECONDS = 120.0


class _Flight:
    """One computation that concurrent callers of the same key share."""

    __slots__ = ("done", "error", "value")

    def __init__(self) -> None:
        self.done = Event()
        self.value: Row | None = None
        self.error: BaseException | None = None


def _internal(r: Row) -> Row:
    return {
        **r,
        "queue_sampled": queue_sampled(r),
        "_time": timestamp(r.get("created_at")),
        "_created": day(r.get("created_at")),
        "_collected": day(r.get("collected_at")),
    }


def _internal_copy(r: Row) -> Row:
    return dict(r)


def _derive(members: list[Row]) -> set[str]:
    """Set the per-package derived fields on ``members`` (in index order).

    Every grouping key starts with the package (or is a lone report id), so a package's
    derived fields depend on that package's rows alone. Returns the package's latest ids.
    """

    targets: dict[tuple[Any, ...], list[Row]] = defaultdict(list)
    runs: dict[tuple[Any, ...], list[Row]] = defaultdict(list)
    variants: dict[tuple[Any, ...], set[tuple[Any, ...]]] = defaultdict(set)
    latest_ids: set[str] = set()
    for r in members:
        targets[target(r)].append(r)
        runs[(*package_key(r), r.get("version"), r.get("sha256") or r.get("filename"))].append(r)
        variants[(*package_key(r), r.get("version"))].add(target(r))
    for peers in runs.values():
        for i, r in enumerate(ordered(peers, "oldest"), 1):
            r["run"] = i
    for peers in targets.values():
        known = len(target(peers[0])) == 5 and all(r["_created"] for r in peers)
        newest = max(r["_time"] for r in peers)
        latest = [r for r in peers if r["_time"] == newest] if known else peers
        latest_ids.update(r["report_id"] for r in latest)
        for r in peers:
            r["recency"] = (
                "unknown"
                if not known or len(latest) != 1
                else "latest"
                if r is latest[0]
                else "historical"
            )
            r["latest_report_id"] = latest[0]["report_id"] if known and len(latest) == 1 else None
            r["artifact_variants"] = len(variants[(*package_key(r), r.get("version"))]) > 1
    return latest_ids


class QueryIndex:
    def __init__(self, rows: list[Row]) -> None:
        self._init_state()
        self.rows = [_internal(r) for r in rows]
        self.by_id = {r["report_id"]: r for r in self.rows}
        self.positions = {r["report_id"]: i for i, r in enumerate(self.rows)}
        self.missing_collected = sum(r["_collected"] is None for r in self.rows)
        for r in self.rows:
            self.packages[package_key(r)].append(r)
        for members in self.packages.values():
            self.latest_ids.update(_derive(members))

    def _init_state(self) -> None:
        self.rows: list[Row] = []
        self.by_id: dict[str, Row] = {}
        self.positions: dict[str, int] = {}
        self.packages: dict[tuple[str, str], list[Row]] = defaultdict(list)
        self.latest_ids: set[str] = set()
        self.missing_collected = 0
        self._responses: OrderedDict[tuple[Any, ...], Row] = OrderedDict()
        self._selections: OrderedDict[tuple[Any, ...], Row] = OrderedDict()
        self._orders: OrderedDict[tuple[Any, ...], Row] = OrderedDict()
        self._reviewed_rows: OrderedDict[tuple[Any, ...], Row] = OrderedDict()
        self._recent_queries: OrderedDict[tuple[Any, ...], tuple[float, tuple[Any, ...]]] = (
            OrderedDict()
        )
        # Guards the LRU and the in-flight table only. It is never held while a query is
        # computed: a slow scan under it would park every other dashboard request.
        self._response_lock = Lock()
        self._inflight: dict[tuple[Any, ...], _Flight] = {}

    def updated(self, rows: list[Row], delta_ids: set[str]) -> QueryIndex | None:
        """A new index for ``rows`` that reuses this one, or None when it cannot be trusted.

        ``rows`` is the complete new summary list, in the order a fresh ``QueryIndex(rows)``
        would receive it; ``delta_ids`` are the report ids whose row was added, replaced or
        removed. This index is never modified (queries on other threads keep reading it):
        the container dicts are shallow-copied and only the packages the delta touches get
        fresh row copies and recomputed derived fields. Untouched rows are shared.
        """

        pos: dict[str, int] = {}
        fresh: dict[str, Row] = {}
        for i, r in enumerate(rows):
            rid = r["report_id"]
            pos[rid] = i
            if rid in delta_ids:
                fresh[rid] = r
        if len(pos) != len(rows):
            return None  # Duplicate report ids: the by-id map is ambiguous.
        old_present = sum(rid in self.by_id for rid in delta_ids)
        if len(self.by_id) - old_present + len(fresh) != len(rows):
            return None  # The delta does not explain the new list.
        added_by_package: dict[tuple[str, str], list[Row]] = defaultdict(list)
        for r in fresh.values():
            added_by_package[package_key(r)].append(r)
        touched = set(added_by_package)
        for rid in delta_ids:
            if rid in self.by_id:
                touched.add(package_key(self.by_id[rid]))
        new = QueryIndex.__new__(QueryIndex)
        new._init_state()
        new.positions = pos
        new.by_id = dict(self.by_id)
        new.packages = defaultdict(list, self.packages)
        new.latest_ids = set(self.latest_ids)
        new.missing_collected = self.missing_collected
        # Drop every old member first: a report that moves between packages is an old
        # member of one touched package and a new member of another.
        for key in touched:
            for r in self.packages.get(key, ()):
                new.by_id.pop(r["report_id"], None)
                new.latest_ids.discard(r["report_id"])
                new.missing_collected -= r["_collected"] is None
        for key in touched:
            kept = [
                _internal_copy(r)
                for r in self.packages.get(key, ())
                if r["report_id"] not in delta_ids
            ]
            added = [_internal(r) for r in added_by_package.get(key, ())]
            members = sorted(kept + added, key=lambda r: pos[r["report_id"]])
            if not members:
                new.packages.pop(key, None)
                continue
            new.packages[key] = members
            new.latest_ids.update(_derive(members))
            for r in members:
                new.by_id[r["report_id"]] = r
                new.missing_collected += r["_collected"] is None
        try:
            new.rows = [new.by_id[r["report_id"]] for r in rows]
        except KeyError:
            return None
        return new

    @staticmethod
    def public(r: Row) -> Row:
        return {k: v for k, v in r.items() if not k.startswith("_")}

    def reviewed(self, reviews: Row) -> list[Row]:
        return self._cached(
            ("reviewed", tuple(sorted(reviews.items()))),
            lambda: {"rows": [self._apply_review(row, reviews) for row in self.rows]},
            cache=self._reviewed_rows,
            capacity=1,
        )["rows"]

    @staticmethod
    def _selection_filters(filters: Row) -> Row:
        """Only conditions that change membership; normalize equivalent defaults."""
        result = {
            k: v
            for k, v in filters.items()
            if k not in {"page", "limit", "sort", "insights", "compact"} and v not in (None, "")
        }
        for key in (
            "eco",
            "review",
            "sast",
            "dast",
            "verdict",
            "basis",
            "concern",
            "risk_min",
            "queue",
        ):
            if result.get(key) == "all":
                result.pop(key)
        if result.get("date_basis") != "collected":
            result.pop("date_basis", None)
        if result.get("group") != "versions":
            result.pop("group", None)
        if result.get("period") != "custom":
            result.pop("from", None)
            result.pop("to", None)
        if result.get("period") not in ("all", "custom", "7"):
            result.pop("period", None)
        return result

    def _selection_key(self, filters: Row, reviews: Row) -> tuple[Any, ...]:
        return (
            "selection",
            tuple(sorted(self._selection_filters(filters).items())),
            tuple(sorted(reviews.items())),
            (datetime.now(UTC) + KST).date(),
        )

    def _selection(self, filters: Row, reviews: Row) -> Row:
        filters = self._selection_filters(filters)

        def compute() -> Row:
            selected = self.select(self.reviewed(reviews), filters)
            return {"rows": selected, "stats": summarize(selected)}

        return self._cached(
            self._selection_key(filters, reviews),
            compute,
            cache=self._selections,
            capacity=SELECTION_CACHE_ENTRIES,
        )

    def _ordered_selection(self, filters: Row, reviews: Row) -> list[Row]:
        sort = filters.get("sort", "newest")
        key = ("ordered", self._selection_key(filters, reviews), sort)
        return self._cached(
            key,
            lambda: {"rows": ordered(self._selection(filters, reviews)["rows"], sort)},
            cache=self._orders,
            capacity=SELECTION_CACHE_ENTRIES,
        )["rows"]

    def clear_query_caches(self) -> None:
        """Release optional results without abandoning readers already computing."""
        with self._response_lock:
            for storage in (
                self._responses,
                self._selections,
                self._orders,
                self._reviewed_rows,
                self._recent_queries,
            ):
                storage.clear()

    def warm_from(self, previous: QueryIndex) -> None:
        """Prepare the two recently used views before publishing a new revision.

        Readers keep the previous complete snapshot while this runs. Each answer is
        recomputed with new rows, so no old count or page is carried into the revision.
        Review changes still miss these keys and are calculated from the new projection.
        """
        try:
            with previous._response_lock:
                recent = list(previous._recent_queries.values())
            for requested_at, args in recent:
                if time.monotonic() - requested_at <= ACTIVE_QUERY_SECONDS:
                    self.query(*args)
                    key = self.query_key(*args)
                    with self._response_lock:
                        if key in self._recent_queries:
                            self._recent_queries[key] = (requested_at, args)
        except Exception as exc:
            self.clear_query_caches()
            logging.getLogger(__name__).warning(
                "dashboard query warmup skipped: %s", type(exc).__name__
            )

    def discovery_insights(
        self,
        filters: Row,
        reviews: Row,
        registry: Row,
        gate: AbstractContextManager[Any] | None = None,
    ) -> Row:
        from hyena_dashboard_api.insights import overview_insights

        scope = {key: filters[key] for key in ("period", "from", "to", "eco") if key in filters}
        key = (
            "discovery_insights",
            tuple(sorted(scope.items())),
            tuple(sorted(reviews.items())),
            json.dumps(registry, sort_keys=True, separators=(",", ":")),
            (datetime.now(UTC) + KST).date(),
        )
        return self._cached(
            key, lambda: overview_insights(self.reviewed(reviews), scope, registry), gate
        )

    def registration_insights(
        self,
        filters: Row,
        reviews: Row,
        registry: Row,
        gate: AbstractContextManager[Any] | None = None,
    ) -> Row:
        """The landing page needs registrations, whose matches touch few packages.

        Use the same projection as the complete insights endpoint, over only packages
        named by the registry and explicitly referenced reports. Preserve index order
        because it governs the bounded related-report list.
        """
        from hyena_dashboard_api.insights import overview_insights

        scope = {k: filters[k] for k in ("period", "from", "to", "eco") if k in filters}
        candidates: dict[str, Row] = {}
        supplied = registry.get("records")
        for record in supplied if isinstance(supplied, list) else []:
            if not isinstance(record, dict):
                continue
            ecosystem, name = record.get("ecosystem"), record.get("name")
            if isinstance(ecosystem, str) and isinstance(name, str):
                for row in self.packages.get((ecosystem, name), ()):
                    candidates[row["report_id"]] = row
            for report_id in record.get("report_ids", []) or []:
                if isinstance(report_id, str) and report_id in self.by_id:
                    candidates[report_id] = self.by_id[report_id]
        relevant_reviews = {key: reviews[key] for key in candidates if key in reviews}
        key = (
            "registrations",
            tuple(sorted(scope.items())),
            tuple(sorted(relevant_reviews.items())),
            json.dumps(registry, sort_keys=True, separators=(",", ":")),
            (datetime.now(UTC) + KST).date(),
        )

        def compute() -> Row:
            selected = sorted(candidates.values(), key=lambda row: self.positions[row["report_id"]])
            result = overview_insights(
                [self._apply_review(row, relevant_reviews) for row in selected], scope, registry
            )
            return {"registrations": result["registrations"]}

        return self._cached(key, compute, gate)

    def _cached(
        self,
        key: tuple[Any, ...],
        compute: Callable[[], Row],
        gate: AbstractContextManager[Any] | None = None,
        *,
        cache: OrderedDict[tuple[Any, ...], Row] | None = None,
        capacity: int = RESPONSE_CACHE_ENTRIES,
    ) -> Row:
        """The cached response for ``key``, computed once however many callers ask.

        The first caller computes (inside ``gate`` when given, which may refuse); callers
        for the same key wait for that result, and callers for other keys compute at the
        same time. A failure reaches every waiter and is not cached.
        """

        storage = self._responses if cache is None else cache
        with self._response_lock:
            cached = storage.get(key)
            if cached is not None:
                storage.move_to_end(key)
                return dict(cached)
            flight = self._inflight.get(key)
            leader = flight is None
            if flight is None:
                flight = self._inflight[key] = _Flight()
        if not leader:
            flight.done.wait()
            if flight.error is not None:
                raise flight.error
            assert flight.value is not None
            return dict(flight.value)
        try:
            if gate is None:
                value = compute()
            else:
                with gate:
                    value = compute()
            flight.value = value
            with self._response_lock:
                try:
                    storage[key] = value
                    storage.move_to_end(key)
                    while len(storage) > capacity:
                        storage.popitem(last=False)
                except MemoryError:
                    # Caching is optional: release retained answers, then serve the
                    # completed result to this caller and its existing waiters.
                    storage.clear()
                    logging.getLogger(__name__).warning(
                        "dashboard query result not cached: MemoryError"
                    )
            return dict(value)
        except BaseException as exc:
            flight.error = exc
            raise
        finally:
            try:
                with self._response_lock:
                    self._inflight.pop(key, None)
            finally:
                # Publication can fail too, after computation has succeeded.
                flight.done.set()

    def select(self, rows: list[Row], f: Row) -> list[Row]:
        start, end = date_range(f)
        try:
            for bound in (start, end):
                if bound and date.fromisoformat(bound).isoformat() != bound:
                    return []
        except ValueError:
            return []
        if start and end and start > end:
            return []
        field = "_collected" if f.get("date_basis") == "collected" else "_created"
        query = str(f.get("q") or "").strip().lower()
        try:
            floor = float(f.get("risk_min", "all"))
            if not 0 <= floor <= 100:
                floor = None
        except ValueError:
            floor = None

        def matches(r: Row) -> bool:
            d = r[field]
            if f.get("analysis_verdict") in ("malicious", "suspicious") and (
                r.get("final_label") != f["analysis_verdict"]
                # Queued insufficient_evidence reports are reviewed with the suspicious ones.
                and not (
                    f["analysis_verdict"] == "suspicious"
                    and r.get("final_label") == "insufficient_evidence"
                    and in_queue(r)
                )
            ):
                return False
            if field == "_collected" and d is None:
                return False
            if (start and (not d or d < start)) or (end and (not d or d > end)):
                return False
            for param, key in (
                ("eco", "ecosystem"),
                ("review", "review_status"),
                ("sast", "sast_outcome"),
                ("dast", "dast_outcome"),
            ):
                value = f.get(param)
                if not value or value == "all":
                    continue
                if param == "review" and value == "required":
                    if not required(r):
                        return False
                elif r.get(key) is not None if value == "unknown" else r.get(key) != value:
                    return False
            queue = f.get("queue")
            if queue == "main" and not in_queue(r):
                return False
            if queue == "low" and (r.get("review_priority") != "low" or queue_sampled(r)):
                return False
            verdict = f.get("verdict")
            if verdict and verdict != "all":
                if verdict == "false_positive":
                    if not outcome(r, "false_positive"):
                        return False
                elif verdict in SUSPICIOUS_SPLIT:
                    # The suspicious label split by the review queue; the label is unchanged.
                    if label(r) != "suspicious" or in_queue(r) != (verdict == "suspicious_queue"):
                        return False
                elif label(r) != (None if verdict == "unknown" else verdict):
                    return False
            if f.get("basis") not in (None, "", "all") and (
                r.get("final_label") != "insufficient_evidence"
                or r.get("evidence_basis") != f["basis"]
            ):
                return False
            if (
                f.get("concern") not in (None, "", "all")
                and (
                    "verdict"
                    if r.get("final_label") in ("benign", "suspicious", "malicious")
                    else "uncertain"
                )
                != f["concern"]
            ):
                return False
            risk = score(r) if floor is not None or f.get("missing_risk") == "yes" else None
            return not (
                (f.get("missing_risk") == "yes" and risk is not None)
                or (floor is not None and (risk is None or risk < floor))
                or (f.get("limited") == "yes" and not limited(r))
                or (f.get("changed") == "yes" and not changed(r))
                or (
                    query
                    and query
                    not in f"{r['name']} {r.get('version') or ''} {r['report_id']}".lower()
                )
            )

        candidates = rows
        if f.get("package"):
            import json

            try:
                pkg = tuple(json.loads(f["package"]))
            except (ValueError, TypeError):
                return []
            candidates = [r for r in candidates if package_key(r) == pkg]
        if f.get("group") == "versions":
            candidates = [r for r in candidates if r["report_id"] in self.latest_ids]
        return [r for r in candidates if matches(r)]

    def trend(self, rows: list[Row], f: Row, *, by_ecosystem: bool = False) -> list[Row]:
        field = "_collected" if f.get("date_basis") == "collected" else "_created"
        days = sorted(r[field] for r in rows if r[field])
        start, end = date_range(f)
        today = (datetime.now(UTC) + KST).date().isoformat()
        start, end = start or (days[0] if days else today), end or (days[-1] if days else today)
        counts: dict[str, Counter[str]] = defaultdict(Counter)
        for r in rows:
            if r[field] and r["ecosystem"] in ("npm", "pypi"):
                c = counts[r[field]]
                c[r["ecosystem"]] += 1
                lab = label(r)
                c[lab if lab in ("malicious", "suspicious", "benign") else "undetermined"] += 1
                if by_ecosystem and lab in ("malicious", "suspicious"):
                    c[f"{r['ecosystem']}_{lab}"] += 1
                c["total"] += 1
        points = []
        try:
            current = date.fromisoformat(start)
            for _ in range(366):
                key = current.isoformat()
                if key > end:
                    break
                points.append(
                    dict(
                        date=key,
                        **{
                            k: counts[key][k]
                            for k in (
                                "npm",
                                "pypi",
                                "malicious",
                                "suspicious",
                                "benign",
                                "undetermined",
                                "total",
                            )
                        },
                    )
                )
                if by_ecosystem:
                    points[-1]["ecosystems"] = {
                        eco: {
                            lab: counts[key][f"{eco}_{lab}"] for lab in ("malicious", "suspicious")
                        }
                        for eco in ("npm", "pypi")
                    }
                current += timedelta(days=1)
        except ValueError:
            return []
        return points

    def query_key(
        self,
        view: str,
        f: Row,
        reviews: Row,
        page: int,
        limit: int,
        report_id: str | None = None,
    ) -> tuple[Any, ...]:
        # One immutable report revision, one DB projection per request. Include the
        # local day so rolling periods expire at KST midnight even without ingestion.
        return (
            view,
            # Pagination is already represented by the explicit arguments below.
            # An omitted page=1 must share the result of an explicit page=1 URL.
            tuple(sorted((k, v) for k, v in f.items() if k not in {"page", "limit"})),
            tuple(sorted(reviews.items())),
            page,
            limit,
            report_id,
            (datetime.now(UTC) + KST).date(),
        )

    def query(
        self,
        view: str,
        f: Row,
        reviews: Row,
        page: int,
        limit: int,
        report_id: str | None = None,
        gate: AbstractContextManager[Any] | None = None,
    ) -> Row:
        key = self.query_key(view, f, reviews, page, limit, report_id)
        result = self._cached(
            key, lambda: self._query(view, f, reviews, page, limit, report_id), gate
        )
        try:
            with self._response_lock:
                self._recent_queries[key] = (
                    time.monotonic(),
                    (view, dict(f), dict(reviews), page, limit, report_id),
                )
                self._recent_queries.move_to_end(key)
                while len(self._recent_queries) > 2:
                    self._recent_queries.popitem(last=False)
        except MemoryError:
            self.clear_query_caches()
        return result

    def _apply_review(self, r: Row, reviews: Row) -> Row:
        found = reviews.get(r["report_id"])
        if found is None:
            return r
        return {
            **r,
            "review_status": found[0],
            "review_outcome": found[1],
            "review_updated_at": found[2] if len(found) > 2 else None,
        }

    def _scope_summary(self, scope: Row, reviews: Row) -> Row:
        """Scoped totals shared by every view; cached because a full scan builds them."""

        return self._selection(scope, reviews)["stats"]

    def _context(
        self, scope: Row, reviews: Row, page: int, limit: int, report_id: str | None
    ) -> Row:
        """One report and the other reports of its package.

        Answered from the id and package maps, so only the report's peers are touched. The
        scoped totals the screen also shows depend on the scope and reviews alone, not on
        which report is open, so they are computed once and shared.
        """

        result: Row = {
            "scope": self._scope_summary(scope, reviews),
            "total_reports": len(self.rows),
            "missing_collected": self.missing_collected,
        }
        found = self.by_id.get(report_id or "")
        if found is None:
            return {**result, "report": None}
        report = self._apply_review(found, reviews)
        peers = [self._apply_review(r, reviews) for r in self.packages[package_key(found)]]
        latest_id = report.get("latest_report_id")
        latest = next((r for r in peers if r["report_id"] == latest_id), None)
        result.update(
            report=self.public(report),
            latest=self.public(latest) if latest else None,
            other_malicious=[
                self.public(r)
                for r in peers
                if r["report_id"] in self.latest_ids
                and r.get("version") != report.get("version")
                and r.get("final_label") == "malicious"
            ][:10],
        )
        selected = ordered(peers)
        total = len(selected)
        page = min(page, max(1, math.ceil(total / limit)))
        return {
            **result,
            "items": [self.public(r) for r in selected[(page - 1) * limit : page * limit]],
            "total": total,
            "page": page,
            "limit": limit,
        }

    def _query(
        self, view: str, f: Row, reviews: Row, page: int, limit: int, report_id: str | None = None
    ) -> Row:
        scope = {k: f[k] for k in ("period", "from", "to", "eco", "date_basis") if k in f}
        if view == "context":
            return self._context(scope, reviews, page, limit, report_id)
        rows = self.reviewed(reviews)
        scope_plan = self._selection(scope, reviews)
        scoped = scope_plan["rows"]
        result: Row = {
            "scope": scope_plan["stats"],
            "total_reports": len(rows),
            "missing_collected": self.missing_collected,
        }
        if view == "overview":
            needed = [r for r in scoped if required(r)]
            recent = []
            seen = set()
            for row in self._ordered_selection(scope, reviews):
                key = package_key(row)
                if key in seen:
                    continue
                seen.add(key)
                recent.append(self.public(row))
                if len(recent) >= limit:
                    break
            return {
                **result,
                "stats": result["scope"],
                "trend": self.trend(
                    scoped, {**scope, "period": "30", "date_basis": "created"}, by_ecosystem=True
                ),
                "required_limited": sum(limited(r) for r in needed),
                "required_missing_risk": sum(score(r) is None for r in needed),
                "items": recent,
            }
        selected = self._ordered_selection(f, reviews)
        result["stats"] = self._selection(f, reviews)["stats"]
        result["facets"] = self._selection({**f, "review": "all"}, reviews)["stats"]
        if f.get("queue") in ("main", "low"):
            # How many open reports the queue gate leaves out of this same selection.
            unfiltered = self._selection({**f, "queue": "all", "review": "all"}, reviews)["stats"]
            result["outside_queue"] = unfiltered["outsideQueue"]
        if view == "packages":
            grouped: dict[tuple[str, str], list[Row]] = {}
            histories: dict[tuple[str, str], list[Row]] = defaultdict(list)
            for r in rows:
                histories[package_key(r)].append(r)
            for r in selected:
                grouped.setdefault(package_key(r), []).append(r)
            total = len(grouped)
            page = min(page, max(1, math.ceil(total / limit)))
            groups = []
            for key, matching in list(grouped.items())[(page - 1) * limit : page * limit]:
                history = histories[key]
                latest = ordered([r for r in history if r["report_id"] in self.latest_ids])
                groups.append(
                    dict(
                        ecosystem=key[0],
                        name=key[1],
                        matching_count=len(matching),
                        history_count=len(history),
                        versions=len({r["version"] for r in history if r.get("version")}),
                        latest_count=len(latest),
                        latest=[self.public(r) for r in latest[:10]],
                    )
                )
            return {
                **result,
                "groups": groups,
                "total": total,
                "page": page,
                "limit": limit,
                "items": [],
            }
        total = len(selected)
        page = min(page, max(1, math.ceil(total / limit)))
        return {
            **result,
            "items": [self.public(r) for r in selected[(page - 1) * limit : page * limit]],
            "total": total,
            "page": page,
            "limit": limit,
        }
