"""Registry history as evidence: the one signal that can speak for a package.

Every other SAST signal is a reason to look closer. A package in which none of them
fires is not thereby shown to be harmless -- the verdict policy refuses to confirm
benign from an absence of signals, because malicious packages with nothing in them to
find exist (mostly brand-new names). Packages without any signal would otherwise all
end as insufficient_evidence.

What the registry already told the collector is different evidence: how long the name
has existed, how many versions came before this one, whether this version's publisher
had published before, whether provenance was dropped or an install script appeared.
It says nothing about the code. It is used only where the code gave nothing to say,
and only through a deterministic rule (hyena_llm, REGISTRY_ESTABLISHED_HISTORY_TO_BENIGN)
-- the model never sees this signal, so it cannot soften a verdict that has real
evidence behind it.

What it cannot see: a maintainer account taken over and used to publish from an
established name with the same publisher, provenance and scripts. Those packages look
exactly like their honest releases here, which is why the rule also requires that SAST
found nothing and DAST observed nothing.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any
from uuid import UUID

from hyena_contracts import (
    REGISTRY_CONTEXT_METADATA_KEY,
    Evidence,
    ProducerInfo,
    SignalEnvelope,
    SignalSeverity,
)

REGISTRY_HISTORY_SIGNAL_TYPE = "registry-history"
REGISTRY_HISTORY_PAYLOAD_SCHEMA = "hyena.sast.registry-history.v1"
REGISTRY_HISTORY_POLICY_VERSION = "hyena-registry-history-v1"

# Conservative starting values, not fitted to data.
NPM_MIN_PRIOR_VERSIONS = 5
NPM_MIN_DAYS_SINCE_FIRST_PUBLISH = 180.0
# PyPI's JSON API names no uploader, so publisher continuity cannot be checked. A longer
# history stands in for it; it is a weaker guarantee and is recorded as such.
PYPI_MIN_PRIOR_VERSIONS = 10
PYPI_MIN_DAYS_SINCE_FIRST_PUBLISH = 365.0

_FACTS = (
    "context_version",
    "published_at",
    "first_published_at",
    "days_since_first_publish",
    "prior_version_count",
    "publisher_seen_before",
    "provenance_attested",
    "previous_provenance_attested",
    "install_script_added",
    "maintainer_count",
    "repository_declared",
)


def _number(value: object) -> float | None:
    if isinstance(value, bool) or not isinstance(value, int | float):
        return None
    return float(value)


def unmet_conditions(context: Mapping[str, Any]) -> list[str]:
    """Why this history does not establish the package, empty when it does."""

    ecosystem = context.get("ecosystem")
    if ecosystem == "npm":
        min_versions, min_days = NPM_MIN_PRIOR_VERSIONS, NPM_MIN_DAYS_SINCE_FIRST_PUBLISH
    elif ecosystem == "pypi":
        min_versions, min_days = PYPI_MIN_PRIOR_VERSIONS, PYPI_MIN_DAYS_SINCE_FIRST_PUBLISH
    else:
        return ["unknown_ecosystem"]
    unmet: list[str] = []
    prior = _number(context.get("prior_version_count"))
    if prior is None or prior < min_versions:
        unmet.append(f"fewer_than_{min_versions}_prior_versions")
    days = _number(context.get("days_since_first_publish"))
    if days is None or days < min_days:
        unmet.append(f"first_published_less_than_{min_days:g}_days_before")
    if ecosystem == "npm":
        # Unknown is not continuity: a publisher that cannot be compared does not count.
        if context.get("publisher_seen_before") is not True:
            unmet.append("publisher_not_seen_on_earlier_versions")
        if (
            context.get("previous_provenance_attested") is True
            and context.get("provenance_attested") is not True
        ):
            unmet.append("provenance_dropped_since_previous_version")
        if context.get("install_script_added") is not False:
            unmet.append("install_script_added_or_unknown")
    return unmet


def _excerpt(context: Mapping[str, Any], unmet: list[str]) -> str:
    prior = context.get("prior_version_count")
    days = context.get("days_since_first_publish")
    head = f"{prior} earlier versions over {days} days before this version"
    if not unmet:
        return head + "; established"
    return head + "; not established: " + ", ".join(unmet)


def registry_history_signal(
    metadata: Mapping[str, Any],
    *,
    artifact_id: UUID,
    run_id: UUID,
    producer: ProducerInfo,
) -> SignalEnvelope | None:
    """The signal for a manifest that carries registry context, None when it has none.

    Emitted either way, so a report records what the registry said even when it did not
    establish the package; only an established history carries ``polarity: legitimacy``.
    """

    context = metadata.get(REGISTRY_CONTEXT_METADATA_KEY)
    if not isinstance(context, Mapping) or context.get("ecosystem") not in {"npm", "pypi"}:
        return None
    unmet = unmet_conditions(context)
    payload: dict[str, Any] = {
        "ecosystem": context["ecosystem"],
        "tier": "context",
        "entry_point": None,
        "policy_version": REGISTRY_HISTORY_POLICY_VERSION,
        "established": not unmet,
        "unmet": unmet,
        **{key: context.get(key) for key in _FACTS},
    }
    if not unmet:
        payload["polarity"] = "legitimacy"
    return SignalEnvelope(
        artifact_id=artifact_id,
        run_id=run_id,
        producer=producer,
        signal_type=REGISTRY_HISTORY_SIGNAL_TYPE,
        severity=SignalSeverity.INFO,
        confidence=1.0,
        evidence=[
            Evidence(
                kind="registry-metadata",
                location="registry-metadata",
                excerpt=_excerpt(context, unmet),
            )
        ],
        payload_schema=REGISTRY_HISTORY_PAYLOAD_SCHEMA,
        payload=payload,
    )
