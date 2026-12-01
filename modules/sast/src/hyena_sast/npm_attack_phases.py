"""Groups MITRE ATT&CK techniques into attack stages.

## Why this is needed

Each signal alone says only "what it does". When reconnaissance, execution and exfiltration are seen **together**, it means
**an attack chain is complete**, not a sum of individual behaviors, and that itself has discriminating power.

Benign packages are mostly at 0 stages, and malicious packages span more stages.

Benign packages do not touch several attack stages at once with code reachable from a hook.

## Source of the table

The technique -> tactic mapping was **extracted from the official MITRE STIX bundle**
(`mitre-attack/attack-stix-data`, `enterprise-attack-17.1.json`). It was not written by hand.
When you write a new technique, add it here too -- without it that signal silently drops out of the stage count.

The stage groups (early/mid/late) use the same split as GuardDog's `ATTACK_PHASES`.
"""

from __future__ import annotations

ATTACK_DATA_VERSION = "enterprise-attack-17.1"

# Technique -> tactic. Only values extracted from the official MITRE STIX bundle.
TECHNIQUE_TACTICS: dict[str, tuple[str, ...]] = {
    "T1027": ("defense-evasion",),
    "T1059": ("execution",),
    "T1059.001": ("execution",),
    "T1059.004": ("execution",),
    "T1059.006": ("execution",),
    "T1059.007": ("execution",),
    "T1071.001": ("command-and-control",),
    "T1071.004": ("command-and-control",),
    "T1082": ("discovery",),
    "T1083": ("discovery",),
    "T1095": ("command-and-control",),
    "T1098": ("persistence", "privilege-escalation"),
    "T1105": ("command-and-control",),
    "T1113": ("collection",),
    "T1115": ("collection",),
    "T1140": ("defense-evasion",),
    "T1195.002": ("initial-access",),
    "T1485": ("impact",),
    "T1546": ("privilege-escalation", "persistence"),
    "T1552": ("credential-access",),
    "T1552.001": ("credential-access",),
    "T1552.003": ("credential-access",),
    "T1552.004": ("credential-access",),
    "T1555": ("credential-access",),
    "T1555.003": ("credential-access",),
    "T1567": ("exfiltration",),
    "T1567.002": ("exfiltration",),
    "T1590": ("reconnaissance",),
}

# Tactic -> stage.
TACTIC_PHASES: dict[str, str] = {
    "reconnaissance": "early",
    "resource-development": "early",
    "initial-access": "early",
    "execution": "early",
    "persistence": "mid",
    "privilege-escalation": "mid",
    "defense-evasion": "mid",
    "credential-access": "mid",
    "discovery": "mid",
    "lateral-movement": "late",
    "collection": "late",
    "command-and-control": "late",
    "exfiltration": "late",
    "impact": "late",
}

PHASE_ORDER = ("early", "mid", "late")

# From how many stages on is the chain considered connected?
#
# Setting it to 2 raises recall but also raises benign false positives. With 3 false positives
# grow less,
# but the recall gain is also small.
#
# 2 was chosen. This verdict is not a confirmation but `escalate_to_dast`, so dynamic analysis
# looks again,
# and a chain let through at the SAST stage has no chance of being reversed.
CHAIN_PHASE_THRESHOLD = 2


def tactics_for(techniques: tuple[str, ...]) -> set[str]:
    """Tactics spanned by the list of techniques."""

    return {tactic for technique in techniques for tactic in TECHNIQUE_TACTICS.get(technique, ())}


def phases_for(techniques: tuple[str, ...]) -> set[str]:
    """Attack stages that the list of techniques spans."""

    return {
        phase
        for tactic in tactics_for(techniques)
        if (phase := TACTIC_PHASES.get(tactic)) is not None
    }


def sort_phases(phases: set[str]) -> list[str]:
    """Sorts in attack progression order, so downstream can read the chain."""

    return [phase for phase in PHASE_ORDER if phase in phases]
