"""Finding classes: what a finding means, and whether it can gate.

The technique rule set is read from the rule registry (``intent_family``), so
the declared-intent downgrade and the classes cannot drift apart.
"""

from __future__ import annotations

from enum import Enum
from functools import lru_cache
from typing import TYPE_CHECKING

from .rules import ALL_RULES

if TYPE_CHECKING:
    from .models import Finding

INTENT_FAMILY = "offensive-security"


class FindingClass(str, Enum):
    MALICIOUS = "malicious"
    OFFENSIVE_APPROVED = "offensive-approved"
    OFFENSIVE_UNAPPROVED = "offensive-unapproved"
    HYGIENE = "hygiene"


@lru_cache(maxsize=1)
def technique_rule_ids() -> frozenset[str]:
    return frozenset(
        rule.id for rule in ALL_RULES if rule.intent_family == INTENT_FAMILY
    )


def classify(finding: "Finding") -> FindingClass:
    if finding.intent_matched:
        return FindingClass.OFFENSIVE_APPROVED
    if finding.rule_id in technique_rule_ids():
        return FindingClass.OFFENSIVE_UNAPPROVED
    if finding.ast == "AST01":
        return FindingClass.MALICIOUS
    return FindingClass.HYGIENE


def is_gating_class(cls: FindingClass) -> bool:
    return cls is not FindingClass.OFFENSIVE_APPROVED
