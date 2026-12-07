"""Finding classes: what a finding means, and whether it can gate.

The technique rule set is read from the rule registry (``intent_family``), so
the declared-intent downgrade and the classes cannot drift apart.

``UNSAFE_CODE`` is opt-in (``unsafe_code_class``). When it is off, the rules in
``UNSAFE_CODE_RULES`` are classed as ``malicious``, as before. When it is on,
they are classed as ``unsafe-code``: a code-quality signal that is never
approvable, never downgraded, and gates under the active profile like any other
finding.
"""

from __future__ import annotations

from enum import Enum
from functools import lru_cache
from typing import TYPE_CHECKING

from .rules import ALL_RULES

if TYPE_CHECKING:
    from .models import Finding

INTENT_FAMILY = "offensive-security"

UNSAFE_CODE_RULES = frozenset({
    "AST01-PY-UNSAFE-CALL",
    "AST01-PY-SHELL-EXEC",
})


class FindingClass(str, Enum):
    MALICIOUS = "malicious"
    UNSAFE_CODE = "unsafe-code"
    OFFENSIVE_APPROVED = "offensive-approved"
    OFFENSIVE_UNAPPROVED = "offensive-unapproved"
    HYGIENE = "hygiene"


@lru_cache(maxsize=1)
def technique_rule_ids() -> frozenset[str]:
    return frozenset(
        rule.id for rule in ALL_RULES if rule.intent_family == INTENT_FAMILY
    )


def classify(finding: "Finding", *, unsafe_code_class: bool = False) -> FindingClass:
    if finding.intent_matched:
        return FindingClass.OFFENSIVE_APPROVED
    if finding.rule_id in technique_rule_ids():
        return FindingClass.OFFENSIVE_UNAPPROVED
    if unsafe_code_class and finding.rule_id in UNSAFE_CODE_RULES:
        return FindingClass.UNSAFE_CODE
    if finding.ast == "AST01":
        return FindingClass.MALICIOUS
    return FindingClass.HYGIENE


def is_gating_class(cls: FindingClass) -> bool:
    return cls is not FindingClass.OFFENSIVE_APPROVED
