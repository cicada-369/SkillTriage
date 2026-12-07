"""Triage view: what needs action, what is approved, and what is only counted.

One builder feeds the text, Markdown, and HTML renderers so the three cannot
disagree about which findings gate or how many there are.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .classes import FindingClass, classify
from .models import AuditResult, Finding, ScanReport, Severity
from .policy import AuditOptions, gating_findings

ROW_CAP = 10

GROUP_ORDER = (
    FindingClass.MALICIOUS,
    FindingClass.UNSAFE_CODE,
    FindingClass.OFFENSIVE_UNAPPROVED,
    FindingClass.HYGIENE,
)

GROUP_TITLES = {
    FindingClass.MALICIOUS: "Malicious indicator",
    FindingClass.UNSAFE_CODE: "Unsafe code (never approvable)",
    FindingClass.OFFENSIVE_UNAPPROVED: "Offensive capability, not approved",
    FindingClass.HYGIENE: "Hygiene",
}


@dataclass
class TriageRow:
    target: str
    finding: Finding


@dataclass
class TriageGroup:
    finding_class: FindingClass
    title: str
    total: int
    rows: list[TriageRow] = field(default_factory=list)

    @property
    def hidden(self) -> int:
        return self.total - len(self.rows)


@dataclass
class ApprovedTarget:
    target: str
    intent: str
    rule_ids: list[str]
    downgraded: int


@dataclass
class TriageView:
    total_targets: int
    failed_targets: int
    gating_total: int
    error_messages: list[str]
    groups: list[TriageGroup]
    approved: list[ApprovedTarget]
    below_gate: dict[str, int]
    below_gate_total: int


def _visible(result: AuditResult, options: AuditOptions) -> list[Finding]:
    return [
        finding
        for finding in result.findings
        if (options.show_suppressed or not finding.suppressed)
        and (options.show_baselined or not finding.baselined)
    ]


def _class_of(finding: Finding) -> FindingClass:
    return FindingClass(finding.finding_class) if finding.finding_class else classify(finding)


def build_triage(report: ScanReport, options: AuditOptions, *, row_cap: int = ROW_CAP) -> TriageView:
    buckets: dict[FindingClass, list[TriageRow]] = {cls: [] for cls in GROUP_ORDER}
    approved: list[ApprovedTarget] = []
    below_gate = {severity.value: 0 for severity in Severity}
    below_gate_total = 0
    failed = 0
    errors = list(report.errors)

    for result in report.results:
        if not result.passed:
            failed += 1
        errors.extend(result.errors)
        target = result.target.display
        visible = _visible(result, options)
        gating_ids = {id(finding) for finding in gating_findings(visible, options)}

        approved_hits = [finding for finding in visible if finding.intent_matched]
        if approved_hits:
            approved.append(ApprovedTarget(
                target=target,
                intent=result.target.declared_intent,
                rule_ids=sorted({finding.rule_id for finding in approved_hits}),
                downgraded=len(approved_hits),
            ))

        for finding in visible:
            if id(finding) in gating_ids:
                cls = _class_of(finding)
                if cls in buckets:
                    buckets[cls].append(TriageRow(target, finding))
            elif not finding.intent_matched:
                below_gate[finding.severity.value] += 1
                below_gate_total += 1

    groups: list[TriageGroup] = []
    for cls in GROUP_ORDER:
        rows = sorted(
            buckets[cls],
            key=lambda row: (-row.finding.severity.rank, row.target, row.finding.path, row.finding.rule_id),
        )
        if rows:
            groups.append(TriageGroup(
                finding_class=cls,
                title=GROUP_TITLES[cls],
                total=len(rows),
                rows=rows[:row_cap],
            ))

    return TriageView(
        total_targets=len(report.results),
        failed_targets=failed,
        gating_total=sum(group.total for group in groups),
        error_messages=errors,
        groups=groups,
        approved=approved,
        below_gate=below_gate,
        below_gate_total=below_gate_total,
    )
