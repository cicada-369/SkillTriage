import unittest

from skilltriage.models import AuditResult, Confidence, Finding, ScanReport, Severity, TargetInfo
from skilltriage.policy import AuditOptions
from skilltriage.triage import ROW_CAP, build_triage


def _result(name, findings=(), errors=()):
    return AuditResult(
        target=TargetInfo(input=name, display=name),
        findings=list(findings),
        errors=list(errors),
    )


def _finding(rule_id, *, cls, severity=Severity.HIGH, confidence=Confidence.HIGH,
             intent_matched=False, path="scripts/x.py"):
    return Finding(rule_id=rule_id, ast=rule_id.split("-")[0], severity=severity,
                   confidence=confidence, path=path, message="m",
                   intent_matched=intent_matched, finding_class=cls)


class TriageViewTests(unittest.TestCase):
    def test_empty_report(self):
        view = build_triage(ScanReport(results=[]), AuditOptions())
        self.assertEqual(view.groups, [])
        self.assertEqual(view.gating_total, 0)
        self.assertEqual(view.failed_targets, 0)

    def test_malicious_group_and_approved_target(self):
        malicious = [_finding("AST01-EXFIL-CHAIN", cls="malicious") for _ in range(3)]
        approved = _finding("AST01-REVERSE-SHELL", cls="offensive-approved",
                            severity=Severity.LOW, confidence=Confidence.LOW,
                            intent_matched=True)
        report = ScanReport(results=[_result("pentest-y", malicious + [approved])])
        view = build_triage(report, AuditOptions())

        self.assertEqual([group.finding_class.value for group in view.groups], ["malicious"])
        self.assertEqual(view.groups[0].total, 3)
        self.assertEqual(view.gating_total, 3)
        self.assertEqual(len(view.approved), 1)
        self.assertEqual(view.approved[0].rule_ids, ["AST01-REVERSE-SHELL"])
        self.assertEqual(view.approved[0].downgraded, 1)

    def test_row_cap_keeps_the_total(self):
        findings = [
            _finding("AST01-REVERSE-SHELL", cls="offensive-unapproved", path=f"scripts/{i}.sh")
            for i in range(13)
        ]
        view = build_triage(ScanReport(results=[_result("t", findings)]), AuditOptions())
        group = view.groups[0]
        self.assertEqual(group.total, 13)
        self.assertEqual(len(group.rows), ROW_CAP)
        self.assertEqual(group.hidden, 3)

    def test_error_only_target_is_reported(self):
        report = ScanReport(results=[_result("broken", errors=["boom"])])
        view = build_triage(report, AuditOptions())
        self.assertEqual(view.failed_targets, 1)
        self.assertIn("boom", view.error_messages)
        self.assertEqual(view.groups, [])


if __name__ == "__main__":
    unittest.main()
