import os
import unittest
from pathlib import Path

from skilltriage.analysis import audit_target
from skilltriage.inventory import Inventory
from skilltriage.models import AuditResult, Confidence, Finding, ScanReport, Severity, TargetInfo
from skilltriage.policy import AuditOptions
from skilltriage.report import render
from tests.helpers import FIXTURES

TRIAGE = FIXTURES / "triage"
GOLDEN = FIXTURES / "expected" / "triage_text.txt"


def _strict():
    options = AuditOptions()
    options.fail_on = Severity.MEDIUM
    options.min_confidence = Confidence.MEDIUM
    options.color = False
    return options


def _scan(path, *, allowed=(), inventory=None, options=None):
    options = options or _strict()
    options.allowed_intents = list(allowed)
    return audit_target(path, options, inventory=inventory)


def _finding(rule_id, *, cls, path="scripts/x.py", severity=Severity.HIGH,
             confidence=Confidence.HIGH, intent_matched=False, message="synthetic finding",
             remediation="synthetic remediation", line=None):
    return Finding(rule_id=rule_id, ast=rule_id.split("-")[0], severity=severity,
                   confidence=confidence, path=path, message=message, line=line,
                   remediation=remediation, intent_matched=intent_matched,
                   finding_class=cls)


def _result(display, findings=(), errors=(), gating=0, intent=""):
    return AuditResult(target=TargetInfo(input=display, display=display, declared_intent=intent),
                       findings=list(findings), errors=list(errors), gating_count=gating)


class TriageTextTests(unittest.TestCase):
    def test_clean_target_says_nothing_needs_action(self):
        result = _scan(TRIAGE / "clean", options=AuditOptions())
        out = render(ScanReport(results=[result]), "text", AuditOptions())
        self.assertIn("No findings need action.", out)
        self.assertNotIn("NEEDS ACTION (", out)

    def test_unapproved_technique_is_listed_with_fix(self):
        result = _scan(TRIAGE / "unapproved")
        out = render(ScanReport(results=[result]), "text", _strict())
        self.assertIn("Offensive capability, not approved", out)
        self.assertIn("fix: declare metadata.skilltriage.intent", out)

    def test_approved_technique_is_listed_not_as_failure(self):
        seed = _scan(TRIAGE / "approved", allowed=())
        inventory = Inventory()
        inventory.sync([seed])
        result = _scan(TRIAGE / "approved", allowed=("offensive-security",), inventory=inventory)
        out = render(ScanReport(results=[result]), "text", _strict())
        self.assertIn("APPROVED OFFENSIVE TOOLING", out)
        self.assertNotIn("Offensive capability, not approved", out)

    def test_untrusted_path_is_escaped(self):
        finding = _finding("AST01-EXFIL-CHAIN", cls="malicious",
                           path="scripts/\x1b[31mevil.sh")
        options = AuditOptions()
        options.color = False  # the CLI disables colour for non-TTY output
        out = render(ScanReport(results=[_result("t", [finding], gating=1)]),
                     "text", options)
        self.assertNotIn("\x1b", out)
        self.assertIn("scripts/\\x1b[31mevil.sh", out)

    def test_golden_triage_output(self):
        findings_exfil = [_finding("AST01-EXFIL-CHAIN", cls="malicious",
                                   path="scripts/send.sh", line=4,
                                   message="credential store read followed by network send")]
        findings_pentest = [_finding("AST01-REVERSE-SHELL", cls="offensive-unapproved",
                                     path="scripts/c2.py", line=14,
                                     message="remote control pattern")]
        approved = [_finding("AST01-DYNAMIC-EXEC", cls="offensive-approved",
                             severity=Severity.LOW, confidence=Confidence.LOW,
                             intent_matched=True, path="scripts/calc.js")]
        report = ScanReport(tool_version="0.1.0", results=[
            _result("skills/clean"),
            _result("skills/exfil", findings_exfil, gating=1),
            _result("skills/pentest-x", findings_pentest, gating=1),
            _result("skills/pentest-y", approved, intent="offensive-security"),
            _result("skills/broken", errors=["manifest unreadable"]),
        ])
        out = render(report, "text", _strict())
        if os.environ.get("UPDATE_SNAPSHOTS") == "1":
            GOLDEN.write_text(out, encoding="utf-8")
        self.assertTrue(GOLDEN.is_file(), "run with UPDATE_SNAPSHOTS=1 and review the file")
        self.assertEqual(out, GOLDEN.read_text(encoding="utf-8"))


class MarkdownTriageTests(unittest.TestCase):
    def _report(self):
        finding = _finding("AST01-EXFIL-CHAIN", cls="malicious", path="scripts/send.sh", line=4)
        return ScanReport(tool_version="0.1.0", results=[
            _result("skills/exfil", [finding], gating=1),
            _result("skills/clean"),
        ])

    def test_triage_section_precedes_details(self):
        out = render(self._report(), "markdown", _strict())
        self.assertLess(out.index("## Triage"), out.index("## Details"))
        self.assertIn("| Severity | Rule | Target | Location | Message |", out)
        self.assertIn("Malicious indicator (1)", out)
        self.assertIn("Coverage & limitations", out)

    def test_untrusted_target_is_escaped_in_table(self):
        result = _result("skills/x|<script>alert(1)</script>",
                         [_finding("AST01-EXFIL-CHAIN", cls="malicious")], gating=1)
        out = render(ScanReport(results=[result]), "markdown", _strict())
        self.assertNotIn("<script>", out)
        self.assertIn("&lt;script&gt;", out)
        self.assertIn("\\|", out)

    def test_location_is_escaped_once(self):
        finding = _finding("AST01-EXFIL-CHAIN", cls="malicious", path="scripts/a<b>&c.sh", line=2)
        out = render(ScanReport(results=[_result("t", [finding], gating=1)]),
                     "markdown", _strict())
        self.assertIn("scripts/a&lt;b&gt;&amp;c.sh:2", out)
        self.assertNotIn("&amp;lt;", out)


if __name__ == "__main__":
    unittest.main()
