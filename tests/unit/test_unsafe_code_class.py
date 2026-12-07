import tempfile
import unittest
from pathlib import Path

from skilltriage.analysis import audit_target
from skilltriage.classes import FindingClass, classify, is_gating_class
from skilltriage.cli import _build_options, build_parser
from skilltriage.inventory import Inventory
from skilltriage.models import Confidence, Finding, Severity
from skilltriage.policy import AuditOptions, apply_config
from tests.helpers import skill_md, write_skill

INTENT_EXTRA = "metadata:\n  skilltriage:\n    intent: offensive-security\n"
EVAL_PY = "expression = input()\nvalue = eval(expression)\n"


def _finding(rule_id, *, intent_matched=False):
    return Finding(rule_id=rule_id, ast="AST01", severity=Severity.HIGH,
                   confidence=Confidence.HIGH, path="scripts/calc.py", message="m",
                   intent_matched=intent_matched)


def _skill(tmp, *, intent):
    return write_skill(Path(tmp) / "calc-demo", {
        "SKILL.md": skill_md("calc-demo", extra=INTENT_EXTRA if intent else ""),
        "scripts/calc.py": EVAL_PY,
    })


def _scan(root, *, unsafe=False, allowed=(), inventory=None):
    options = AuditOptions()
    options.unsafe_code_class = unsafe
    options.allowed_intents = list(allowed)
    return audit_target(root, options, inventory=inventory)


class UnsafeCodeClassifierTests(unittest.TestCase):
    def test_off_by_default_keeps_malicious(self):
        self.assertIs(classify(_finding("AST01-PY-UNSAFE-CALL")), FindingClass.MALICIOUS)

    def test_on_classes_unsafe_code_and_it_gates(self):
        cls = classify(_finding("AST01-PY-SHELL-EXEC"), unsafe_code_class=True)
        self.assertIs(cls, FindingClass.UNSAFE_CODE)
        self.assertTrue(is_gating_class(cls))

    def test_option_does_not_touch_technique_rules(self):
        cls = classify(_finding("AST01-REVERSE-SHELL"), unsafe_code_class=True)
        self.assertIs(cls, FindingClass.OFFENSIVE_UNAPPROVED)

    def test_option_does_not_touch_other_ast01(self):
        finding = Finding(rule_id="AST01-EXFIL-CHAIN", ast="AST01", severity=Severity.HIGH,
                          confidence=Confidence.HIGH, path="a", message="m")
        self.assertIs(classify(finding, unsafe_code_class=True), FindingClass.MALICIOUS)


class UnsafeCodeAuditTests(unittest.TestCase):
    def test_default_audit_is_unchanged(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = _scan(_skill(tmp, intent=False))
        finding = next(f for f in result.findings if f.rule_id == "AST01-PY-UNSAFE-CALL")
        self.assertEqual(finding.finding_class, "malicious")

    def test_option_labels_unsafe_code_and_gates(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = _scan(_skill(tmp, intent=False), unsafe=True)
        finding = next(f for f in result.findings if f.rule_id == "AST01-PY-UNSAFE-CALL")
        self.assertEqual(finding.finding_class, "unsafe-code")
        self.assertGreater(result.gating_count, 0)

    def test_approved_skill_still_gates_unsafe_code(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = _skill(tmp, intent=True)
            inventory = Inventory()
            inventory.sync([_scan(root, unsafe=True)])
            result = _scan(root, unsafe=True, allowed=("offensive-security",), inventory=inventory)
        finding = next(f for f in result.findings if f.rule_id == "AST01-PY-UNSAFE-CALL")
        self.assertFalse(finding.intent_matched)
        self.assertEqual(finding.finding_class, "unsafe-code")
        self.assertGreater(result.gating_count, 0)


class UnsafeCodeOptionSurfaceTests(unittest.TestCase):
    def test_cli_flag(self):
        args = build_parser().parse_args(["audit", "x", "--unsafe-code-class"])
        self.assertTrue(_build_options(args).unsafe_code_class)
        args = build_parser().parse_args(["audit", "x"])
        self.assertFalse(_build_options(args).unsafe_code_class)

    def test_config_key(self):
        options = apply_config(AuditOptions(), {"audit": {"unsafe_code_class": True}})
        self.assertTrue(options.unsafe_code_class)


if __name__ == "__main__":
    unittest.main()
