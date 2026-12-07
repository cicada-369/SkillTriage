import unittest

from skilltriage.classes import FindingClass, classify, is_gating_class, technique_rule_ids
from skilltriage.models import Confidence, Finding, Severity


def _finding(rule_id, ast, intent_matched=False):
    return Finding(rule_id=rule_id, ast=ast, severity=Severity.HIGH,
                   confidence=Confidence.HIGH, path="a.py", message="m",
                   intent_matched=intent_matched)


class ClassTests(unittest.TestCase):
    def test_technique_set_matches_documented_six(self):
        self.assertEqual(technique_rule_ids(), frozenset({
            "AST01-DOWNLOAD-EXEC", "AST01-REVERSE-SHELL", "AST01-DYNAMIC-EXEC",
            "AST01-ENCODED-EXEC", "AST06-PRIVILEGED-CONTAINER", "AST01-SSH-REMOTE",
        }))

    def test_approved_technique(self):
        f = _finding("AST01-REVERSE-SHELL", "AST01", intent_matched=True)
        self.assertIs(classify(f), FindingClass.OFFENSIVE_APPROVED)
        self.assertFalse(is_gating_class(classify(f)))

    def test_unapproved_technique(self):
        f = _finding("AST01-REVERSE-SHELL", "AST01")
        self.assertIs(classify(f), FindingClass.OFFENSIVE_UNAPPROVED)
        self.assertTrue(is_gating_class(classify(f)))

    def test_other_ast01_is_malicious(self):
        self.assertIs(classify(_finding("AST01-EXFIL-CHAIN", "AST01")), FindingClass.MALICIOUS)

    def test_non_ast01_is_hygiene(self):
        self.assertIs(classify(_finding("AST02-UNPINNED-DEPENDENCY", "AST02")), FindingClass.HYGIENE)


if __name__ == "__main__":
    unittest.main()
