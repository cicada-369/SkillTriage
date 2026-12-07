import unittest

from skilltriage.cli import _build_options, build_parser


def _verbose_for(argv):
    args = build_parser().parse_args(argv)
    return _build_options(args).verbose


class DetailsFlagTests(unittest.TestCase):
    def test_default_is_triage_not_details(self):
        self.assertFalse(_verbose_for(["audit", "some-skill"]))

    def test_details_enables_full_output(self):
        self.assertTrue(_verbose_for(["audit", "some-skill", "--details"]))

    def test_verbose_remains_an_alias(self):
        self.assertTrue(_verbose_for(["audit", "some-skill", "--verbose"]))


if __name__ == "__main__":
    unittest.main()
