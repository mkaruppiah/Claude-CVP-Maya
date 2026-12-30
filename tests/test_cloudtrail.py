import runpy
import sys
import types
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent


def load_module():
    fake = types.ModuleType("claude_pro")
    fake.ask_claude = lambda prompt: "stub"
    fake.clean = lambda value: value
    with mock.patch.dict(sys.modules, {"claude_pro": fake}):
        return runpy.run_path(str(ROOT / "integrations" / "cloudtrail.py"))


class CloudTrailTests(unittest.TestCase):
    def setUp(self):
        self.tool = load_module()

    def alerts(self, name):
        return self.tool["detect"](self.tool["load"](ROOT / "tests" / name))[0]

    def test_attack_gives_two_alerts(self):
        self.assertEqual([title for title, _ in self.alerts("cloudtrail_attack.json")],
                         ["Failed console logins, then success",
                          "Access key created from a suspect address"])

    def test_clean_log_gives_none(self):
        self.assertEqual(self.alerts("cloudtrail_clean.json"), [])

    def test_bad_record_is_counted(self):
        self.assertEqual(self.tool["detect"]([{"nothing": 1}]), ([], 0, 1))


if __name__ == "__main__":
    unittest.main()
