import contextlib
import io
import runpy
import sys
import types
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent


def run(sample):
    """Run detect.py on a sample with Claude replaced by a stub."""
    sent = []
    fake = types.ModuleType("claude_pro")
    fake.ask_claude = lambda prompt: sent.append(prompt) or "stub"
    fake.clean = lambda text: text
    args = ["detect.py", str(ROOT / "tests" / sample)]
    with mock.patch.dict(sys.modules, {"claude_pro": fake}), \
            mock.patch.object(sys, "argv", args), \
            contextlib.redirect_stdout(io.StringIO()):
        runpy.run_path(str(ROOT / "integrations" / "detect.py"))
    return sent


class DetectTests(unittest.TestCase):
    def test_attack_gives_one_alert(self):
        sent = run("attack.txt")
        self.assertEqual(len(sent), 1)
        self.assertIn("useradd support2", sent[0])
        self.assertNotIn("198.51.100.7", sent[0])

    def test_clean_log_sends_nothing(self):
        self.assertEqual(run("clean.txt"), [])


if __name__ == "__main__":
    unittest.main()
