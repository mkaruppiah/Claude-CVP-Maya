import contextlib
import io
import os
import runpy
import subprocess
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent


def run(text):
    sent = []
    fake = types.ModuleType("claude_pro")
    fake.ask_claude = lambda prompt: sent.append(prompt) or "stub"
    fake.clean = lambda value: value
    output = io.StringIO()
    with tempfile.TemporaryDirectory() as folder:
        log = Path(folder) / "log.txt"
        log.write_text(text, encoding="utf-8")
        with mock.patch.dict(sys.modules, {"claude_pro": fake}), \
                mock.patch.object(sys, "argv", ["detect.py", str(log)]), \
                contextlib.redirect_stdout(output):
            runpy.run_path(str(ROOT / "integrations" / "detect.py"))
    return sent, output.getvalue()


def ssh(second, result, user):
    return (f"Dec 30 22:01:{second} host sshd[12]: {result} password for {user} "
            "from 203.0.113.45 port 50000 ssh2\n")


class FixTests(unittest.TestCase):
    def test_openssh_lines(self):
        text = "".join(ssh(s, "Failed", "invalid user bob") for s in (11, 13, 15))
        sent, _ = run(text + ssh(19, "Accepted", "admin"))
        self.assertEqual(len(sent), 1)

    def test_bad_line_does_not_stop_detection(self):
        attack = (ROOT / "tests" / "attack.txt").read_text(encoding="utf-8-sig")
        sent, output = run("not-a-time sshd failed password for x from 192.0.2.1\n" + attack)
        self.assertEqual(len(sent), 1)
        self.assertIn("WARNING: 1 line", output)

    def test_unknown_format_is_not_called_clean(self):
        sent, output = run("something else entirely\n")
        self.assertEqual(sent, [])
        self.assertIn("NOT a clean result", output)

    def test_unusual_account_name_converts(self):
        with tempfile.TemporaryDirectory() as folder:
            source, target = Path(folder) / "in.csv", Path(folder) / "out.log"
            source.write_text("TimeCreated,Id,Account,Source,Subject\n"
                              "2026-12-30T22:01:11,4625,\u0905\u2603,192.0.2.1,\n",
                              encoding="utf-8")
            subprocess.run([sys.executable, str(ROOT / "integrations" / "winlog.py"),
                            str(source), str(target)], check=True,
                           env={**os.environ, "PYTHONIOENCODING": "cp1252"})
            self.assertIn("\u0905\u2603", target.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
