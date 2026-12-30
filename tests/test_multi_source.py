"""Guesses against one account from several addresses must raise an alert."""
import contextlib, io, json, pathlib, runpy, sys, tempfile, unittest
from unittest import mock

CODE = pathlib.Path(__file__).resolve().parent.parent / "integrations"
sys.path.insert(0, str(CODE))
import claude_pro

def alerted(script, body):
    """Run a detector with Claude replaced; True if it asked for a review."""
    with tempfile.TemporaryDirectory() as tmp:
        path = pathlib.Path(tmp) / "sample.log"
        path.write_text(body, encoding="utf-8")
        with mock.patch.object(claude_pro, "ask_claude", return_value="stub") as claude, \
             mock.patch.object(sys, "argv", [script, str(path)]), \
             contextlib.redirect_stdout(io.StringIO()):
            runpy.run_path(str(CODE / script), run_name="__main__")
        return claude.called

def ssh(failures):
    line = "Jan 10 10:0{}:00 host sshd[1]: {} for alice from 198.51.100.{} port 5000 ssh2"
    lines = [line.format(i, "Failed password", i) for i in range(failures)]
    lines.append(line.format(failures, "Accepted password", 9))
    return "\n".join(lines) + "\n"

def trail(failures):
    def login(i, result, host):
        return {"eventTime": f"2026-01-10T10:0{i}:00Z", "eventName": "ConsoleLogin",
                "sourceIPAddress": f"198.51.100.{host}",
                "userIdentity": {"type": "IAMUser", "userName": "alice"},
                "responseElements": {"ConsoleLogin": result}}
    records = [login(i, "Failure", i) for i in range(failures)]
    records.append(login(failures, "Success", 9))
    return json.dumps({"Records": records})

class MultiSource(unittest.TestCase):
    def test_ssh_three_addresses_alert(self):
        self.assertTrue(alerted("detect.py", ssh(3)))

    def test_ssh_two_failures_stay_quiet(self):
        self.assertFalse(alerted("detect.py", ssh(2)))

    def test_cloudtrail_three_addresses_alert(self):
        self.assertTrue(alerted("cloudtrail.py", trail(3)))

    def test_cloudtrail_two_failures_stay_quiet(self):
        self.assertFalse(alerted("cloudtrail.py", trail(2)))

if __name__ == "__main__":
    unittest.main()
