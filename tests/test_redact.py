import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "integrations"))
from redact import redact


class RedactTests(unittest.TestCase):
    def test_secrets_are_masked(self):
        out = redact("user a.b@example.com password=Hunter2 key AKIAIOSFODNN7EXAMPLE")
        for secret in ("a.b@example.com", "Hunter2", "AKIAIOSFODNN7EXAMPLE"):
            self.assertNotIn(secret, out)

    def test_login_line_is_unchanged(self):
        line = "2026-12-30T22:01:11 sshd failed password for admin from 203.0.113.45"
        self.assertEqual(redact(line), line)


if __name__ == "__main__":
    unittest.main()
