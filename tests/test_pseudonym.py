import pathlib, sys, unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "integrations"))
from pseudonym import mask, unmask

LOG = ("Failed password for priya from 203.0.113.45 port 1\n"
       "Accepted password for priya from 10.0.0.5 port 1\n"
       "sudo: priya : COMMAND=/usr/sbin/useradd support2")

class Pseudonym(unittest.TestCase):
    def test_names_and_addresses_are_hidden(self):
        masked, _ = mask(LOG)
        for value in ("priya", "support2", "203.0.113.45", "10.0.0.5"):
            self.assertNotIn(value, masked)

    def test_answer_gets_real_values_back(self):
        masked, names = mask(LOG)
        self.assertEqual(unmask(masked, names), LOG)

    def test_generic_accounts_are_kept(self):
        self.assertIn("root", mask("Failed password for root from 203.0.113.45")[0])

if __name__ == "__main__":
    unittest.main()
