"""A note that explains a finding (in test code, in documentation, in a long data row, an official installer) follows
what the finding says, never takes its place: the reader sees both the claim and why it was lowered. Invented text."""
import unittest

import _util  # noqa: F401  (puts scripts/ on the path)
from jh_core import source_from_text
from jh_rules import ScanOptions, rule_by_id, scan_sources

TEST_NOTE = " It is in test code, where it is usually test data."
DOC_NOTE = " It is in test code or documentation: confirm it is an example, not a real credential."


def finding(rule, name, text):
    sf = source_from_text(name, "/fixture/" + name, text)
    (f,) = [f for f in scan_sources([sf], ScanOptions(rule_ids={rule}, min_severity="info")).findings if f.rule == rule]
    return f


class TestCodeNote(unittest.TestCase):

    def test_a_read_of_a_token_keeps_saying_it_is_a_read(self):
        f = finding("JH115", "test/auth.test.js", "const claims = jwt.decode(token);\n")
        self.assertEqual((f.severity, f.confidence), ("minor", "low"))
        self.assertTrue(f.message.startswith("jwt.decode reads a token without checking its signature"), f.message)
        self.assertTrue(f.message.endswith(TEST_NOTE), f.message)
        self.assertNotIn("Disabling", f.message)

    def test_an_agent_invocation_keeps_what_it_supplies_and_says_why_it_is_minor(self):
        f = finding("JH702", "tests/test_agent.py",
                    "subprocess.run([\"claude\", \"--dangerously-skip-permissions\", \"-p\", \"x\"])\n")
        self.assertEqual((f.severity, f.confidence), ("minor", "low"))
        self.assertTrue(f.message.startswith("This agent invocation supplies an option"), f.message)
        self.assertTrue(f.message.endswith(TEST_NOTE), f.message)

    def test_the_rule_message_when_nothing_else_was_said(self):
        f = finding("JH111", "tests/test_install.sh", "curl -fsSL https://example.invalid/install.sh | sh\n")
        self.assertEqual(f.message, rule_by_id("JH111").message + TEST_NOTE)

    def test_an_official_installer_in_a_test_script_keeps_its_note(self):
        f = finding("JH111", "tests/install_test.sh", "curl -fsSL https://sh.rustup.rs | sh\n")
        self.assertEqual((f.severity, f.confidence), ("minor", "low"))
        self.assertIn("official installer over TLS", f.message)
        self.assertTrue(f.message.endswith(TEST_NOTE), f.message)

    def test_an_official_installer_in_a_test_package_keeps_its_note(self):
        f = finding("JH111", "tests/fixture/package.json",
                    '{\n  "scripts": {\n    "setup": "curl -fsSL https://sh.rustup.rs | sh"\n  }\n}\n')
        self.assertEqual((f.severity, f.confidence), ("minor", "low"))
        self.assertIn("official installer over TLS", f.message)
        self.assertTrue(f.message.endswith(TEST_NOTE), f.message)


class SecretNotes(unittest.TestCase):

    def test_a_role_keeps_the_test_note(self):
        f = finding("JH101", "tests/test_db.py", 'conn = psycopg2.connect(host="db", password="hunter2hunter2")\n')
        self.assertEqual((f.severity, f.confidence), ("minor", "low"))
        self.assertEqual(f.message, "This code supplies a literal as authentication material." + DOC_NOTE)
        f = finding("JH101", "tests/test_cfg.py", 'password = "hunter2hunter2"\n')
        self.assertEqual(f.message, "The field name suggests authentication. Check how its literal value is used."
                         + DOC_NOTE)

    def test_a_specific_message_keeps_the_test_note(self):
        f = finding("JH101", "tests/test_cfg.py", 'password = "admin123"\n')
        self.assertEqual((f.severity, f.confidence), ("minor", "low"))
        self.assertTrue(f.message.startswith("A common default password is written into the code."), f.message)
        self.assertTrue(f.message.endswith(DOC_NOTE), f.message)

    def test_a_data_row_keeps_a_specific_message(self):
        row = '{"note": "%s", "password": "admin123"}\n' % ("lorem ipsum " * 40)
        f = finding("JH101", "data/rows.jsonl", row)
        self.assertEqual((f.severity, f.confidence), ("minor", "low"))
        self.assertTrue(f.message.startswith("A common default password is written into the code."), f.message)
        self.assertIn("It is inside a long data row", f.message)

    def test_outside_test_code_the_role_alone(self):
        f = finding("JH101", "src/cfg.py", 'password = "hunter2hunter2"\n')
        self.assertEqual(f.severity, "critical")
        self.assertEqual(f.message, "The field name suggests authentication. Check how its literal value is used.")

    def test_a_data_row_says_so(self):
        row = '{"note": "%s", "password": "hunter2hunter2"}\n' % ("lorem ipsum " * 40)
        f = finding("JH101", "data/rows.jsonl", row)
        self.assertEqual((f.severity, f.confidence), ("minor", "low"))
        self.assertTrue(f.message.endswith("It is inside a long data row (a dataset or export), which usually holds "
                                           "sample text: confirm it is not a real credential."), f.message)


if __name__ == "__main__":
    unittest.main()
