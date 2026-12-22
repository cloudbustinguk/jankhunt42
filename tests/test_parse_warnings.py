"""The scan reads Python with Python's own parser. What that parser warns about in the scanned code (an invalid
escape sequence, say) is not the scan's to print, and must not change the findings when the caller runs Python with
warnings as errors: the same files give the same report whatever the caller's warning settings."""
import json
import os
import shutil
import tempfile
import unittest

from _util import run_cli

ESCAPE = 'import re\n\nDIGITS = re.compile("\\d+")\n\n\n'            # "\d" in a plain string: the parser warns
NESTED = ("def close_all(items):\n    try:\n        items.sort()\n    finally:\n        for item in items:\n"
          "            def done():\n                return item\n            item.close = done\n")
FILES = {
    # a return that belongs to a function defined inside the finally block leaves that function, not the finally
    "nested.py": ESCAPE + NESTED,
    "real.py": ESCAPE + "def total(items):\n    try:\n        return sum(items)\n    finally:\n        return 0\n",
    "temp.py": "import os\nimport tempfile\n" + ESCAPE +
               "def write(data):\n    with tempfile.NamedTemporaryFile(delete=False) as fh:\n        fh.write(data)\n"
               "    try:\n        os.unlink(fh.name)\n    except OSError:\n        pass\n",
    "bom.py": "\ufeff" + NESTED,                                    # a byte-order mark, as some editors write
}
STRICT = {"PYTHONWARNINGS": "error"}


class ParseWarnings(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root = tempfile.mkdtemp(prefix="jh-parsewarn-")
        for name, text in FILES.items():
            with open(os.path.join(cls.root, name), "w", encoding="utf-8") as fh:
                fh.write(text)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.root, True)

    def scan(self, env=None):
        r = run_cli("scan", self.root, "--json", "--min-severity", "info", "--no-progress", env=env)
        self.assertEqual(r.returncode, 0, r.stderr)
        found = sorted((f["path"], f["rule"], f["line"], f["severity"], f["message"])
                       for f in json.loads(r.stdout)["findings"])
        return found, r.stderr

    def test_the_parser_s_warnings_about_scanned_code_are_not_printed(self):
        _, err = self.scan()
        self.assertNotIn("SyntaxWarning", err)
        self.assertNotIn("invalid escape", err)
        self.assertEqual(err.strip(), "")

    def test_the_findings_do_not_follow_the_caller_s_warning_settings(self):
        plain, strict = self.scan()[0], self.scan(STRICT)[0]
        self.assertEqual(plain, strict)
        self.assertEqual(self.scan({"PYTHONWARNINGS": "error::SyntaxWarning"})[0], plain)

    def test_each_file_is_read_from_its_tree_under_either_setting(self):
        for env in (None, STRICT):
            with self.subTest(strict=bool(env)):
                found, _ = self.scan(env)
                by = {(p, r): (line, sev, msg) for p, r, line, sev, msg in found}
                self.assertNotIn(("nested.py", "JH208"), by)          # the tree knows whose return it is
                self.assertNotIn(("bom.py", "JH208"), by)             # and a byte-order mark does not hide the tree
                self.assertEqual(by[("real.py", "JH208")][:2], (10, "major"))
                self.assertIn("return in a finally block", by[("real.py", "JH208")][2])
                line, sev, msg = by[("temp.py", "JH201")]             # the cleanup of a temporary file, named as such
                self.assertEqual((line, sev), (13, "info"))
                self.assertIn("removing the temporary file", msg)


if __name__ == "__main__":
    unittest.main()
