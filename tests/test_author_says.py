"""What the author's own say holds back is labelled, never silent: rules set aside by name say which switch did it
(--ignore-rule, --ignore-ci, a ruleset), and --ignore-ci says how many CI files no rule then checked. Invented
projects only."""
import json
import os
import shutil
import tempfile
import unittest

from _util import run_cli

WORKFLOW = """name: ci
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: some-org/an-action@main
"""


class IgnoreSources(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        for rel, text in {".github/workflows/ci.yml": WORKFLOW, ".github/workflows/two.yml": WORKFLOW,
                          "app.py": "try:\n    a()\nexcept ValueError:\n    pass  # optional input\n"}.items():
            path = os.path.join(self.tmp, rel)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(text)

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def scan(self, *extra):
        return json.loads(run_cli("scan", self.tmp, "--json", "--no-progress", *extra).stdout)

    def test_each_switch_is_named(self):
        aside = self.scan("--ignore-ci", "--ignore-rule", "JH502")["set_aside"]["ignored_rules"]
        self.assertEqual(aside["by"]["--ignore-rule"], ["JH502"])
        self.assertIn("JH417", aside["by"]["--ignore-ci"])
        self.assertNotIn("JH502", aside["by"]["--ignore-ci"])
        self.assertEqual(aside["ci_files_not_checked"], 2)
        md = run_cli("scan", self.tmp, "--md", "--no-progress", "--ignore-ci").stdout
        section = md.split("### Set aside in this run", 1)[1].split("\n## ", 1)[0]
        self.assertIn("by --ignore-ci: 2 CI file(s) read by no rule except the AI agent ones", section)

    def test_no_ci_count_without_ignore_ci(self):
        aside = self.scan("--ignore-rule", "JH502")["set_aside"]["ignored_rules"]
        self.assertEqual(aside["by"], {"--ignore-rule": ["JH502"]})
        self.assertNotIn("ci_files_not_checked", aside)

    def test_an_inline_ignore_names_its_rules(self):
        with open(os.path.join(self.tmp, "page.tsx"), "w", encoding="utf-8") as fh:
            fh.write("// jankhunt42: ignore JH204\n"
                     "export default function P({ q }: { q: string }) { console.log('debug', q); return q; }\n")
        aside = self.scan()["set_aside"]
        self.assertEqual(aside["inline_ignore"], 1)
        self.assertEqual(aside["inline_ignore_rules"], ["JH204"])
        md = run_cli("scan", self.tmp, "--md", "--no-progress").stdout
        self.assertIn("comments in the code (rules JH204), on the author's word", md)

    def test_a_commented_handler_is_reported_with_its_label(self):
        found = [f for f in self.scan()["findings"] if f["rule"] == "JH201"]
        self.assertEqual([(f["path"], f["line"], f["severity"]) for f in found], [("app.py", 3, "minor")])
        self.assertTrue(found[0]["message"].endswith("A comment here says this is deliberate; the comment was not checked."))


if __name__ == "__main__":
    unittest.main()
