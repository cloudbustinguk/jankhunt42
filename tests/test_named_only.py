"""What only the second reading finds, where such findings were wrong too often: no finding, and never silent.

The report counts these places and says where they are. What the first reading finds there is reported as before."""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import _util  # noqa: F401  (puts scripts/ on the path)
import jh_core
import jh_render
import jh_rules
import test_same_program
import test_second_reading
from _util import CLI

QUERY = "def f(cur, name):\n    cur.execute(\"\"\"\n        SELECT id FROM pets\n        WHERE name = '%s'\n    \"\"\" % name)\n"
ONE_LINE = "def f(cur, name):\n    cur.execute(\"SELECT id FROM pets WHERE name = '%s'\" % name)\n"
SETTINGS = "f({\n  password:\n    '%s',\n});\n" % ("k3Jx9QpLw2" + "mZ7Rt")
HEADER = "h.setHeader(\n  'X-Api-Key',\n  '%s');\n" % ("k3Jx9QpLw2" + "mZ7Rt")


def examples(module):
    """Each (file name, text) in the tables of a test."""
    found, left = [], [v for k, v in vars(module).items() if k.isupper() and isinstance(v, (tuple, list, dict))]
    while left:
        x = left.pop()
        if isinstance(x, dict):
            left.extend(x.items())
        elif isinstance(x, (tuple, list)):
            if len(x) > 1 and isinstance(x[0], str) and isinstance(x[1], str) and re.fullmatch(r"[\w-]+\.[a-z]{1,5}", x[0]):
                found.append((x[0], x[1]))
            left.extend(v for v in x if isinstance(v, (tuple, list, dict)))
    return found


def scan(name, text, **options):
    return jh_rules.scan_sources([jh_core.source_from_text(name, name, text)], jh_rules.ScanOptions(**options))


def places(result):
    return result.set_aside.get("second_reading_not_reported")


class NamedNotReported(unittest.TestCase):
    def test_counted_with_its_check_language_and_place(self):
        result = scan("a.py", QUERY)
        self.assertEqual([f for f in result.findings if f.rule == "JH104"], [])
        self.assertEqual(places(result), {"count": 1, "checks": {"JH104 in Python": 1}, "paths": ["a.py:3"]})

    def test_said_in_the_report(self):
        lines = jh_render.set_aside_lines({"set_aside": scan("a.py", QUERY).set_aside})
        told = [text for label, text in lines if label == "NOT REPORTED"]
        self.assertEqual(len(told), 1)
        for word in ("JH104 in Python ×1", "a.py:3", "look at them"):
            self.assertIn(word, told[0])

    def test_what_the_first_reading_finds_is_reported(self):
        result = scan("a.py", ONE_LINE)
        self.assertEqual([f.line for f in result.findings if f.rule == "JH104"], [2])
        self.assertIsNone(places(result))

    def test_other_checks_and_languages_are_reported(self):
        for name, text, rule in (("a.go", "package a\nfunc f(id string) {\n\tdb.Query(\"SELECT * FROM users WHERE id = '\" +\n\t\tid + \"'\")\n}\n", "JH104"),
                                 ("a.py", "import os\nos.system(\n    'ls ' +\n    name)\n", "JH103")):
            with self.subTest(name=name):
                result = scan(name, text)
                self.assertTrue([f for f in result.findings if f.rule == rule])
                self.assertIsNone(places(result))

    def test_a_secret_that_shows_more_than_its_name_is_reported(self):
        for name, text, told in (("a.js", SETTINGS, False), ("a.js", HEADER, True)):
            with self.subTest(text=text):
                result = scan(name, text)
                self.assertEqual(bool([f for f in result.findings if f.rule == "JH101"]), told)
                self.assertEqual(places(result) is None, told)

    def test_nothing_is_silent(self):
        """Whatever the second reading finds in the examples of the other two tests is reported, or counted and named."""
        seen = 0
        for name, text in sorted(set(examples(test_second_reading) + examples(test_same_program))):
            with mock.patch.dict(jh_rules.SECOND_READING_NAMED_ONLY, clear=True):
                found = {(f.rule, f.line) for f in scan(name, text).findings}
            result = scan(name, text)
            told = {(f.rule, f.line) for f in result.findings}
            named = places(result) or {"count": 0, "checks": {}}
            with self.subTest(name=name, text=text):
                self.assertEqual(told - found, set())
                self.assertEqual({rule for rule, _ in found - told}, {check.split()[0] for check in named["checks"]})
                self.assertEqual(len(found - told), named["count"])
            seen += named["count"]
        self.assertGreater(seen, 20)

    def test_the_run_s_own_choices_come_first(self):
        for options in ({"rule_ids": {"JH101"}}, {"ignore_rule_ids": {"JH104"}}, {"min_severity": "critical"}):
            with self.subTest(options=options):
                self.assertIsNone(places(scan("a.py", QUERY, **options)))
        ignored = scan("a.py", QUERY.replace("def f", "# jankhunt42: ignore-file JH104\ndef f"), honor_suppressions=True)
        self.assertIsNone(places(ignored))
        self.assertEqual(ignored.set_aside["inline_ignore"], 1)

    def test_nothing_named_when_the_list_is_empty(self):
        with mock.patch.object(jh_rules, "SECOND_READING_NAMED_ONLY", {}):
            result = scan("a.py", QUERY)
        self.assertEqual([f.line for f in result.findings if f.rule == "JH104"], [3])
        self.assertIsNone(places(result))


@unittest.skipUnless(shutil.which("git"), "git unavailable")
class InAReview(unittest.TestCase):
    """The gate does not fail on such a place, the review names it, and only where the change is."""

    def git(self, *args):
        subprocess.run(["git", "-c", "user.name=fixture", "-c", "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false", *args],
                       cwd=self.root, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def review(self):
        done = subprocess.run([sys.executable, "-B", CLI, "review", ".", "--json", "--fail-on", "major"], cwd=self.root,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        return done.returncode, json.loads(done.stdout)

    def test_only_on_a_changed_line(self):
        with tempfile.TemporaryDirectory(prefix="jh-named-") as self.root:
            path = os.path.join(self.root, "a.py")
            self.git("init", "-q")
            with open(path, "w", encoding="utf-8") as out:
                out.write(QUERY)
            self.git("add", "-A")
            self.git("commit", "-qm", "a")
            with open(path, "a", encoding="utf-8") as out:
                out.write("\n\nA = 1\n")
            code, review = self.review()
            self.assertEqual(code, 0)
            self.assertNotIn("second_reading_not_reported", json.dumps(review))
            with open(path, "a", encoding="utf-8") as out:
                out.write(QUERY.replace("def f", "def g"))
            code, review = self.review()
            self.assertEqual(code, 0)
            self.assertIn('"JH104 in Python": 1', json.dumps(review))
            self.assertIn('"a.py:11"', json.dumps(review))


if __name__ == "__main__":
    unittest.main()
