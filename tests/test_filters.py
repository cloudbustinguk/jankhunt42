"""--rule and --category keep only what they name. A name nothing has is refused: a filter that matches nothing
lists nothing, and a run that lists nothing reads as clean. Names are read as --ignore-rule reads ids."""
import json
import os
import shutil
import tempfile
import unittest

from _util import run_cli

RULESET = {"schema_version": "jankhunt.ruleset.v1", "name": "acme-site-policy", "rules": [
    {"id": "ACME001", "title": "Internal hostname in code", "severity": "major", "category": "security",
     "message": "An internal hostname is written into the code.", "fix": "Read it from configuration.",
     "patterns": [r"\b[a-z0-9-]+\.corp\.acme\.internal\b"], "target": "raw", "files": ["*.py"],
     "examples": {"match": ['host = "db1.corp.acme.internal"'], "no_match": ["see acme.com"]}}]}


class Filters(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root = tempfile.mkdtemp(prefix="jh-rulefilter-")
        cls.outside = tempfile.mkdtemp(prefix="jh-rulefilter-site-")
        with open(os.path.join(cls.root, "run.py"), "w") as fh:
            fh.write('import os\nimport sqlite3\n\n\ndef go(db, name):\n    os.system("ls " + name)\n'
                     '    db.execute("SELECT * FROM t WHERE n = \'" + name + "\'")\n'
                     '    return "db1.corp.acme.internal"\n')
        cls.ruleset = os.path.join(cls.outside, "site.json")
        with open(cls.ruleset, "w") as fh:
            json.dump(RULESET, fh)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.root, True)
        shutil.rmtree(cls.outside, True)

    def rules(self, *extra):
        r = run_cli("scan", self.root, "--json", *extra)
        self.assertEqual(r.returncode, 0, r.stderr)
        return sorted({f["rule"] for f in json.loads(r.stdout)["findings"]})

    def categories(self, *extra):
        r = run_cli("scan", self.root, "--json", *extra)
        self.assertEqual(r.returncode, 0, r.stderr)
        return sorted({f["category"] for f in json.loads(r.stdout)["findings"]})

    def refused(self, why, *args):
        r = run_cli(*args)
        self.assertEqual(r.returncode, 2, r.stdout[:200])
        self.assertIn(why, r.stderr)
        self.assertEqual(r.stdout, "")                 # no report at all, least of all an empty one

    def test_the_filter_keeps_the_rules_it_names(self):
        self.assertTrue({"JH103", "JH104"} <= set(self.rules()))
        self.assertEqual(self.rules("--rule", "JH103"), ["JH103"])
        self.assertEqual(self.rules("--rule", "JH103", "--rule", "JH104"), ["JH103", "JH104"])

    def test_an_id_is_read_in_any_case_and_from_a_comma_list(self):
        self.assertEqual(self.rules("--rule", "jh103"), ["JH103"])
        self.assertEqual(self.rules("--rule", "jh103, JH104"), ["JH103", "JH104"])

    def test_an_id_no_rule_has_is_refused(self):
        self.refused("--rule: no such rule: JH999", "scan", self.root, "--json", "--rule", "JH999")
        self.refused("--rule: no such rule: JH999", "scan", self.root, "--rule", "JH103", "--rule", "JH999")
        self.refused("--rule: no such rule: JH999, NOPE", "scan", self.root, "--rule", "JH103,nope,jh999")
        self.refused("--rule: no such rule: JH999", "scan", self.root, "--sarif", "--rule", "JH999")

    def test_a_filter_naming_nothing_is_refused(self):
        # it must not turn into a scan with every rule, nor into one with none
        self.refused("--rule: expected a rule id", "scan", self.root, "--json", "--rule", ",")
        self.refused("--rule: expected a rule id", "scan", self.root, "--json", "--rule", " ")

    def test_a_rule_a_ruleset_adds_can_be_named_and_only_with_its_ruleset(self):
        self.assertEqual(self.rules("--ruleset", self.ruleset, "--rule", "acme001"), ["ACME001"])
        self.refused("--rule: no such rule: ACME001", "scan", self.root, "--json", "--rule", "ACME001")
        self.refused("--rule: no such rule: JH999", "scan", self.root, "--json", "--ruleset", self.ruleset,
                     "--rule", "JH999")
        self.refused("--rule: no such rule: JH999", "scan", self.root, "--json", "--ignore-rule", "JH101",
                     "--rule", "JH999")

    def test_an_imported_id_is_kept_as_written(self):
        # tool/ruleId is known only once an import is read; with none it matches nothing, and is not refused
        self.assertEqual(self.rules("--rule", "Semgrep/python.lang.Thing"), [])

    def test_review_refuses_it_too(self):
        self.refused("--rule: no such rule: JH999", "review", self.root, "--rule", "JH999")

    def test_a_category_keeps_its_findings_in_any_case_and_from_a_comma_list(self):
        self.assertEqual(self.categories("--category", "security"), ["security"])
        self.assertEqual(self.categories("--category", "Security"), ["security"])
        self.assertEqual(self.categories("--category", "tests, SECURITY"), ["security"])
        self.assertEqual(self.rules("--category", "security", "--rule", "jh104"), ["JH104"])

    def test_a_category_no_rule_has_is_refused(self):
        self.refused("--category: no such category: nope (there are: ", "scan", self.root, "--json", "--category", "nope")
        self.refused("--category: no such category: nope", "scan", self.root, "--category", "security,nope")
        self.refused("--category: no such category: nope", "scan", self.root, "--ruleset", self.ruleset,
                     "--category", "nope")
        self.refused("--category: no such category: nope", "review", self.root, "--category", "nope")
        self.refused("--category: no such category: nope", "rules", "--category", "nope")
        self.refused("--category: expected a category", "scan", self.root, "--json", "--category", ",")

    def test_the_category_of_imported_findings_is_known(self):
        self.assertEqual(self.categories("--category", "imported"), [])           # nothing imported here: none listed


if __name__ == "__main__":
    unittest.main()
