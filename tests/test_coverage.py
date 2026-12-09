"""review --coverage FILE and --min-new-coverage N: of the lines a change adds, how many a coverage report lists as
executable, and how many of those ran.

Every coverage report here is invented, written from the documented Cobertura and LCOV formats; none was produced
by a coverage tool."""
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from unittest import mock

import _util  # noqa: F401  (puts scripts/ on the path)
from _util import run_cli
import jh_coverage

BEFORE = {
    "src/calc.py": "def a(x):\n    return x\n",
    "src/util.py": "def u():\n    return 2\n",
    "lib/util.py": "def w():\n    return 4\n",
}
AFTER = {
    # added: 3-12; listed below as executable: 5, 7, 8, 11, 12 (6 is a comment, 3-4, 9-10 blank)
    "src/calc.py": "def a(x):\n    return x\n\n\ndef b(x):\n    # a comment\n    y = x + 1\n    return y\n\n\n"
                   "def c(x):\n    return x * 2\n",
    # added: 3-5
    "src/util.py": "def u():\n    return 2\n\ndef v():\n    return 3\n",
    "NOTES.md": "notes\n",
}
CALC = {1: 1, 2: 1, 5: 1, 7: 1, 8: 1, 11: 1, 12: 0}
UTIL = {1: 1, 2: 1, 4: 1, 5: 0}


def cobertura(classes, sources=(), doctype="", extra=""):
    """classes: {filename: {line: hits}}"""
    body = "".join(
        '<class name="c%d" filename="%s" line-rate="0" branch-rate="0" complexity="0"><methods/><lines>%s</lines>'
        '</class>' % (n, name, "".join('<line number="%d" hits="%d"/>' % kv for kv in sorted(lines.items())))
        for n, (name, lines) in enumerate(classes.items()))
    src = "".join("<source>%s</source>" % s for s in sources)
    return ('<?xml version="1.0" ?>\n%s<coverage version="7.18.0" timestamp="1" lines-valid="0" lines-covered="0" '
            'line-rate="0" branches-covered="0" branches-valid="0" branch-rate="0" complexity="0">%s'
            '<sources>%s</sources><packages><package name="p" line-rate="0" branch-rate="0" complexity="0"><classes>%s'
            '</classes></package></packages></coverage>\n' % (doctype, extra, src, body))


def lcov(records, terminate=True):
    out = ["TN:"]
    for name, lines in records.items():
        out.append("SF:%s" % name)
        out += ["DA:%d,%d" % kv for kv in sorted(lines.items())]
        out += ["LF:%d" % len(lines), "LH:%d" % sum(1 for h in lines.values() if h)]
        if terminate:
            out.append("end_of_record")
    return "\n".join(out) + "\n"


@unittest.skipUnless(shutil.which("git"), "git not installed")
class Repo(unittest.TestCase):
    """A repository with one commit of BEFORE and one of AFTER; coverage reports are written outside it."""

    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="jh-cov-root-")
        self.out = tempfile.mkdtemp(prefix="jh-cov-out-")
        self.addCleanup(shutil.rmtree, self.root, True)
        self.addCleanup(shutil.rmtree, self.out, True)
        self.files(BEFORE)
        self.git("init", "-q")
        self.git("add", "-A")
        self.git("commit", "-qm", "one")
        self.files(AFTER)
        self.git("add", "-A")
        self.git("commit", "-qm", "two")
        self.n = 0

    def git(self, *args):
        env = dict(os.environ, GIT_AUTHOR_NAME="fixture", GIT_AUTHOR_EMAIL="fixture@example.invalid",
                   GIT_COMMITTER_NAME="fixture", GIT_COMMITTER_EMAIL="fixture@example.invalid",
                   GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1")
        subprocess.run(["git", "-C", self.root] + list(args), check=True, capture_output=True, env=env)

    def files(self, mapping):
        for rel, text in mapping.items():
            path = os.path.join(self.root, rel)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w") as fh:
                fh.write(text)

    def report(self, text, where=None, name=None):
        self.n += 1
        path = os.path.join(where or self.out, name or "coverage%d.txt" % self.n)
        with open(path, "wb" if isinstance(text, bytes) else "w") as fh:
            fh.write(text)
        return path

    def review(self, *extra, reports=(), fmt="--json", code=(0, 1)):
        args = ["review", self.root, "--base", "HEAD~1", fmt]
        for path in reports:
            args += ["--coverage", path]
        r = run_cli(*args, *extra)
        self.assertIn(r.returncode, code, r.stderr + r.stdout[-2000:])
        return r

    def coverage(self, *texts, extra=()):
        r = self.review(*extra, reports=[self.report(t) for t in texts])
        return json.loads(r.stdout)["coverage"]

    def refused(self, text, needle, *extra):
        r = run_cli("review", self.root, "--base", "HEAD~1", "--json", "--coverage",
                    text if extra == ("given",) else self.report(text))
        self.assertEqual(r.returncode, 2, r.stdout[-500:])
        self.assertIn("coverage:", r.stderr)
        self.assertIn(needle, r.stderr)


class Measure(Repo):
    def test_added_lines_executable_and_run(self):
        cov = self.coverage(cobertura({"src/calc.py": CALC}), lcov({"src/util.py": UTIL}))
        files = {f["path"]: f for f in cov["files"]}
        self.assertEqual({k: (v["added"], v["executable"], v["covered"], v.get("uncovered")) for k, v in files.items()},
                         {"src/calc.py": (10, 5, 4, "12"), "src/util.py": (3, 2, 1, "5")})
        self.assertEqual((cov["measured"], cov["added_lines"], cov["executable"], cov["covered"], cov["share"]),
                         (True, 13, 7, 5, 71.4))
        self.assertEqual(cov["no_coverage_data"], ["NOTES.md"])
        self.assertEqual([r["format"] for r in cov["reports"]], ["cobertura", "lcov"])
        self.assertEqual([len(r["sha256"]) for r in cov["reports"]], [64, 64])

    def test_a_report_is_named_without_the_folders_around_it(self):
        path = self.report(lcov({"src/util.py": UTIL}))
        r = self.review(reports=[path])
        self.assertEqual(json.loads(r.stdout)["coverage"]["reports"][0]["file"], os.path.basename(path))
        self.assertNotIn(self.out, self.review(reports=[path], fmt="--sarif").stdout)

    def test_a_changed_file_no_report_names_is_counted_neither_way(self):
        cov = self.coverage(cobertura({"src/calc.py": CALC}))
        self.assertEqual(cov["no_coverage_data"], ["NOTES.md", "src/util.py"])
        self.assertEqual((cov["executable"], cov["covered"]), (5, 4))

    def test_nothing_to_measure_is_never_a_share(self):
        cov = self.coverage(cobertura({"src/calc.py": {1: 1, 2: 1}}))       # only unchanged lines are executable
        self.assertEqual((cov["measured"], cov["executable"], cov["share"]), (False, 0, None))
        self.assertEqual(cov["files"][0]["share"], None)
        for fmt in ("--md", "--summary", "--brief"):
            with self.subTest(fmt=fmt):
                out = self.review(reports=[self.report(cobertura({"src/calc.py": {1: 1}}))], fmt=fmt).stdout
                self.assertIn("nothing to measure", out)
                self.assertNotIn("100", out.split("Coverage of added lines")[-1].split("coverage of added")[-1][:600])

    def test_a_named_file_with_no_lines_is_matched_with_nothing_to_measure(self):
        cov = self.coverage(cobertura({"src/calc.py": {}}))
        self.assertEqual([(f["path"], f["executable"]) for f in cov["files"]], [("src/calc.py", 0)])
        self.assertNotIn("src/calc.py", cov["no_coverage_data"])

    def test_reports_are_merged_line_by_line(self):
        first = lcov({"src/calc.py": {5: 1, 7: 0, 8: 0}})
        second = cobertura({"src/calc.py": {7: 3, 11: 0}})
        cov = self.coverage(second, first)                        # a later report never lowers an earlier count
        self.assertEqual((cov["files"][0]["executable"], cov["files"][0]["covered"], cov["files"][0]["uncovered"]),
                         (4, 2, "8, 11"))

    def test_a_methods_own_lines_are_not_read(self):
        xml = cobertura({"src/calc.py": {5: 0}}).replace(
            "<methods/>", '<methods><method name="b" signature="" line-rate="1" branch-rate="0"><lines>'
                          '<line number="7" hits="1"/><line number="5" hits="9"/></lines></method></methods>')
        cov = self.coverage(xml)
        self.assertEqual((cov["executable"], cov["covered"]), (1, 0))

    def test_a_report_never_changes_a_finding_or_the_score(self):
        self.files({"src/util.py": AFTER["src/util.py"] + "password = \"Kq7Lm2Xv9Pz4AbCd\"\n"})
        self.git("commit", "-qam", "three")
        plain = json.loads(self.review().stdout)
        with_cov = json.loads(self.review(reports=[self.report(lcov({"src/util.py": {6: 0}}))]).stdout)
        pick = lambda d: [(f["rule"], f["path"], f["line"], f["severity"]) for f in d["findings"]]
        self.assertTrue(pick(plain))
        self.assertEqual(pick(plain), pick(with_cov))
        self.assertEqual(plain["summary"]["jank"]["score"], with_cov["summary"]["jank"]["score"])


class Paths(Repo):
    def matched(self, text):
        cov = self.coverage(text)
        return sorted(f["path"] for f in cov["files"]), cov["reports"][0]

    def test_as_written_relative_or_absolute_inside_the_folder(self):
        for name in ("src/calc.py", "./src/calc.py", os.path.join(self.root, "src", "calc.py"),
                     os.path.realpath(self.root) + "/src/calc.py"):
            with self.subTest(name=name):
                self.assertEqual(self.matched(lcov({name: CALC}))[0], ["src/calc.py"])

    def test_under_a_source_root(self):
        self.assertEqual(self.matched(cobertura({"calc.py": CALC}, sources=[self.root + "/src"]))[0], ["src/calc.py"])
        self.assertEqual(self.matched(cobertura({"calc.py": CALC}, sources=["/elsewhere", "src"]))[0], ["src/calc.py"])

    def test_a_source_root_decides_before_an_ending(self):
        self.files({"pkg/src/util.py": "def p():\n    return 1\n\ndef q():\n    return 2\n"})
        self.git("add", "-A")
        self.git("commit", "-qm", "three")
        xml = cobertura({"util.py": {4: 1, 5: 0}}, sources=[self.root + "/pkg/src"])
        r = self.review("--base", "HEAD~2", reports=[self.report(xml)])
        files = json.loads(r.stdout)["coverage"]["files"]
        self.assertEqual([(f["path"], f["covered"], f["uncovered"]) for f in files], [("pkg/src/util.py", 1, "5")])

    def test_by_a_path_ending_two_parts_or_more(self):
        for name in ("/home/runner/work/proj/src/calc.py", "C:\\agent\\_work\\1\\s\\src\\calc.py", "../x/src/calc.py"):
            with self.subTest(name=name):
                self.assertEqual(self.matched(lcov({name: CALC}))[0], ["src/calc.py"])
        self.assertEqual(self.matched(cobertura({"calc.py": CALC}, sources=["/ci/proj/src/"]))[0], ["src/calc.py"])

    def test_one_part_never_matches_by_ending(self):
        paths, rep = self.matched(lcov({"calc.py": CALC, "/ci/other/calc.py": CALC}))
        self.assertEqual(paths, [])
        self.assertEqual(rep["entries_for_files_not_changed"], 2)

    def test_an_ending_two_changed_files_share_is_not_matched(self):
        self.files({"lib/util.py": "def w():\n    return 4\n\ndef x():\n    return 5\n"})
        self.git("commit", "-qam", "three")
        r = self.review("--base", "HEAD~2", reports=[self.report(lcov({"/ci/py/util.py": {4: 1}}))])
        cov = json.loads(r.stdout)["coverage"]
        self.assertEqual(cov["reports"][0]["entries_for_files_not_changed"], 1)       # py/util.py: one part agrees
        r = self.review("--base", "HEAD~2", reports=[self.report(lcov({"/ci/proj/src/util.py": UTIL,
                                                                       "/ci/proj/src/calc.py": CALC}))])
        cov = json.loads(r.stdout)["coverage"]
        self.assertEqual(sorted(f["path"] for f in cov["files"]), ["src/calc.py", "src/util.py"])

    def test_ambiguous_endings_are_listed(self):
        self.files({"pkg/src/util.py": "def p():\n    return 1\n"})
        self.git("add", "-A")
        self.git("commit", "-qm", "three")
        # /ci/pkg/src/util.py is src/util.py under /ci/pkg, or pkg/src/util.py under /ci: either could be meant
        r = self.review("--base", "HEAD~2", reports=[self.report(lcov({"/ci/pkg/src/util.py": UTIL}))])
        cov = json.loads(r.stdout)["coverage"]
        self.assertEqual(cov["files"], [])
        nm = cov["reports"][0]["not_matched"]
        self.assertEqual(len(nm), 1)
        self.assertIn("ends like more than one changed file", nm[0]["reason"])
        self.assertIn("src/util.py", cov["no_coverage_data"])
        # /ci/src/util.py can only be src/util.py: pkg/src/util.py would need pkg in the path
        r = self.review("--base", "HEAD~2", reports=[self.report(lcov({"/ci/src/util.py": UTIL}))])
        self.assertEqual([f["path"] for f in json.loads(r.stdout)["coverage"]["files"]], ["src/util.py"])

    def test_two_entries_ending_like_one_changed_file_are_listed(self):
        cov = self.coverage(lcov({"/ci/a/src/calc.py": CALC, "/ci/b/src/calc.py": CALC}))
        self.assertEqual(cov["files"], [])
        self.assertEqual(len(cov["reports"][0]["not_matched"]), 2)
        self.assertIn("src/calc.py", cov["no_coverage_data"])

    def test_an_exact_entry_wins_and_the_ending_entry_is_listed(self):
        cov = self.coverage(lcov({"src/calc.py": CALC, "/vendor/x/src/calc.py": {12: 1}}))
        self.assertEqual((cov["files"][0]["covered"], cov["files"][0]["uncovered"]), (4, "12"))
        self.assertIn("names src/calc.py by its path", cov["reports"][0]["not_matched"][0]["reason"])

    def test_two_source_roots_giving_two_changed_files_are_listed(self):
        cov = self.coverage(cobertura({"util.py": UTIL}, sources=[self.root + "/src", self.root + "/lib"]))
        self.files({"lib/util.py": "def w():\n    return 4\n\ndef x():\n    return 5\n"})
        self.git("commit", "-qam", "three")
        r = self.review("--base", "HEAD~2", reports=[self.report(cobertura({"util.py": UTIL},
                                                                           sources=[self.root + "/src",
                                                                                    self.root + "/lib"]))])
        cov = json.loads(r.stdout)["coverage"]
        self.assertIn("more than one source root", cov["reports"][0]["not_matched"][0]["reason"])

    def test_a_path_leaving_the_folder_is_not_taken_as_written(self):
        self.assertEqual(jh_coverage._relative_to("../src/calc.py", ["/r"]), None)
        self.assertEqual(jh_coverage._relative_to("/r/../etc/src/calc.py", ["/r"]), None)
        self.assertEqual(jh_coverage._relative_to("/r/src/calc.py", ["/r"]), "src/calc.py")


class Gate(Repo):
    def reports(self):
        return [self.report(cobertura({"src/calc.py": CALC})), self.report(lcov({"src/util.py": UTIL}))]

    def test_below_the_minimum_fails_naming_the_lowest_files_first(self):
        r = self.review("--min-new-coverage", "72", reports=self.reports(), code=(1,))
        d = json.loads(r.stdout)
        gate = d["review"]["gate"]
        self.assertEqual((gate["result"], gate["failed_by"], gate["coverage_result"]),
                         ("fail", ["min-new-coverage"], "fail"))
        reason = gate["reasons"][0]
        self.assertIn("lowest first:", reason)       # the wording references/gate.md shows a reader
        self.assertIn("5 of 7 executable added lines ran (71.4%), below 72%", reason)
        self.assertLess(reason.index("src/util.py (1 of 2; not run: 5)"), reason.index("src/calc.py (4 of 5; not run: 12)"))

    def test_at_the_minimum_passes(self):
        self.files({"src/util.py": BEFORE["src/util.py"] + "\ndef v():\n    return 3\n"})
        r = self.review("--min-new-coverage", "80", reports=[self.report(cobertura({"src/calc.py": CALC}))])
        self.assertEqual(json.loads(r.stdout)["review"]["gate"]["result"], "pass")        # 4 of 5 is 80
        self.review("--min-new-coverage", "80.1", reports=[self.report(cobertura({"src/calc.py": CALC}))], code=(1,))
        self.review("--min-new-coverage", "0", reports=[self.report(cobertura({"src/calc.py": {5: 0}}))], code=(0,))

    def test_the_share_is_never_rounded_up_to_the_minimum(self):
        self.assertEqual(jh_coverage.share_text(2, 3), "66.6")
        self.assertEqual(jh_coverage.share_text(999, 1000), "99.9")
        self.assertEqual(jh_coverage.share_text(1999, 2000), "99.9")

    def test_nothing_measured_does_not_fail_and_says_so(self):
        r = self.review("--min-new-coverage", "90", reports=[self.report(lcov({"src/calc.py": {1: 1}}))], code=(0,))
        d = json.loads(r.stdout)
        self.assertEqual((d["review"]["gate"]["result"], d["coverage"]["gate"]["result"]), ("pass", "nothing measured"))
        self.assertIn("measured nothing", d["coverage"]["gate"]["text"])
        md = self.review("--min-new-coverage", "90", reports=[self.report(lcov({"src/calc.py": {1: 1}}))], fmt="--md")
        self.assertIn("measured nothing", md.stdout)

    def test_without_the_option_coverage_decides_nothing(self):
        r = self.review(reports=[self.report(lcov({"src/calc.py": {5: 0, 7: 0}}))], code=(0,))
        d = json.loads(r.stdout)
        self.assertEqual(d["review"]["gate"], {"fail_on": None, "result": "pass", "reasons": []})
        self.assertNotIn("gate", d["coverage"])

    def test_with_fail_on_each_gate_says_which_failed(self):
        self.files({"src/util.py": AFTER["src/util.py"] + "password = \"Kq7Lm2Xv9Pz4AbCd\"\n"})
        self.git("commit", "-qam", "three")
        r = self.review("--base", "HEAD~2", "--fail-on", "major", "--min-new-coverage", "95",
                        reports=self.reports(), code=(1,))
        gate = json.loads(r.stdout)["review"]["gate"]
        self.assertEqual(gate["failed_by"], ["fail-on", "min-new-coverage"])
        self.assertTrue(gate["reasons"][0].startswith("--fail-on major: "))
        self.assertTrue(gate["reasons"][1].startswith("--min-new-coverage 95: "))
        r = self.review("--base", "HEAD~2", "--fail-on", "major", "--min-new-coverage", "10", reports=self.reports(),
                        code=(1,))
        self.assertEqual(json.loads(r.stdout)["review"]["gate"]["failed_by"], ["fail-on"])
        r = self.review("--base", "HEAD~2", "--fail-on", "blocker", "--min-new-coverage", "10", reports=self.reports(),
                        code=(0,))
        self.assertEqual(json.loads(r.stdout)["review"]["gate"]["failed_by"], [])

    def test_the_options_are_checked(self):
        report = self.report(lcov({"src/util.py": UTIL}))
        for extra in (["--min-new-coverage", "50"], ["--min-new-coverage", "101", "--coverage", report],
                      ["--min-new-coverage", "-1", "--coverage", report],
                      ["--min-new-coverage", "nan", "--coverage", report]):
            with self.subTest(extra=extra):
                r = run_cli("review", self.root, "--base", "HEAD~1", "--json", *extra)
                self.assertEqual(r.returncode, 2)
                self.assertEqual(r.stdout, "")
        r = run_cli("review", self.root, "--base", "HEAD~1", "--min-new-coverage", "50")
        self.assertIn("needs --coverage", r.stderr)


class Refused(Repo):
    """A file that is neither format, or breaks a bound, stops the review with exit code 2 and a reason."""

    def test_neither_format(self):
        self.refused('{"coverage": 1}', "neither a Cobertura XML nor an LCOV")
        self.refused("hello\nSF:x\n", "neither a Cobertura XML nor an LCOV")
        self.refused("", "neither")
        self.refused('<?xml version="1.0"?><report/>', "not a Cobertura report")
        self.refused("<coverage><packages>", "not well-formed XML")
        self.refused(os.path.join(self.out, "missing.xml"), "cannot read", "given")
        self.refused(self.out, "is not a regular file", "given")
        self.refused(b"SF:src/calc.py\nDA:5,1\n\xff\nend_of_record\n", "not UTF-8")

    def test_entities_and_dtds(self):
        laughs = ('<?xml version="1.0"?>\n<!DOCTYPE coverage [<!ENTITY a "aaaaaaaaaa"><!ENTITY b "&a;&a;&a;&a;&a;&a;'
                  '&a;&a;&a;&a;"><!ENTITY c "&b;&b;&b;&b;&b;&b;&b;&b;&b;&b;">]>\n<coverage><sources><source>&c;'
                  '</source></sources></coverage>')
        self.refused(laughs, "internal subset")
        external = ('<?xml version="1.0"?>\n<!DOCTYPE coverage [<!ENTITY x SYSTEM "file:///etc/passwd">]>\n'
                    '<coverage><sources><source>&x;</source></sources></coverage>')
        self.refused(external, "internal subset")
        self.refused('<?xml version="1.0"?>\n<coverage><sources><source>&x;</source></sources></coverage>',
                     "not well-formed XML")
        param = '<?xml version="1.0"?>\n<!DOCTYPE coverage [<!ENTITY % p SYSTEM "http://example.invalid/x"> %p;]><coverage/>'
        self.refused(param, "internal subset")
        skipped = ('<?xml version="1.0"?>\n<!DOCTYPE coverage SYSTEM "http://example.invalid/c.dtd">\n'
                   '<coverage><sources><source>&x;</source></sources></coverage>')
        self.refused(skipped, "refers to an entity")

    def test_a_plain_doctype_is_read_and_never_fetched(self):
        doctype = '<!DOCTYPE coverage SYSTEM "http://cobertura.sourceforge.net/xml/coverage-04.dtd">\n'
        with mock.patch("urllib.request.urlopen", side_effect=AssertionError("fetched")):
            report = jh_coverage.load(self.report(cobertura({"src/calc.py": CALC}, doctype=doctype)), lambda n: True)
        self.assertEqual(report.entries["src/calc.py"][12], 0)
        cov = self.coverage(cobertura({"src/calc.py": CALC}, doctype=doctype))
        self.assertEqual(cov["covered"], 4)

    def test_deep_nesting_and_huge_attributes(self):
        deep = "<coverage>" + "<x>" * (jh_coverage.MAX_DEPTH + 5) + "</x>" * (jh_coverage.MAX_DEPTH + 5) + "</coverage>"
        self.refused(deep, "nested deeper than")
        self.refused('<coverage><packages a="%s"/></coverage>' % ("x" * (jh_coverage.MAX_ATTR + 1)), "attribute over")
        self.refused("<coverage><sources><source>%s</source></sources></coverage>" % ("y" * (jh_coverage.MAX_ATTR + 1)),
                     "source root over")
        self.refused("SF:%s\nend_of_record\n" % ("z" * jh_coverage.MAX_TEXT_LINE), "line over")

    def test_counts_over_a_bound(self):
        path = self.report(lcov({"a/%d.py" % n: {1: 1} for n in range(5)}))
        with mock.patch.object(jh_coverage, "MAX_ENTRIES", 3):
            with self.assertRaises(jh_coverage.CoverageRefused) as caught:
                jh_coverage.load_all([path])
        self.assertIn("more than 3 files", str(caught.exception))
        with mock.patch.object(jh_coverage, "MAX_LINE_ENTRIES", 6):
            with self.assertRaises(jh_coverage.CoverageRefused) as caught:
                jh_coverage.load_all([path, path])
        self.assertIn("more than 6 line entries", str(caught.exception))
        with mock.patch.object(jh_coverage, "MAX_BYTES", 10):
            with self.assertRaises(jh_coverage.CoverageRefused) as caught:
                jh_coverage.load_all([path])
        self.assertIn("over 10 bytes", str(caught.exception))
        paths = [self.report(lcov({})) for _ in range(jh_coverage.MAX_FILES + 1)]
        r = run_cli("review", self.root, "--base", "HEAD~1", *[a for p in paths for a in ("--coverage", p)])
        self.assertEqual(r.returncode, 2)
        self.assertIn("at most %d --coverage files" % jh_coverage.MAX_FILES, r.stderr)


class HostileLcov(Repo):
    def test_numbers_that_are_not_counts_are_malformed(self):
        text = ("SF:src/calc.py\nDA:5,99999999999999999999\nDA:7,-1\nDA:8,1\nDA:0,1\nDA:11,1e3\nDA:12,0,abc\n"
                "DA:%d,1\nDA:x\nDA:11,٣\nend_of_record\n" % (jh_coverage.MAX_LINE + 1))
        cov = self.coverage(text)
        self.assertEqual((cov["executable"], cov["covered"]), (2, 1))           # 8 ran, 12 did not
        self.assertEqual(cov["reports"][0]["malformed_entries"], 7)

    def test_an_unterminated_record_is_not_read(self):
        cov = self.coverage(lcov({"src/calc.py": CALC}, terminate=False))
        self.assertEqual(cov["files"], [])
        self.assertEqual(cov["reports"][0]["unterminated_records"], 1)
        self.assertIn("src/calc.py", cov["no_coverage_data"])
        text = "SF:src/calc.py\nDA:5,1\nSF:src/util.py\nDA:4,1\nend_of_record\n"
        cov = self.coverage(text)
        self.assertEqual([f["path"] for f in cov["files"]], ["src/util.py"])
        self.assertEqual(cov["reports"][0]["unterminated_records"], 1)

    def test_a_path_over_the_bound_is_malformed(self):
        cov = self.coverage("SF:/%s/src/calc.py\nDA:5,1\nend_of_record\n" % ("a" * jh_coverage.MAX_PATH))
        self.assertEqual((cov["files"], cov["reports"][0]["malformed_entries"]), ([], 1))

    def test_lines_outside_a_record_are_malformed(self):
        cov = self.coverage("TN:\nDA:5,1\nend_of_record\nnot a tag\nSF:src/calc.py\nDA:5,1\nend_of_record\n")
        self.assertEqual(cov["reports"][0]["malformed_entries"], 3)
        self.assertEqual(cov["covered"], 1)


class Outputs(Repo):
    def test_every_output_shows_the_counts(self):
        reports = [self.report(cobertura({"src/calc.py": CALC})), self.report(lcov({"src/util.py": UTIL}))]
        expected = "5 of 7 executable added lines ran (71.4%)"
        for fmt in ("--md", "--summary", "--brief"):
            with self.subTest(fmt=fmt):
                out = self.review(reports=reports, fmt=fmt).stdout
                self.assertIn(expected, out)
                self.assertIn("no coverage data for 1 changed file(s), counted neither way: NOTES.md", out)
        md = self.review(reports=reports, fmt="--md").stdout
        self.assertIn("| `src/util.py` | 3 | 2 | 1 | 50.0% | 5 |", md)
        self.assertIn("Branch coverage is not read", md)
        sarif = json.loads(self.review(reports=reports, fmt="--sarif").stdout)
        self.assertEqual(sarif["runs"][0]["properties"]["coverage"]["covered"], 5)
        import jh_review
        data = json.loads(self.review(reports=reports).stdout)
        tty = jh_review.tty(dict(data["review"], root="r"), no_color=True)
        self.assertIn("coverage: " + expected, tty)

    def test_without_coverage_nothing_changes_shape(self):
        d = json.loads(self.review().stdout)
        self.assertNotIn("coverage", d)
        self.assertNotIn("coverage", d["review"])
        self.assertEqual(set(d["review"]["gate"]), {"fail_on", "result", "reasons"})
        for fmt in ("--md", "--summary", "--brief"):
            with self.subTest(fmt=fmt):
                self.assertNotIn("overage of added", self.review(fmt=fmt).stdout)
        sarif = json.loads(self.review(fmt="--sarif").stdout)
        self.assertNotIn("coverage", sarif["runs"][0].get("properties") or {})

    def test_the_scan_id_records_the_reports(self):
        plain = json.loads(self.review().stdout)["scan_id"]
        one = json.loads(self.review(reports=[self.report(lcov({"src/util.py": UTIL}))]).stdout)["scan_id"]
        other = json.loads(self.review(reports=[self.report(lcov({"src/util.py": {4: 0}}))]).stdout)["scan_id"]
        self.assertEqual(len({plain, one, other}), 3)

    def test_a_report_inside_the_folder_is_neither_reviewed_nor_measured(self):
        path = self.report(lcov({"src/util.py": UTIL}), where=self.root, name="lcov.info")
        r = run_cli("review", self.root, "--json", "--coverage", path)
        d = json.loads(r.stdout)
        self.assertNotIn("lcov.info", d["review"]["scope"]["reviewed_files"])
        self.assertNotIn("lcov.info", d["coverage"]["no_coverage_data"])

    def test_report_paths_are_shown_safely(self):
        self.files({"pkg/src/util.py": "def p():\n    return 1\n"})
        self.git("add", "-A")
        self.git("commit", "-qm", "three")
        name = "/ci/\x1b[31m/pkg/src/util.py"
        r = self.review("--base", "HEAD~2", reports=[self.report(lcov({name: UTIL}))], fmt="--md")
        self.assertNotIn("\x1b", r.stdout)
        self.assertIn("not matched:", r.stdout)


class Units(unittest.TestCase):
    def test_ranges(self):
        self.assertEqual(jh_coverage.ranges([9, 3, 4, 5, 7]), "3-5, 7, 9")
        self.assertEqual(jh_coverage.ranges([]), "")
        self.assertEqual(jh_coverage.ranges([1]), "1")

    def test_detect(self):
        self.assertEqual(jh_coverage.detect(b"\xef\xbb\xbf  <?xml version='1.0'?><coverage/>"), "cobertura")
        self.assertEqual(jh_coverage.detect(b"\nTN:\nSF:a\n"), "lcov")
        self.assertEqual(jh_coverage.detect(b"SF:a\n"), "lcov")
        self.assertEqual(jh_coverage.detect(b"DA:1,1\n"), "")
        self.assertEqual(jh_coverage.detect(b"mode: set\n"), "")


if __name__ == "__main__":
    unittest.main()
