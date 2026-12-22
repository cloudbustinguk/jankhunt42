"""The OWASP Benchmark scorer (tests/benchmark/owasp_python.py): counting, the score, and the baseline check, on a
made-up answer key (the benchmark itself is checked out only in CI)."""
import contextlib
import importlib.util
import io
import json
import os
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
_spec = importlib.util.spec_from_file_location("owasp_python", os.path.join(HERE, "benchmark", "owasp_python.py"))
bench = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(bench)

KEY = {
    "BenchmarkTest00001": ("cmdi", True),
    "BenchmarkTest00002": ("cmdi", True),
    "BenchmarkTest00003": ("cmdi", False),
    "BenchmarkTest00004": ("cmdi", False),
    "BenchmarkTest00005": ("xss", True),
    "BenchmarkTest00006": ("xss", False),
}


def finding(name, rule):
    return {"path": "testcode/%s.py" % name, "rule": rule, "line": 1}


class Score(unittest.TestCase):
    def test_found_minus_false_alarms(self):
        res = bench.score(KEY, [finding("BenchmarkTest00001", "JH103"), finding("BenchmarkTest00003", "JH103")])
        c = res["cmdi"]
        self.assertEqual((c["real"], c["safe"], c["found"], c["false_alarms"]), (2, 2, 1, 1))
        self.assertEqual(c["score"], 0.0)
        res = bench.score(KEY, [finding("BenchmarkTest00001", "JH103"), finding("BenchmarkTest00002", "JH103")])
        self.assertEqual(res["cmdi"]["score"], 1.0)

    def test_only_the_rules_that_answer_the_kind_count(self):
        res = bench.score(KEY, [finding("BenchmarkTest00001", "JH217"), finding("BenchmarkTest00002", "JH102")])
        self.assertEqual(res["cmdi"]["found"], 0)

    def test_two_findings_in_one_file_are_one_case(self):
        res = bench.score(KEY, [finding("BenchmarkTest00001", "JH103"), finding("BenchmarkTest00001", "JH103")])
        self.assertEqual(res["cmdi"]["found"], 1)

    def test_a_kind_no_rule_answers_scores_zero_and_is_listed(self):
        res = bench.score(KEY, [])
        self.assertEqual(res["xss"]["rules"], [])
        self.assertEqual(res["xss"]["score"], 0.0)
        self.assertIn("weakrand", res)                       # every kind the table knows is listed
        self.assertIn("none yet", bench.table(res))

    def test_files_outside_the_test_cases_are_ignored(self):
        res = bench.score(KEY, [{"path": "helpers/BenchmarkTest00001.pyc", "rule": "JH103"}])
        self.assertEqual(res["cmdi"]["found"], 0)


class Baseline(unittest.TestCase):
    def test_fewer_found_or_more_false_alarms_fail(self):
        base = {"cmdi": {"found": 1, "false_alarms": 1}}
        same = bench.score(KEY, [finding("BenchmarkTest00001", "JH103"), finding("BenchmarkTest00003", "JH103")])
        self.assertEqual(bench.regressions(same, base), [])
        fewer = bench.score(KEY, [finding("BenchmarkTest00003", "JH103")])
        self.assertEqual(len(bench.regressions(fewer, base)), 1)
        more = bench.score(KEY, [finding("BenchmarkTest00001", "JH103"), finding("BenchmarkTest00003", "JH103"),
                                 finding("BenchmarkTest00004", "JH103")])
        self.assertEqual(len(bench.regressions(more, base)), 1)
        better = bench.score(KEY, [finding("BenchmarkTest00001", "JH103"), finding("BenchmarkTest00002", "JH103")])
        self.assertEqual(bench.regressions(better, base), [])

    def test_a_kind_missing_from_the_run_fails(self):
        self.assertEqual(len(bench.regressions({}, {"cmdi": {"found": 0, "false_alarms": 0}})), 1)

    def test_answer_key_reads_the_newest_csv(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "expectedresults-0.1.csv"), "w") as fh:
                fh.write("# test name, category, real vulnerability, cwe\nBenchmarkTest00001,cmdi,true,78\n")
            with open(os.path.join(d, "expectedresults-0.2.csv"), "w") as fh:
                fh.write("# header\nBenchmarkTest00001,sqli,false,89\n")
            self.assertEqual(bench.answer_key(d), {"BenchmarkTest00001": ("sqli", False)})
            with open(os.path.join(d, "expectedresults-0.10.csv"), "w") as fh:
                fh.write("BenchmarkTest00001,xss,true,79\n")
            self.assertEqual(bench.answer_key(d), {"BenchmarkTest00001": ("xss", True)})     # 0.10 is after 0.2

    def test_the_committed_baseline_names_every_kind(self):
        with open(os.path.join(HERE, "benchmark", "owasp-python-baseline.json")) as fh:
            base = json.load(fh)
        self.assertEqual(set(base), set(bench.WAYS))
        for way, kinds in base.items():
            with self.subTest(way=way):
                self.assertEqual(set(kinds), set(bench.KINDS))
        # what the reading leaves out is never a real case, and never adds a safe one
        listed, fewer = base["as listed"], base["with --set-aside-fixed-text"]
        for kind in bench.KINDS:
            with self.subTest(kind=kind):
                self.assertEqual(listed[kind]["found"], fewer[kind]["found"])
                self.assertGreaterEqual(listed[kind]["false_alarms"], fewer[kind]["false_alarms"])


class TwoWays(unittest.TestCase):
    """The benchmark is scanned as a scan lists its findings, and with --set-aside-fixed-text; each has its baseline."""
    REAL, SAFE = "BenchmarkTest00001", "BenchmarkTest00003"

    def run_main(self, base, listed=(REAL, SAFE), fewer=(REAL,)):
        """main() on a scan that gives `listed`, or `fewer` when the switch is on it."""
        asked = []

        def scan(scanner, folder, options=()):
            asked.append(tuple(options))
            return [finding(name, "JH103") for name in (fewer if "--set-aside-fixed-text" in options else listed)]

        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "expectedresults-0.1.csv"), "w") as fh:
                fh.writelines("%s,%s,%s,0\n" % (name, kind, str(real).lower()) for name, (kind, real) in KEY.items())
            written = os.path.join(d, "baseline.json")
            argv = [d, "--write-baseline", written]
            if base is not None:
                with open(os.path.join(d, "base.json"), "w") as fh:
                    json.dump(base, fh)
                argv += ["--baseline", os.path.join(d, "base.json")]
            out = io.StringIO()
            with mock.patch.object(bench, "scan", scan), contextlib.redirect_stdout(out):
                code = bench.main(argv)
            with open(written) as fh:
                return code, out.getvalue(), json.load(fh), asked

    def test_each_way_is_scanned_and_written(self):
        code, out, wrote, asked = self.run_main(None)
        self.assertEqual((code, asked), (0, [(), ("--set-aside-fixed-text",)]))
        self.assertEqual(wrote["as listed"]["cmdi"], {"found": 1, "false_alarms": 1})
        self.assertEqual(wrote["with --set-aside-fixed-text"]["cmdi"], {"found": 1, "false_alarms": 0})
        for way in bench.WAYS:
            self.assertIn("### Findings %s\n" % way, out)

    def test_a_way_that_got_worse_fails_and_is_named(self):
        base = self.run_main(None)[2]
        self.assertEqual(self.run_main(base)[0], 0)
        for what, given in (("as listed", {"listed": (self.REAL, self.SAFE, "BenchmarkTest00004")}),
                            ("with --set-aside-fixed-text", {"fewer": (self.REAL, self.SAFE)}),
                            ("with --set-aside-fixed-text", {"fewer": ()})):
            with self.subTest(what=what, given=given):
                code, out, _wrote, _asked = self.run_main(base, **given)
                self.assertEqual(code, 1)
                worse = [line for line in out.split("\n") if line.startswith("- ")]
                self.assertEqual([line.split(",")[0] for line in worse], ["- " + what])

    def test_a_way_the_baseline_does_not_have_fails(self):
        base = self.run_main(None)[2]
        del base["as listed"]
        code, out, _wrote, _asked = self.run_main(base)
        self.assertEqual(code, 1)
        self.assertIn("- as listed: only in this run", out)

    def test_the_scan_is_given_the_options(self):
        asked = []

        def fake(cmd, **_kw):
            asked.append(cmd)
            return mock.Mock(stdout=b'{"findings": []}', stderr=b"", returncode=0)

        with mock.patch.object(bench.subprocess, "run", fake):
            for options in bench.WAYS.values():
                bench.scan("scanner", "folder", options)
        self.assertNotIn("--set-aside-fixed-text", asked[0])
        self.assertEqual(asked[1], asked[0] + ["--set-aside-fixed-text"])


if __name__ == "__main__":
    unittest.main()
