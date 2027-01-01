"""A file that a check did not read in full fails the App's gate as it fails the command line's; a judged level that no
line of the change supports says so; and a minimum of coverage that is met exactly is met. No network: the App's tests'
own stand-in for the GitHub API, and the judge's stand-in answers."""
import os
import unittest

from _util import run_cli
import jh_app
import jh_coverage
import jh_judge
import test_app as t
from test_judge import answer, reply, run_judge

FLOW = "on: push\njobs:\n  a:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: echo hi\n"
STOPS = "a0: &a0 [x, x, x]\n" + "".join("a%d: &a%d [*a%d, *a%d, *a%d]\n" % (i, i, i - 1, i - 1, i - 1) for i in range(1, 30))


def setUpModule():
    t.setUpModule()


def tearDownModule():
    t.tearDownModule()


@t.needs_stand_in
class StoppedCheck(t.StandInCase):
    def test_the_app_and_the_command_line_give_the_same_verdict(self):
        repo = t.Repo(self.stand_in)
        for number, text, want, code in ((1, FLOW, "success", 0), (2, STOPS + FLOW, "failure", 1)):
            with self.subTest(number=number):
                head = repo.commit({".github/workflows/x.yml": text}, "w", branch="b%d" % number)
                repo.pull(number, head, title="Add a workflow", head_ref="b%d" % number)
                self.reviewer().review_number(t.INSTALLATION, t.REPO, number)
                run = self.last_run()
                tree = os.path.join(self.tmp, "tree%d" % number)
                t.git(repo.work, "worktree", "add", "-q", "--detach", tree, head)
                proc = run_cli("review", tree, "--base", repo.base, "--json", "--fail-on", "major", "--no-inline-ignore")
                self.assertEqual((run["conclusion"], proc.returncode), (want, code))
                self.assertEqual("1 file(s) could not be followed to their end" in run["output"]["title"], bool(code))

    def test_a_check_that_stopped_with_an_error_and_a_file_that_was_not_followed(self):
        failed = {"count": 2, "paths": ["a.yml", "b.py"], "rules": ["JH101"], "not_read_in_full": {"count": 1, "paths": ["b.py"]}}
        for aside, words in ((failed, ("could not be followed to their end, including `b.py`", "stop with an error, including `a.yml`")),
                             (dict(failed, count=1, paths=["b.py"]), ("could not be followed to their end, including `b.py`",)),
                             ({"count": 1, "paths": ["a.yml"], "rules": ["JH101"]}, ("stop with an error, including `a.yml`",))):
            with self.subTest(words=words):
                verdict = jh_app.gate_verdict(t.report([], set_aside={"checks_failed": aside}), jh_app.review_options({}))
                self.assertEqual(len(verdict["reasons"]), 1)
                self.assertEqual([w in verdict["reasons"][0] for w in words], [True] * len(words))

    def test_what_a_report_holds_back_has_a_name_here(self):
        for key in ("files_read_in_brief", "files_partly_unreadable", "files_not_checked_as_code", "secrets_called_examples", "checks_failed"):
            with self.subTest(key=key):
                self.assertNotIn("_", jh_app.ASIDE_WORDS[key])

    def test_a_report_with_no_stopped_check_adds_no_reason(self):
        for aside in ({}, {"checks_failed": {}}, {"below_floor": {"info": 1, "floor": "minor"}}, {"checks_failed": "odd"}):
            with self.subTest(aside=aside):
                data = t.report([], set_aside=aside)
                self.assertEqual(jh_app.gate_verdict(data, jh_app.review_options({}))["reasons"], [])


class LevelWithoutALine(unittest.TestCase):
    def words(self, quotes):
        section, _ = run_judge([reply(answer("high", quotes=quotes)) for _ in range(3)])
        return "\n".join(l for l in jh_judge.lines_out(section) if l.startswith("Risk"))

    def test_it_says_so_and_a_supported_level_does_not(self):
        right = {"path": "app/views.py", "side": "added", "line": 11, "text": 'print("debug", name)'}
        self.assertEqual(self.words([right]), "Risk: high (3 of 3 runs agree)")
        self.assertIn("high (3 of 3 runs agree); none of the lines quoted for it was found in the change", self.words([dict(right, line=77)]))
        self.assertIn("high (3 of 3 runs agree); no line of the change was quoted for it", self.words([]))

    def test_the_lowest_level_needs_no_line(self):
        section, _ = run_judge([reply(answer("none", human="no")) for _ in range(3)])
        self.assertNotIn("quoted", "\n".join(jh_judge.lines_out(section)))


class TheHelpText(unittest.TestCase):
    def test_it_names_the_model_that_is_asked(self):
        self.assertIn("default: %s)" % jh_judge.DEFAULT_MODEL, " ".join(run_cli("review", "--help").stdout.split()))


class ExactlyTheMinimum(unittest.TestCase):
    def test_a_minimum_that_is_met_exactly_passes(self):
        for covered, executable, minimum in ((161, 250, 64.4), (7, 1000, 0.7), (29, 100, 29.0), (1, 1, 100.0)):
            for got, want in ((covered, "pass"), (covered - 1, "fail")):
                with self.subTest(got=got, executable=executable, minimum=minimum):
                    files = [{"path": "a.py", "covered": got, "executable": executable, "uncovered": "1"}]
                    self.assertEqual(jh_coverage.gate({"executable": executable, "covered": got, "files": files}, minimum)[0], want)


if __name__ == "__main__":
    unittest.main()
