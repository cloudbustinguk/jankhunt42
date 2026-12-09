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


class Grouped(unittest.TestCase):
    """Minor findings the code's own comments call deliberate: low confidence, one line per rule in the reports,
    never dropped; the JSON keeps every one."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        files = {"a.py": "try:\n    a()\nexcept ValueError:\n    pass  # optional input\n",
                 "b.py": "try:\n    b()\nexcept KeyError:\n    pass  # cache miss is fine\n",
                 "c.js": "try { c(); } catch (e) {}\n"}
        for rel, text in files.items():
            with open(os.path.join(self.tmp, rel), "w", encoding="utf-8") as fh:
                fh.write(text)

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def test_json_keeps_each_at_low_confidence(self):
        doc = json.loads(run_cli("scan", self.tmp, "--json", "--no-progress").stdout)
        got = sorted((f["path"], f["confidence"]) for f in doc["findings"] if f["rule"] == "JH201")
        self.assertEqual(got, [("a.py", "low"), ("b.py", "low"), ("c.js", "medium")])

    def test_markdown_groups_them_after_the_rest(self):
        md = run_cli("scan", self.tmp, "--md", "--no-progress").stdout
        listed, grouped = md.split("### A comment in the code calls it deliberate (not checked)", 1)
        self.assertIn("`c.js:1`", listed)
        self.assertNotIn("a.py:3", listed)
        self.assertIn("**[JH201] Empty error handler** ×2", grouped)
        self.assertIn("`a.py:3`", grouped)
        self.assertIn("`b.py:3`", grouped)
        self.assertIn("2 of the 3 findings", grouped)

    def test_terminal_shows_one_line_per_rule(self):
        import jh_render
        from jh_core import Finding

        class R:
            files, loc = 3, 12
            findings = [Finding("JH201", "Empty error handler", "minor", "reliability", p, 3, confidence="low",
                                extra={"author_says": "deliberate"}) for p in ("a.py", "b.py")]
        out = jh_render.scan_tty(R(), {"root": "."})
        self.assertIn("×2", out)
        self.assertIn("a comment in the code calls it deliberate (not checked)", out)
        self.assertNotIn("a.py", out.split("FINDINGS", 1)[1])

    def test_agent_prompt_lists_the_rest_and_asks_to_check_these(self):
        prompt = run_cli("scan", self.tmp, "--prompt", "--no-progress").stdout
        self.assertIn("`c.js`, line 1", prompt)
        self.assertNotIn("`a.py`", prompt)
        self.assertIn("jankhunt42 also found 2 minor findings beside a comment saying it is deliberate", prompt)
        self.assertIn("where it does not, handle the error", prompt)
        self.assertNotIn("more are not listed here", prompt)

    def test_agent_prompt_with_only_these(self):
        import jh_prompt
        from jh_core import Finding
        f = Finding("JH201", "Empty error handler", "minor", "reliability", "a.py", 3, extra={"author_says": "deliberate"})
        text = jh_prompt.combined([f])
        self.assertTrue(text.startswith("jankhunt42 found 1 minor finding beside a comment"), text)

    @unittest.skipUnless(shutil.which("git"), "git not installed")
    def test_sarif_leaves_them_out_and_counts_them(self):
        # every minor finding is already a SARIF note; these also rank lowest and say why
        import subprocess
        env = dict(os.environ, GIT_AUTHOR_NAME="fixture", GIT_AUTHOR_EMAIL="fixture@example.invalid",
                   GIT_COMMITTER_NAME="fixture", GIT_COMMITTER_EMAIL="fixture@example.invalid",
                   GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1")
        with open(os.path.join(self.tmp, "README"), "w", encoding="utf-8") as fh:
            fh.write("x\n")
        for args in (["init", "-q"], ["add", "README"], ["commit", "-qm", "init"]):      # the rest is the change
            subprocess.run(["git", "-C", self.tmp] + args, check=True, capture_output=True, env=env)
        for cmd in (("scan", self.tmp, "--sarif", "--no-progress"), ("review", self.tmp, "--sarif")):
            with self.subTest(cmd[0]):
                # by default: not alerts, but counted in the file's notes
                doc = json.loads(run_cli(*cmd).stdout)
                res = [r for run in doc["runs"] for r in run["results"] if r["ruleId"] == "JH201"]
                self.assertEqual([r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] for r in res],
                                 ["c.js"])
                self.assertNotIn("rank", res[0])
                notes = [n["message"]["text"] for run in doc["runs"] for inv in run.get("invocations", [])
                         for n in inv.get("toolExecutionNotifications", [])]
                self.assertTrue(any("2 minor finding(s) beside a comment" in n and "JH201 ×2" in n
                                    and "--include-explained" in n for n in notes), notes)
                # with the switch: every one, ranked low and labelled
                doc = json.loads(run_cli(*(cmd + ("--include-explained",))).stdout)
                res = [r for run in doc["runs"] for r in run["results"] if r["ruleId"] == "JH201"]
                by = {r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]: r for r in res}
                self.assertEqual(sorted(by), ["a.py", "b.py", "c.js"])
                for uri in ("a.py", "b.py"):
                    self.assertEqual(by[uri]["level"], "note")
                    self.assertEqual(by[uri]["rank"], 10.0)
                self.assertNotIn("rank", by["c.js"])
                if cmd[0] == "scan":
                    self.assertEqual(by["a.py"]["properties"]["author_says"], "deliberate")

    @unittest.skipUnless(shutil.which("git"), "git not installed")
    def test_the_gates_leave_them_out_unless_asked_and_say_so(self):
        import subprocess
        p = run_cli("scan", self.tmp, "--json", "--no-progress", "--fail-on", "minor")
        self.assertEqual(p.returncode, 1)                          # c.js has no comment: it still fails the gate
        os.remove(os.path.join(self.tmp, "c.js"))
        p = run_cli("scan", self.tmp, "--json", "--no-progress", "--fail-on", "minor")
        self.assertEqual(p.returncode, 0)
        self.assertIn("2 minor finding(s) beside a comment calling them deliberate were not counted", p.stderr)
        p = run_cli("scan", self.tmp, "--json", "--no-progress", "--fail-on", "minor", "--include-explained")
        self.assertEqual(p.returncode, 1)
        env = dict(os.environ, GIT_AUTHOR_NAME="fixture", GIT_AUTHOR_EMAIL="fixture@example.invalid",
                   GIT_COMMITTER_NAME="fixture", GIT_COMMITTER_EMAIL="fixture@example.invalid",
                   GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1")
        with open(os.path.join(self.tmp, "README"), "w", encoding="utf-8") as fh:
            fh.write("x\n")
        for args in (["init", "-q"], ["add", "README"], ["commit", "-qm", "init"]):
            subprocess.run(["git", "-C", self.tmp] + args, check=True, capture_output=True, env=env)
        # review: these are unverified, so only --include-unverified brings them to the gate; even then they wait
        # for --include-explained
        p = run_cli("review", self.tmp, "--json", "--fail-on", "minor", "--include-unverified")
        gate = json.loads(p.stdout)["review"]["gate"]
        self.assertEqual((p.returncode, gate["result"]), (0, "pass"), gate)
        self.assertIn("2 new minor findings beside a comment calling them deliberate not counted",
                      gate["not_counted"][0])
        p = run_cli("review", self.tmp, "--json", "--fail-on", "minor", "--include-unverified", "--include-explained")
        self.assertEqual((p.returncode, json.loads(p.stdout)["review"]["gate"]["result"]), (1, "fail"))

    def test_a_major_one_is_listed_as_usual(self):
        from jh_core import Finding
        f = Finding("JH201", "Empty error handler", "major", "reliability", "w.py", 3, extra={"author_says": "deliberate"})
        self.assertFalse(f.author_says())


if __name__ == "__main__":
    unittest.main()
