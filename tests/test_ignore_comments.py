"""`--no-inline-ignore` on scan and review: a finding that a `jankhunt42: ignore` comment would hide is listed, marked
with the line of that comment, and counted in `--fail-on` like any other. Without the switch the comment is honoured
and the finding is only counted under set aside."""
import hashlib
import json
import os
import shutil
import subprocess
import tempfile
import unittest

from _util import run_cli

GIT_ENV = {"GIT_AUTHOR_NAME": "fixture", "GIT_AUTHOR_EMAIL": "fixture@example.invalid",
           "GIT_COMMITTER_NAME": "fixture", "GIT_COMMITTER_EMAIL": "fixture@example.invalid",
           "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}
FILES = {
    "above.py": 'import os\n# jankhunt42: ignore JH101\npassword = "hunter2hunter2"\n',
    "same.py": 'import os\ntoken = "hunter3hunter3"  # jankhunt42: ignore ALL\n',
    "whole.py": 'import os\n# jankhunt42: ignore-file JH101\n\npassword = "hunter4hunter4"\n',
    "plain.py": 'import os\npassword = "hunter5hunter5"\n',
}
MARKS = {"above.py": 2, "same.py": 2, "whole.py": 2}


def git(cwd, *args):
    subprocess.run(["git", "-C", cwd] + list(args), check=True, capture_output=True, timeout=60,
                   env=dict(os.environ, **GIT_ENV))


@unittest.skipUnless(shutil.which("git"), "needs the git command to build a repository for review")
class IgnoreComments(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="jh-ignore-")
        cls.repo = os.path.join(cls.tmp, "repo")
        os.makedirs(cls.repo)
        git(cls.repo, "init", "-q", "-b", "main")
        with open(os.path.join(cls.repo, "README.md"), "w") as fh:
            fh.write("demo\n")
        git(cls.repo, "add", "-A")
        git(cls.repo, "commit", "-q", "-m", "base")
        for name, text in FILES.items():
            with open(os.path.join(cls.repo, name), "w") as fh:
                fh.write(text)
        git(cls.repo, "add", "-A")
        git(cls.repo, "commit", "-q", "-m", "head")

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def run_json(self, *args):
        proc = run_cli(*args, env=GIT_ENV)
        self.assertIn(proc.returncode, (0, 1), proc.stderr[-400:])
        return json.loads(proc.stdout), proc.returncode

    def secrets(self, findings):
        return {f["path"]: f for f in findings if f["rule"] == "JH101"}

    def test_scan_marks_what_a_comment_would_hide_with_its_line(self):
        doc, _ = self.run_json("scan", self.repo, "--json", "--no-inline-ignore", "--no-progress")
        found = self.secrets(doc["findings"])
        self.assertEqual(set(found), set(FILES))
        for path, line in MARKS.items():
            self.assertEqual(found[path]["extra"].get("ignore_comment"), {"line": line}, path)
        self.assertNotIn("ignore_comment", found["plain.py"]["extra"])

    def test_scan_honours_the_comments_by_default_and_counts_them(self):
        doc, _ = self.run_json("scan", self.repo, "--json", "--no-progress")
        self.assertEqual(set(self.secrets(doc["findings"])), {"plain.py"})
        self.assertEqual(doc["set_aside"]["inline_ignore"], 3)
        self.assertFalse(any("ignore_comment" in f.get("extra", {}) for f in doc["findings"]))

    def test_review_says_the_same_and_its_gate_counts_them(self):
        base = ["review", self.repo, "--base", "HEAD~1", "--json", "--no-progress", "--fail-on", "major"]
        doc, code = self.run_json(*(base + ["--no-inline-ignore"]))
        self.assertEqual(code, 1)
        found = self.secrets(doc["review"]["findings"])
        self.assertEqual(set(found), set(FILES))
        for path, line in MARKS.items():
            # every file is new in this change, so it adds each comment's line too, and the base had none of them
            mark = dict(found[path]["extra"]["ignore_comment"])
            self.assertRegex(mark.pop("fingerprint"), r"^[0-9a-f]{16}$", path)
            self.assertEqual(mark, {"line": line, "added": True, "same_on_base": False}, path)
            self.assertTrue(found[path]["repro"].endswith(" --no-inline-ignore"), found[path]["repro"])
        self.assertNotIn("extra", found["plain.py"])          # an unmarked receipt is unchanged
        self.assertNotIn("inline_ignore", doc["review"]["set_aside"])

        honoured, code = self.run_json(*base)
        self.assertEqual(code, 1)                             # plain.py still fails it
        self.assertEqual(set(self.secrets(honoured["review"]["findings"])), {"plain.py"})
        self.assertEqual(honoured["review"]["set_aside"]["inline_ignore"], 3)
        self.assertEqual(found["plain.py"]["receipt_hash"],
                         self.secrets(honoured["review"]["findings"])["plain.py"]["receipt_hash"])

    def test_a_comment_alone_decides_the_gate_only_when_it_is_honoured(self):
        repo = os.path.join(self.tmp, "only")
        shutil.copytree(self.repo, repo)
        os.remove(os.path.join(repo, "plain.py"))
        git(repo, "add", "-A")
        git(repo, "commit", "-q", "--amend", "-m", "head")
        base = ["review", repo, "--base", "HEAD~1", "--json", "--no-progress", "--fail-on", "major"]
        self.assertEqual(self.run_json(*base)[1], 0)
        self.assertEqual(self.run_json(*(base + ["--no-inline-ignore"]))[1], 1)


if __name__ == "__main__":
    unittest.main()


@unittest.skipUnless(shutil.which("git"), "needs the git command to build a repository for review")
class WhereTheCommentComesFrom(unittest.TestCase):
    """A receipt's mark says whether the change adds the comment's own line, and whether the code the change starts
    from already had the same finding (rule and code text, spacing aside) hidden by a comment with the same text:
    occurrence by occurrence, so a copy of an accepted line is not."""

    BASE = {"kept.py": 'import os\n# jankhunt42: ignore JH101\npassword = "hunter2hunter2"\n',
            "copied.py": 'import os\n# jankhunt42: ignore JH101\npassword = "hunter2hunter2"\n',
            "changed.py": 'import os\n# jankhunt42: ignore JH101\npassword = "hunter2hunter2"\n',
            "under.py": "import os\n# jankhunt42: ignore JH101\nTIMEOUT = 5\n",
            "whole.py": "import os\n# jankhunt42: ignore-file JH101\n\nTIMEOUT = 5\n",
            "reworded.py": 'import os\n# jankhunt42: ignore JH101\npassword = "hunter2hunter2"\n',
            "rescoped.py": 'import os\n# jankhunt42: ignore JH101\npassword = "hunter2hunter2"\n'}
    HEAD = {"kept.py": 'import os\n\n\ndef settings():\n    # jankhunt42: ignore JH101\n    password = "hunter2hunter2"\n'
                       "    return password\n",
            "copied.py": 'import os\n# jankhunt42: ignore JH101\npassword = "hunter2hunter2"\n\n'
                         '# jankhunt42: ignore JH101\npassword = "hunter2hunter2"\n',
            "changed.py": 'import os\n# jankhunt42: ignore JH101\npassword = "hunter8hunter8"\n',
            "under.py": 'import os\n# jankhunt42: ignore JH101\npassword = "hunter2hunter2"\n',
            "whole.py": 'import os\n# jankhunt42: ignore-file JH101\n\nTIMEOUT = 5\npassword = "hunter4hunter4"\n',
            "reworded.py": 'import os\n# jankhunt42: ignore JH101 (test data)\npassword = "hunter2hunter2"\n',
            "rescoped.py": 'import os\n\n\ndef settings():\n    # jankhunt42: ignore ALL\n    password = "hunter2hunter2"\n'
                           "    return password\n",
            "new.py": 'import os\n# jankhunt42: ignore JH101\npassword = "hunter7hunter7"\n',
            "twice.py": 'import os\n# jankhunt42: ignore JH101\npassword = "hunter6hunter6"\n\n'
                        '# jankhunt42: ignore JH101\npassword = "hunter6hunter6"\n'}

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="jh-ignore-origin-")
        cls.repo = os.path.join(cls.tmp, "repo")
        os.makedirs(cls.repo)
        git(cls.repo, "init", "-q", "-b", "main")
        for files, message in ((cls.BASE, "base"), (cls.HEAD, "head")):
            for name, text in files.items():
                with open(os.path.join(cls.repo, name), "w") as fh:
                    fh.write(text)
            git(cls.repo, "add", "-A")
            git(cls.repo, "commit", "-q", "-m", message)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_each_mark_says_where_the_comment_and_its_finding_come_from(self):
        proc = run_cli("review", self.repo, "--base", "HEAD~1", "--json", "--no-progress", "--no-inline-ignore",
                       env=GIT_ENV)
        self.assertIn(proc.returncode, (0, 1), proc.stderr[-400:])
        found = {(f["path"], f["line"]): dict(f["extra"]["ignore_comment"])
                 for f in json.loads(proc.stdout)["review"]["findings"] if f["rule"] == "JH101"}
        names = {where: mark.pop("fingerprint") for where, mark in found.items()}
        self.assertEqual(sorted(names), sorted(found))           # every finding on an added line has a name
        self.assertEqual(len(set(names.values())), len(names))   # all different, the two copies in twice.py too
        # the name is the digest of the file, rule, level, code and comment (spacing collapsed) and the occurrence
        recipe = ["jankhunt42 accept", "twice.py", "JH101", "critical", 'password = "hunter6hunter6"',
                  "# jankhunt42: ignore JH101"]
        for line, n in ((3, 1), (6, 2)):
            self.assertEqual(names[("twice.py", line)],
                             hashlib.sha256(json.dumps(recipe + [n]).encode("utf-8")).hexdigest()[:16])
        self.assertEqual(found, {
            ("kept.py", 6): {"line": 5, "added": True, "same_on_base": True},        # moved with its comment
            ("copied.py", 6): {"line": 5, "added": True, "same_on_base": False},     # the original is still in place
            ("changed.py", 3): {"line": 2, "added": False, "same_on_base": False},   # a new value under the comment
            ("under.py", 3): {"line": 2, "added": False, "same_on_base": False},     # new code under an old comment
            ("whole.py", 5): {"line": 2, "added": False, "same_on_base": False},     # new code under ignore-file
            ("rescoped.py", 6): {"line": 5, "added": True, "same_on_base": False},   # moved, its comment widened
            ("new.py", 3): {"line": 2, "added": True, "same_on_base": False},        # a new file
            ("twice.py", 3): {"line": 2, "added": True, "same_on_base": False},
            ("twice.py", 6): {"line": 5, "added": True, "same_on_base": False},
        })                                       # reworded.py: only its comment changed, so its finding is not new

    def test_the_fingerprint_is_rule_level_code_and_comment_with_spacing_set_aside(self):
        import jh_review
        from jh_core import Finding
        raw = ["import os", "    # jankhunt42:  ignore JH101", '    password  =  "hunter2hunter2"']

        def key(severity="critical", rule="JH101", line=3, comment=2):
            return jh_review._hidden_key(Finding(rule, "t", severity, "secrets", "a.py", line,
                                                 extra={"ignore_comment": {"line": comment}}), raw)
        self.assertEqual(key(), ("JH101", "critical", 'password = "hunter2hunter2"', "# jankhunt42: ignore JH101"))
        self.assertNotEqual(key(), key(severity="minor"))      # rated differently where it now is: a new finding
        self.assertNotEqual(key(), key(rule="JH102"))
        for bad in (dict(comment=0), dict(comment=4), dict(line=4)):
            self.assertIsNone(key(**bad), bad)
