"""`--no-inline-ignore` on scan and review: a finding that a `jankhunt42: ignore` comment would hide is listed, marked
with the line of that comment, and counted in `--fail-on` like any other. Without the switch the comment is honoured
and the finding is only counted under set aside."""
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
            # every file is new in this change, so it adds each comment's line too
            self.assertEqual(found[path]["extra"], {"ignore_comment": {"line": line, "added": True}}, path)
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
    """A receipt's mark says whether the change adds the comment's own line: a comment already in the code the change
    starts from (above a line the change rewrites, or an ignore-file comment) is not added; one the change writes, or
    rewrites, is."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="jh-ignore-origin-")
        cls.repo = os.path.join(cls.tmp, "repo")
        os.makedirs(cls.repo)
        git(cls.repo, "init", "-q", "-b", "main")
        base = {"kept.py": "import os\n# jankhunt42: ignore JH101\nTIMEOUT = 5\n",
                "whole.py": "import os\n# jankhunt42: ignore-file JH101\n\nTIMEOUT = 5\n",
                "reworded.py": "import os\n# jankhunt42: ignore JH101\nTIMEOUT = 5\n"}
        head = {"kept.py": 'import os\n# jankhunt42: ignore JH101\npassword = "hunter2hunter2"\n',
                "whole.py": 'import os\n# jankhunt42: ignore-file JH101\n\npassword = "hunter4hunter4"\n',
                "reworded.py": 'import os\n# jankhunt42: ignore JH101 (test data)\npassword = "hunter6hunter6"\n',
                "new.py": 'import os\n# jankhunt42: ignore JH101\npassword = "hunter7hunter7"\n'}
        for files, message in ((base, "base"), (head, "head")):
            for name, text in files.items():
                with open(os.path.join(cls.repo, name), "w") as fh:
                    fh.write(text)
            git(cls.repo, "add", "-A")
            git(cls.repo, "commit", "-q", "-m", message)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_a_comment_the_change_does_not_add_is_marked_so(self):
        proc = run_cli("review", self.repo, "--base", "HEAD~1", "--json", "--no-progress", "--no-inline-ignore",
                       env=GIT_ENV)
        self.assertIn(proc.returncode, (0, 1), proc.stderr[-400:])
        found = {f["path"]: f for f in json.loads(proc.stdout)["review"]["findings"] if f["rule"] == "JH101"}
        self.assertEqual({p: found[p]["scope"] for p in found}, dict.fromkeys(("kept.py", "whole.py", "reworded.py",
                                                                               "new.py"), "new"))
        self.assertEqual({p: found[p]["extra"]["ignore_comment"] for p in found},
                         {"kept.py": {"line": 2, "added": False}, "whole.py": {"line": 2, "added": False},
                          "reworded.py": {"line": 2, "added": True}, "new.py": {"line": 2, "added": True}})

