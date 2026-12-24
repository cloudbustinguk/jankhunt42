"""A review of the working tree reads only what is inside the repository: a changed path that is, or lies under, a
link to somewhere else is set aside with its reason, as the scan does. The committed and staged reviews read git's
own record of a link (its target's name), never the target."""
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

import _util  # noqa: F401  (puts scripts/ on the path)
import jh_review
from _util import run_cli

SECRET = "API_KEY = 'sk-proj-Ab3dEf6hIj9kLm2nOp5qRs8tUv1wXy4zAb7cDe0fGh3iJk'\n"


def git(root, *args):
    subprocess.run(["git", "-C", str(root), "-c", "user.name=t", "-c", "user.email=t@example.invalid", *args],
                   check=True, capture_output=True)


@unittest.skipUnless(shutil.which("git") and hasattr(os, "symlink"), "git or links unavailable")
class LinksOutOfTheRepository(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.outside = Path(temp.name, "outside")
        self.outside.mkdir()
        (self.outside / "secret.py").write_text(SECRET, encoding="utf-8")
        self.root = Path(temp.name, "repo")
        self.root.mkdir()
        git(self.root, "init", "-q")
        (self.root / "README.md").write_text("x\n", encoding="utf-8")
        git(self.root, "add", "-A")
        git(self.root, "commit", "-qm", "one")

    def review(self, *extra):
        proc = run_cli("review", ".", "--min-severity", "info", "--json", *extra, cwd=str(self.root))
        return json.loads(proc.stdout)

    def test_a_link_out_of_the_repository_is_set_aside_not_read(self):
        os.symlink(self.outside / "secret.py", self.root / "link.py")
        doc = self.review()
        self.assertEqual(doc["findings"], [])
        self.assertIn({"path": "link.py", "reason": jh_review.UNREAD["out"]},
                      doc["review"]["scope"]["skipped_files"])

    def test_a_link_inside_the_repository_is_read(self):
        (self.root / "keys").mkdir()
        (self.root / "keys" / "k.py").write_text(SECRET, encoding="utf-8")
        os.symlink(os.path.join("keys", "k.py"), self.root / "inner.py")
        doc = self.review()
        self.assertIn(("JH101", "keys/k.py"), [(f["rule"], f["path"]) for f in doc["findings"]])
        self.assertIn("inner.py", [f["path"] for f in doc["review"]["scope"]["skipped_files"]])

    def test_a_committed_link_is_read_as_the_name_it_points_to(self):
        os.symlink(self.outside / "secret.py", self.root / "link.py")
        git(self.root, "add", "link.py")
        self.assertEqual(self.review("--staged")["findings"], [])
        git(self.root, "commit", "-qm", "link")
        self.assertEqual(self.review("--commit", "HEAD")["findings"], [])
        self.assertEqual(self.review("--base", "HEAD~1")["findings"], [])


if __name__ == "__main__":
    unittest.main()
