"""The hook commands never let a scanned repository's git settings run a program.

A repository's own .git/config can name programs that git runs: core.fsmonitor on reading the index, hooks,
filters. In 4.23.0 and 4.23.1 four git calls of the hook command (finding the repository's top folder, its HEAD,
the session's commits, and whether a saved report is tracked) ran git without the settings that run_git in
jh_core.py applies, so `jankhunt42 hook start` ran a program a folder's .git/config named. Every git call now goes
through run_git."""
import os
import re
import shutil
import stat
import subprocess
import tempfile
import unittest

import _util
from _util import run_cli

SCRIPTS = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scripts")


@unittest.skipUnless(os.name == "posix" and shutil.which("git"), "needs git and a POSIX shell")
class AFolderGitSettingsRunNothing(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="jh-hook-git-")
        self.marker = os.path.join(self.tmp, "ran")
        self.repo = os.path.join(self.tmp, "repo")
        os.makedirs(os.path.join(self.repo, ".jankhunt42"))
        program = os.path.join(self.tmp, "program.sh")
        with open(program, "w", encoding="utf-8") as fh:
            fh.write("#!/bin/sh\ntouch '%s'\nexit 1\n" % self.marker)
        os.chmod(program, stat.S_IRWXU)
        env = dict(os.environ, GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1")
        git = ["git", "-C", self.repo, "-c", "user.name=t", "-c", "user.email=t@example.invalid"]
        subprocess.run(["git", "init", "-q", self.repo], check=True, env=env, timeout=60)
        subprocess.run(git + ["commit", "-q", "--allow-empty", "-m", "first"], check=True, env=env, timeout=60)
        hooks = os.path.join(self.tmp, "hooks")
        os.makedirs(hooks)
        for name in ("post-index-change", "reference-transaction", "post-checkout"):
            shutil.copy(program, os.path.join(hooks, name))
        for key, value in (("core.fsmonitor", program), ("core.hooksPath", hooks)):
            subprocess.run(["git", "-C", self.repo, "config", key, value], check=True, env=env, timeout=60)
        with open(os.path.join(self.repo, ".jankhunt42", "scan.json"), "w", encoding="utf-8") as fh:
            fh.write('{"summary": {}}\n')
        with open(os.path.join(self.repo, "app.py"), "w", encoding="utf-8") as fh:
            fh.write("import os\nos.system(cmd)\n")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_hook_start_runs_no_program_the_folder_names(self):
        r = run_cli("hook", "start", "--format", "plain", self.repo)
        self.assertIn(r.returncode, (0, 1), r.stderr[-300:])
        self.assertFalse(os.path.exists(self.marker), "hook start ran a program named in the folder's .git/config")

    def test_the_stop_hook_runs_none_either(self):
        run_cli("hook", "start", "--format", "plain", self.repo, input_text='{"session_id": "t"}')
        r = run_cli("hook", "stop", "--format", "plain", self.repo, input_text='{"session_id": "t"}')
        self.assertIn(r.returncode, (0, 1, 2), r.stderr[-300:])
        self.assertFalse(os.path.exists(self.marker), "hook stop ran a program named in the folder's .git/config")


class EveryGitCallGoesThroughRunGit(unittest.TestCase):
    def test_no_module_starts_git_directly(self):
        """run_git in jh_core.py is the one place that starts git on a repository; jh_selftest.py runs git on
        jankhunt42's own checkout only, and jh_app.py's _git_fresh only creates and fetches into a new, empty folder."""
        direct = re.compile(r"""subprocess\.(?:run|Popen|call|check_call|check_output)\(\s*\[\s*["']git["']""")
        found = []
        for name in sorted(os.listdir(SCRIPTS)):
            if not (name.endswith(".py") or name == "jankhunt42") or name in ("jh_selftest.py",):
                continue
            with open(os.path.join(SCRIPTS, name), encoding="utf-8") as fh:
                text = fh.read()
            for m in direct.finditer(text):
                line = text.count("\n", 0, m.start()) + 1
                if name == "jh_core.py" and "def run_git" in text[max(0, m.start() - 4000):m.start()] and \
                        text.rfind("def ", 0, m.start()) == text.rfind("def run_git", 0, m.start()):
                    continue                # run_git's own call
                if name == "jh_core.py" and text.rfind("def ", 0, m.start()) == text.rfind("def _git_filter_overrides", 0, m.start()):
                    continue                # reads the filter names with the safe settings already applied
                if name == "jh_app.py" and text.rfind("def ", 0, m.start()) == text.rfind("def _git_fresh", 0, m.start()):
                    continue                # init and fetch into the App's own new, empty folder; test_app.py checks them
                found.append("%s:%d" % (name, line))
        self.assertEqual(found, [], "git started without run_git")


if __name__ == "__main__":
    unittest.main()
