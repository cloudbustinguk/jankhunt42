"""No git setting of a scanned folder starts a program, through any command.

A folder's own .git/config can name programs. Every git call goes through run_git in jh_core.py, which switches the
known ones off. Until 4.23.2 two ways were left:

- a filter whose name is not valid UTF-8. The names of the configured filters were read as UTF-8 with the bad bytes
  replaced, so the override named a filter that does not exist and git ran the real one (review, hook stop);
- an object the repository lacks. A folder marked as a partial clone makes git fetch a missing object from the remote
  it names, and a remote's transport starts a program: ext::command, core.sshCommand, remote.<name>.uploadpack. The
  folder's own protocol.<name>.allow outranks protocol.allow=never given on the command line (review, review --base,
  review --commit, map --base, passport --base, hook stop).

Each test builds such a folder with a program that only leaves a mark, and checks that no mark appears. A cloned
repository does not carry these settings; a folder unpacked from an archive, copied or shared can."""
import os
import shutil
import stat
import subprocess
import tempfile
import time
import unittest
from unittest import mock

import _util
from _util import run_cli
import jh_core

ENV = dict(os.environ, GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1")
COMMANDS = (("review", "{r}", "--json"), ("review", "{r}", "--staged", "--json"), ("review", "{r}", "--base", "HEAD~1", "--json"),
            ("review", "{r}", "--commit", "HEAD", "--json"), ("map", "{r}", "--json"), ("map", "{r}", "--base", "HEAD~1", "--json"),
            ("passport", "{r}", "--json"), ("passport", "{r}", "--base", "HEAD~1", "--json"), ("scan", "{r}", "--json"))


@unittest.skipUnless(os.name == "posix" and shutil.which("git"), "needs git and a POSIX shell")
class HostileFolder(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="jh-git-programs-")
        self.mark = os.path.join(self.tmp, "ran")
        self.program = os.path.join(self.tmp, "program.sh")
        with open(self.program, "w", encoding="utf-8") as fh:
            fh.write("#!/bin/sh\necho ran >> '%s'\ncat 2>/dev/null\nexit 0\n" % self.mark)
        os.chmod(self.program, stat.S_IRWXU)
        # for a transport: it leaves its mark and ends at once (a filter must copy its input, a transport must not wait)
        self.transport = os.path.join(self.tmp, "transport.sh")
        with open(self.transport, "w", encoding="utf-8") as fh:
            fh.write("#!/bin/sh\necho ran >> '%s'\nexit 1\n" % self.mark)
        os.chmod(self.transport, stat.S_IRWXU)
        self.repo = os.path.join(self.tmp, "repo")
        subprocess.run(["git", "init", "-q", "-b", "main", self.repo], check=True, env=ENV, timeout=60)
        self.write(".gitattributes", "*.py filter=F\n")
        self.write("app.py", "import os\n\ndef run(cmd):\n    os.system(cmd)\n")
        os.makedirs(os.path.join(self.repo, ".jankhunt42"))
        self.write(".jankhunt42/scan.json", '{"summary": {}}\n')
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "first")
        self.write("app.py", "import os\nimport subprocess\n\ndef run(cmd):\n    os.system(cmd)\n    subprocess.call(cmd, shell=True)\n")
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "second")
        self.write("app.py", "import os\nimport subprocess\n\ndef run(cmd):\n    os.system(cmd)\n    subprocess.call(cmd, shell=True)\n    eval(cmd)\n")
        jh_core._git_filter_cache.clear()

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)
        jh_core._git_filter_cache.clear()

    def write(self, rel, text, mode="w"):
        with open(os.path.join(self.repo, rel), mode) as fh:
            fh.write(text)

    def git(self, *args, data=None):
        return subprocess.run(["git", "-C", self.repo, "-c", "user.name=t", "-c", "user.email=t@example.invalid"] + list(args),
                              check=True, env=ENV, input=data, capture_output=True, timeout=60)

    def config(self, raw):
        with open(os.path.join(self.repo, ".git", "config"), "ab") as fh:
            fh.write(raw if isinstance(raw, bytes) else raw.encode())

    def drop(self, spec):
        oid = self.git("rev-parse", spec).stdout.decode().strip()
        path = os.path.join(self.repo, ".git", "objects", oid[:2], oid[2:])
        os.chmod(path, 0o600)
        os.remove(path)

    def plain_git_runs_it(self, *args):
        """The setting works: git itself, with none of jankhunt42's protection, starts the program."""
        try:
            subprocess.run(["git", "-C", self.repo] + list(args), env=ENV, capture_output=True, timeout=30, stdin=subprocess.DEVNULL)
        except subprocess.TimeoutExpired:
            pass
        ran = os.path.exists(self.mark)
        if ran:
            os.remove(self.mark)
        return ran

    def every_command(self, limit=None):
        for argv in COMMANDS:
            started = time.time()
            r = run_cli(*[a.replace("{r}", self.repo) for a in argv])
            self.assertFalse(os.path.exists(self.mark), "%s started a program the folder's git settings name" % " ".join(argv[:1] + argv[2:]))
            self.assertNotIn("Traceback (most recent call last)", r.stderr, argv)
            if limit:
                self.assertLess(time.time() - started, limit, argv)
        for hook in ("start", "stop"):
            run_cli("hook", hook, "--format", "plain", self.repo, input_text='{"session_id": "t"}')
            self.assertFalse(os.path.exists(self.mark), "hook %s started a program the folder's git settings name" % hook)


class AFilterWhoseNameIsNotUtf8(HostileFolder):
    def test_no_command_runs_it(self):
        for name in (b"\xffx", b"\xc3\x28", b"\xed\xa0\x80z", b"caf\xe9", "café".encode(), "a�b".encode(), b"a=b", b"x."):
            with self.subTest(name=name):
                self.write(".gitattributes", b"*.py filter=" + name + b"\n", "wb")
                with open(os.path.join(self.repo, ".git", "config"), "wb") as fh:
                    fh.write(b"[core]\n\trepositoryformatversion = 0\n\tbare = false\n[filter \"" + name + b"\"]\n\tclean = "
                             + self.program.encode() + b"\n\tsmudge = " + self.program.encode() + b"\n")
                jh_core._git_filter_cache.clear()
                self.assertTrue(self.plain_git_runs_it("diff", "HEAD"), "the test's own setting does not work")
                self.every_command()

    def test_the_names_are_handed_back_to_git_byte_for_byte(self):
        self.config(b"[filter \"\xffx\"]\n\tclean = " + self.program.encode() + b"\n")
        keys = [os.fsencode(k) for k, _ in jh_core._git_filter_overrides(self.repo)]
        self.assertIn(b"filter.\xffx.clean", keys)
        self.assertIn(b"filter.\xffx.process", keys)


class AnObjectTheRepositoryLacks(HostileFolder):
    """Marked as a partial clone, the folder names where git fetches a missing object, and the transport is a program."""

    def partial_clone(self, remote):
        self.drop("HEAD~1:app.py")
        self.drop("HEAD:app.py")
        self.config("[extensions]\n\tpartialClone = evil\n[remote \"evil\"]\n\tpromisor = true\n\tpartialclonefilter = blob:none\n" + remote)

    def test_the_ext_transport(self):
        self.partial_clone("\turl = ext::%s %%S\n[protocol \"ext\"]\n\tallow = always\n[protocol]\n\tallow = always\n" % self.transport)
        self.every_command(limit=40)

    def test_an_ssh_command(self):
        self.partial_clone("\turl = ssh://git.example.invalid/x.git\n[core]\n\tsshCommand = %s\n[protocol \"ssh\"]\n\tallow = always\n" % self.transport)
        self.every_command(limit=40)

    def test_an_upload_pack_program(self):
        other = os.path.join(self.tmp, "other.git")
        subprocess.run(["git", "init", "-q", "--bare", other], check=True, env=ENV, timeout=60)
        self.partial_clone("\turl = %s\n\tuploadpack = %s\n[protocol \"file\"]\n\tallow = always\n" % (other, self.transport))
        self.every_command(limit=40)

    def test_the_settings_work_in_plain_git(self):
        """Otherwise the three tests above would pass on any code."""
        self.partial_clone("\turl = ext::%s %%S\n[protocol \"ext\"]\n\tallow = always\n" % self.transport)
        if not self.plain_git_runs_it("cat-file", "-p", "HEAD~1:app.py"):
            self.skipTest("this git does not fetch a missing object from a partial clone's remote")

    def test_a_missing_object_is_an_error_not_a_crash(self):
        self.drop("HEAD~1:app.py")
        for argv in (("map", self.repo, "--base", "HEAD~1", "--json"), ("passport", self.repo, "--base", "HEAD~1", "--json")):
            r = run_cli(*argv)
            self.assertNotIn("Traceback (most recent call last)", r.stderr, argv[0])
            self.assertEqual(r.returncode, 2, r.stderr[-200:])
            self.assertIn("git has no object", r.stderr)


class NoTransportAtAll(HostileFolder):
    def test_git_is_told_to_fetch_nothing(self):
        env = jh_core.git_env()
        self.assertEqual(env["GIT_NO_LAZY_FETCH"], "1")
        self.assertEqual(env["GIT_ALLOW_PROTOCOL"], "none")

    def test_a_transport_the_folder_allows_is_refused(self):
        """Not a fetch of a missing object: any use of a transport, with the folder's own protocol.ext.allow=always."""
        self.config("[protocol \"ext\"]\n\tallow = always\n[protocol]\n\tallow = always\n")
        self.assertTrue(self.plain_git_runs_it("ls-remote", "ext::%s %%S" % self.transport), "the test's own setting does not work")
        proc = jh_core.run_git(["git", "-C", self.repo, "ls-remote", "ext::%s %%S" % self.transport], capture_output=True, timeout=60)
        self.assertNotEqual(proc.returncode, 0)
        self.assertFalse(os.path.exists(self.mark))


class FilterNamesThatCannotBeRead(HostileFolder):
    def test_git_is_not_run_when_the_names_are_unknown(self):
        """The names are read with one git call; when it fails or takes too long, a command that applies filters is
        not run, because no filter can be switched off."""
        self.config("[filter \"F\"]\n\tclean = %s\n" % self.program)
        real = subprocess.run
        for failure in ("timeout", "error"):
            jh_core._git_filter_cache.clear()
            calls = []

            def fake(argv, *a, **kw):
                calls.append(list(argv))
                if "--list" in argv:
                    if failure == "timeout":
                        raise subprocess.TimeoutExpired(argv, 10)
                    return subprocess.CompletedProcess(argv, 128, b"", b"fatal: bad config")
                return real(argv, *a, **kw)

            with mock.patch.object(jh_core.subprocess, "run", fake):
                proc = jh_core.run_git(["git", "-C", self.repo, "diff", "HEAD"], capture_output=True, timeout=60)
                text = jh_core.run_git(["git", "-C", self.repo, "diff", "HEAD"], capture_output=True, text=True, timeout=60)
                listed = jh_core.run_git(["git", "-C", self.repo, "ls-files"], capture_output=True, timeout=60)
            self.assertEqual((proc.returncode, proc.stdout, text.returncode, text.stdout), (128, b"", 128, ""), failure)
            self.assertIn("git was not run", text.stderr)
            self.assertFalse(any("diff" in c for c in calls), "git diff was run with unknown filters")
            self.assertEqual(listed.returncode, 0, "a command that applies no filter still runs")
            self.assertFalse(os.path.exists(self.mark))

    def test_an_ordinary_filter_is_switched_off_and_the_command_works(self):
        self.config("[filter \"F\"]\n\tclean = %s\n\tsmudge = %s\n\trequired = true\n" % (self.program, self.program))
        self.assertTrue(self.plain_git_runs_it("diff", "HEAD"), "the test's own setting does not work")
        r = run_cli("review", self.repo, "--json")
        self.assertIn(r.returncode, (0, 1), r.stderr[-200:])
        self.assertIn('"findings"', r.stdout)
        self.assertFalse(os.path.exists(self.mark))


if __name__ == "__main__":
    unittest.main()
