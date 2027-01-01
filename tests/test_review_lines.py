"""What a change brings is reviewed, whatever its lines hold and wherever they stand.

A review counts a finding as new when the change brings it. No line of the change may pass for a line of the patch around
it, no way of telling git to look away may hide a file, and a change that makes a line dangerous counts like the line."""
import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path

import _util
from _util import run_cli

import jh_core
import jh_egress
import jh_hooks
import jh_review
import jh_runlog
import jh_yaml

GIT = shutil.which("git")
WHO = {"GIT_AUTHOR_NAME": "f", "GIT_AUTHOR_EMAIL": "fixture@example.invalid",
       "GIT_COMMITTER_NAME": "f", "GIT_COMMITTER_EMAIL": "fixture@example.invalid"}
# what ends a line for one tool and not for another
ENDS = ("\f", "\v", "\r", "\x1c", "\x1d", "\x1e", "\x85", "\u2028", "\u2029")


@unittest.skipUnless(GIT, "git unavailable")
class InARepository(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="jh-lines-")
        self.addCleanup(shutil.rmtree, self.root, True)
        self.git("init", "-q", "-b", "main")

    def git(self, *args):
        import subprocess
        subprocess.run(["git", "-C", self.root, *args], check=True, capture_output=True, env=dict(os.environ, **WHO))

    def git_text(self, *args):
        import subprocess
        return subprocess.run(["git", "-C", self.root, *args], check=True, capture_output=True, text=True).stdout.strip()

    def write(self, name, text):
        path = Path(self.root, name)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(text if isinstance(text, bytes) else text.encode("utf-8"))

    def commit(self, **files):
        for name, text in files.items():
            self.write(name, text)
        self.git("add", "-A")
        self.git("commit", "-q", "--allow-empty", "-m", "a")

    def change(self, name, before, after):
        self.write(name, before)
        self.commit()
        self.write(name, after)
        self.commit()
        return self.review("--base", "HEAD~1")

    def review(self, *args, fail_on="minor"):
        """(what is new, the gate's result) of a review."""
        proc = run_cli("review", self.root, "--min-severity", "info", "--fail-on", fail_on, "--json", *args)
        doc = json.loads(proc.stdout)
        gate = doc["review"]["gate"]["result"]
        self.assertEqual(proc.returncode, 0 if gate == "pass" else 1, proc.stderr[-400:])
        return sorted((f["rule"], f["path"], f["line"]) for f in doc["review"]["findings"]), gate


class LinesThatLookLikeAPatch(InARepository):
    def test_an_added_line_never_passes_for_a_header(self):
        self.commit(**{"a.py": "a = 1\n"})
        for end in ENDS:
            for header in ("@@ -1,0 +90000,1 @@", "diff --git a/x b/x", "--- a/x", "+++ b/x", "deleted file mode 100644"):
                with self.subTest(end=end, header=header):
                    # the text ends no line for Python where it stands in a string or behind a comment sign
                    self.write("a.py", "a = 1\nb = 2  # x%s%s\neval(a)\n" % (end, header))
                    new, gate = self.review()
                    self.assertEqual(gate, "fail")
                    self.assertIn("JH102", [rule for rule, _path, _line in new])

    def test_added_lines_that_begin_with_signs(self):
        new, gate = self.change("a.js", "var a = 1;\n", "var a = 1;\n++ b/other.js\n-- a/other.js\n++ \n@@ -1 +1 @@\neval(a);\n")
        self.assertEqual((new, gate), ([("JH102", "a.js", 6)], "fail"))

    def test_a_removed_line_that_begins_with_signs(self):
        new, gate = self.change("a.sql", "-- a/other.sql\n-- b\nselect 1;\n", "select 1;\ngrant all on t to public;\n")
        self.assertEqual([path for _rule, path, _line in new], ["a.sql"] * len(new))

    def test_blank_lines_without_their_space(self):
        self.git("config", "diff.suppressBlankEmpty", "true")
        new, _gate = self.change("a.py", "a = 1\n\n\nb = 2\n\nc = 3\n", "a = 1\n\n\nb = 2\n\nc = 3\n\neval(a)\n")
        self.assertEqual(new, [("JH102", "a.py", 8)])


class FilesGitSaysNothingAbout(InARepository):
    def test_a_file_git_was_told_not_to_look_at(self):
        for switch in ("--assume-unchanged", "--skip-worktree"):
            with self.subTest(switch=switch):
                name = switch.strip("-") + ".py"
                self.commit(**{name: "a = 1\n"})
                self.git("update-index", switch, name)
                self.assertEqual(self.review()[1], "pass")          # nothing changed, nothing to say
                self.write(name, "a = 1\neval(a)\n")
                new, gate = self.review()
                self.assertEqual((new, gate), ([("JH102", name, 2)], "fail"))
                self.write(name, "a = 1\n")

    def test_a_file_marked_as_no_text(self):
        self.commit(**{".gitattributes": "*.py -diff\n", "a.py": "a = 1\n"})
        self.write("a.py", "a = 1\neval(a)\n")
        new, gate = self.review()
        self.assertEqual((new, gate), ([("JH102", "a.py", 2)], "fail"))

    def test_a_file_in_another_encoding(self):
        for encoding in ("utf-16", "utf-16-le", "utf-8-sig"):
            with self.subTest(encoding=encoding):
                mark = "\ufeff" if encoding == "utf-16-le" else ""
                new, gate = self.change(encoding + ".js", (mark + "var a = 1;\n").encode(encoding), (mark + "var a = 1;\neval(a);\n").encode(encoding))
                self.assertEqual((new, gate), ([("JH102", encoding + ".js", 2)], "fail"))

    def test_a_file_that_declares_its_encoding(self):
        head, call = b"# coding: utf-7\nimport os\n", b"+AG8Acw-.system(x)\n"
        self.assertEqual(self.change("a.py", head + b"a = 1\n", head + b"a = 1\n" + call), ([("JH103", "a.py", 4)], "fail"))
        self.assertEqual(self.change("a.py", head + b"a = 1\n" + call, head + b"a = 2\n" + call), ([], "pass"))
        # only the first line changes: it makes the letters of another line a call
        self.assertEqual(self.change("b.py", b"# coding: ascii\nimport os\n" + call, head + call), ([("JH103", "b.py", 3)], "fail"))
        # the end of a comment, written in letters: the call's line is no line of the file as git counts them
        self.assertEqual(self.change("c.py", head + b"# a\nb = 1\n", head + b"# a+AAo-os.system(x)\nb = 1\n"), ([("JH103", "c.py", 4)], "fail"))

    def test_a_file_whose_text_nobody_can_make_out(self):
        now = b"# coding: punycode\nimport os\nos.system(x)\n-" + b"A" * 20001
        self.assertEqual(self.change("a.py", b"import os\n", now), ([], "fail"))

    def test_a_file_that_leaves_a_folder_no_scan_reads(self):
        self.commit(**{"vendor/a.js": "eval(x);\n"})
        os.makedirs(os.path.join(self.root, "src"))
        self.git("mv", "vendor/a.js", "src/a.js")
        self.commit()
        self.assertEqual(self.review("--base", "HEAD~1"), ([("JH102", "src/a.js", 1)], "fail"))


class LinksOutOfTheRepository(InARepository):
    def test_what_a_link_leads_to_is_no_part_of_the_change(self):
        outside = tempfile.mkdtemp(prefix="jh-outside-")
        self.addCleanup(shutil.rmtree, outside, True)
        with open(os.path.join(outside, "own.py"), "w", encoding="utf-8") as fh:
            fh.write("eval(kept_outside)\n")
        self.commit(**{"a.py": "a = 1\n", "in/own.py": "a = 1\n", "b.py": "a = 1\n"})
        self.git("update-index", "--assume-unchanged", "in/own.py", "b.py")
        shutil.rmtree(os.path.join(self.root, "in"))
        os.remove(os.path.join(self.root, "b.py"))
        for name, target in (("new.py", "own.py"), ("in", ""), ("b.py", "own.py")):
            os.symlink(os.path.join(outside, target), os.path.join(self.root, name))
        for staged in ((), ("--staged",)):
            for form in ("--json", "--md"):
                with self.subTest(staged=staged, form=form):
                    proc = run_cli("review", self.root, "--min-severity", "info", form, *staged)
                    self.assertEqual(proc.returncode, 0)
                    self.assertNotIn("kept_outside", proc.stdout + proc.stderr)
            self.git("add", "new.py")
        self.write("c.py", "eval(kept_inside)\n")
        self.assertIn("kept_inside", run_cli("review", self.root, "--json").stdout)


class WhatAReviewDoesNotRead(InARepository):
    """A changed file whose code is not here, or not read, is named with the reason; it never counts as reviewed."""
    POINTER = "version https://git-lfs.github.com/spec/v1\noid sha256:%s\nsize 12\n" % ("0a" * 32)

    def unread(self, *args):
        doc = json.loads(run_cli("review", self.root, "--json", *args).stdout)
        return {s["path"]: s["reason"] for s in doc["review"]["scope"]["skipped_files"]}

    def test_each_with_its_reason(self):
        self.commit(**{"a.py": "a = 1\n"})
        base = self.git_text("rev-parse", "HEAD^{tree}")
        inner = os.path.join(self.root, "inner")
        os.mkdir(inner)
        for args in (("init", "-q"), ("commit", "-q", "--allow-empty", "-m", "a")):
            import subprocess
            subprocess.run(["git", "-C", inner, *args], check=True, capture_output=True, env=dict(os.environ, **WHO))
        self.write("b.py", self.POINTER)
        self.write("c.zip", b"PK\x03\x04\x00\x00")
        self.write("d.js", bytes(range(256)) * 40)
        self.write("e.bin", self.POINTER)                   # no program: nothing a rule would have read
        self.write("f.py", "a = 1\n")
        os.symlink("/nowhere/outside.py", os.path.join(self.root, "g.py"))
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "a")
        expected = {"inner": "repository", "b.py": "lfs", "c.zip": "archive", "d.js": "code", "g.py": "out"}
        for against in ("HEAD~1", base):                    # a commit, and a tree
            with self.subTest(against=against):
                found = self.unread("--base", against)
                for name, reason in expected.items():
                    self.assertEqual(found.get(name), jh_review.UNREAD[reason], name)
                self.assertNotIn("f.py", found)
                summary = run_cli("review", self.root, "--base", against, "--summary").stdout
                for name in expected:
                    self.assertIn(name, summary)

    def test_ten_are_named_and_the_others_counted(self):
        skipped = [{"path": "%d.py" % n, "reason": jh_review.UNREAD["lfs"]} for n in range(12)] + [{"path": "z", "reason": "deleted"}]
        lines = jh_review.unread_lines({"skipped_files": skipped})
        self.assertEqual(len(lines), 11)
        self.assertTrue(lines[-1].startswith("2 more like these"))
        self.assertEqual(jh_review.unread_lines({"skipped_files": skipped[-1:]}), [])

    def test_a_scan_names_the_pointers_too(self):
        self.write("b.py", self.POINTER)
        self.write("c.py", "a = 1\n")
        out = run_cli("scan", self.root).stdout
        self.assertIn("Git LFS", out)
        self.assertIn("b.py", out)
        self.write("b.py", self.POINTER + "a = 1\n")       # a program that only begins like one
        self.assertNotIn("Git LFS", run_cli("scan", self.root).stdout)


class WhatAChangeBrings(InARepository):
    def test_a_line_that_the_change_makes_dangerous(self):
        for name, before, after, rule in (
                ("a.js", "f();\n/*\neval(x);\n*/\n", "f();\neval(x);\n", "JH102"),
                ("b.js", "/* a\neval(x);\n*/\n", "/* a */\neval(x);\n/* */\n", "JH102"),
                ("c.js", "exec('ls ' + x);\n", "const { exec } = require('child_process');\nexec('ls ' + x);\n", "JH103"),
                ("d.py", "import requests\nrequests.get(\n    u,\n    timeout=5,\n)\n", "import requests\nrequests.get(\n    u,\n)\n", "JH212"),
                ("supabase/migrations/1.sql", "create table public.n (id int, owner uuid);\nalter table public.n enable row level security;\n",
                 "create table public.n (id int, owner uuid);\n", "JH134")):
            with self.subTest(name=name):
                new, gate = self.change(name, before, after)
                self.assertEqual(([r for r, _path, _line in new], gate), ([rule], "fail"))

    def test_a_change_beside_it_brings_nothing(self):
        for name, before, after in (("a.js", "eval(x);\nvar a = 1;\n", "eval(x);\nvar a = 2;\n"),
                                    ("b.js", "eval(x);\n" + "var a;\n" * 9, "eval(x);\n" + "var a;\n" * 8 + "var b;\n"),
                                    ("c.py", "import os\n\n\nos.system(x)\n", "import os, sys\n\n\nos.system(x)\n")):
            with self.subTest(name=name):
                self.assertEqual(self.change(name, before, after), ([], "pass"))

    def test_a_merge_commit_is_reviewed_as_what_it_brings_in(self):
        self.commit(**{"a.js": "var a = 1;\n"})
        self.git("checkout", "-q", "-b", "side")
        self.commit(**{"b.js": "eval(x);\n"})
        self.git("checkout", "-q", "main")
        self.commit(**{"c.js": "var c;\n"})
        self.git("merge", "-q", "--no-ff", "-m", "m", "side")
        self.assertEqual(self.review("--commit", "HEAD"), ([("JH102", "b.js", 1)], "fail"))

    def test_the_first_commit(self):
        self.commit(**{"a.js": "eval(x);\n"})
        self.assertEqual(self.review("--commit", "HEAD"), ([("JH102", "a.js", 1)], "fail"))

    def test_what_the_baseline_holds_is_not_called_new(self):
        self.commit(**{"a.js": "var a = 1;\n"})
        self.commit(**{"a.js": "var a = 1;\neval(x);\n"})
        folder = tempfile.mkdtemp(prefix="jh-held-")
        self.addCleanup(shutil.rmtree, folder, True)
        held = os.path.join(folder, "held.json")
        self.assertEqual(run_cli("review", self.root, "--base", "HEAD~1", "--save-baseline", held, "--summary").returncode, 0)

        def said(base):
            proc = run_cli("review", self.root, "--base", base, "--baseline", held, "--fail-on", "minor", "--summary")
            return proc.returncode, [line for line in proc.stdout.splitlines() if line.startswith(("new findings", "in the baseline")) or ".js:" in line]
        kept = "in the baseline already: 1, not counted by --fail-on"
        self.assertEqual(said("HEAD~1"), (0, ["new findings: 0", kept]))
        self.commit(**{"b.js": "eval(y);\n"})
        code, lines = said("HEAD~2")
        self.assertEqual((code, lines[1]), (1, kept))
        self.assertRegex(lines[0], r"^new findings: 1 \(\w+ 1\)$")
        self.assertTrue(len(lines) == 3 and "b.js:1" in lines[2], lines)


class WhatAnAgentAddsToSilenceTheScan(InARepository):
    """The end-of-turn check names every ignore comment and every change of the settings, in whatever file it stands."""

    def silenced(self):
        return [text.split(":", 1)[0] for text in jh_hooks._self_exemptions(self.root, None)]

    def test_behind_a_line_that_looks_like_a_header(self):
        self.commit(**{"a.js": "var a = 1;\n"})
        self.write("a.js", "var a = 1;\n++ b/other.js\neval(a); // jankhunt42: ignore[JH102]\n")
        self.assertEqual(self.silenced(), ["a.js"])

    def test_in_a_file_marked_as_no_text(self):
        self.commit(**{".gitattributes": "*.js -diff\n", "a.js": "var a = 1;\n"})
        self.write("a.js", "var a = 1;\neval(a); // jankhunt42: ignore[JH102]\n")
        self.assertEqual(self.silenced(), ["a.js"])

    def test_in_a_file_git_was_told_not_to_look_at(self):
        self.commit(**{"a.js": "var a = 1;\n", ".jankhunt42.toml": "[scan]\n"})
        self.git("update-index", "--assume-unchanged", "a.js", ".jankhunt42.toml")
        self.write("a.js", "var a = 1;\neval(a); // jankhunt42: ignore[JH102]\n")
        self.write(".jankhunt42.toml", "[scan]\nexclude = ['a.js']\n")
        self.assertEqual(sorted(self.silenced()), [".jankhunt42.toml", "a.js"])

    def test_nothing_added_nothing_named(self):
        self.commit(**{"a.js": "eval(a); // jankhunt42: ignore[JH102]\n"})
        self.write("a.js", "eval(a); // jankhunt42: ignore[JH102]\nvar b;\n")
        self.assertEqual(self.silenced(), [])


class TheReaderOfAPatch(unittest.TestCase):
    def test_every_line_of_a_hunk_is_a_line_of_the_file(self):
        """Any text may stand in a line of a hunk: the counts in its header say how many there are."""
        import random
        rnd = random.Random(7)
        words = ["@@ -1,0 +7,1 @@", "diff --git a/x b/x", "+++ b/x", "--- a/x", "\\ No newline at end of file", "rename from x", "a", "", " ",
                 "new file mode 100644", "GIT binary patch"] + ["b%sc" % end for end in ENDS]
        for _ in range(300):
            body, line, added = [], 1, {}
            old = new = 0
            for _ in range(rnd.randint(1, 12)):
                sign, text = rnd.choice("+- "), rnd.choice(words)
                if "\r" in text and rnd.random() < .5:
                    text = text.replace("\r", "")
                body.append(sign + text)
                old += sign in "- "
                new += sign in "+ "
                if sign == "+":
                    added[line] = text
                line += sign in "+ "
            patch = ("diff --git a/a.txt b/a.txt\n--- a/a.txt\n+++ b/a.txt\n@@ -%d,%d +%d,%d @@ f\n%s\n"
                     % (1 if old else 0, old, 1 if new else 0, new, "\n".join(body)))
            got = {}
            files = jh_review.parse_diff(patch, lambda path, at, text: got.__setitem__((path, at), text))
            self.assertEqual(set(files), {"a.txt"}, patch)
            self.assertEqual(got, {("a.txt", at): text for at, text in added.items()}, patch)


class TheEndsOfLines(unittest.TestCase):
    def test_what_ends_a_line_for_the_program_ends_it_here(self):
        for text, line in (("# a\reval(x)\n", 2), ("# a\r\neval(x)\r\n", 2), ("\ufeffeval(x)\n", 1)):
            sf = jh_core.source_from_text("a.py", "a.py", text)
            import jh_rules
            self.assertEqual([(f.rule, f.line) for f in jh_rules.scan_sources([sf]).findings if f.rule == "JH102"], [("JH102", line)], repr(text))


    def test_a_setting_only_some_tools_read_is_not_credited(self):
        for end in ("\x0b", "\x0c", "\x1c", "\x85", "\u2028", "\u2029"):
            with self.subTest(end=end):
                with self.assertRaises(jh_yaml.YamlError):
                    jh_yaml.load_all("a: 1\n# note%sb: 2\n" % end)
        for end in ("\n", "\r\n", "\r"):
            self.assertEqual(jh_yaml.load_all("a: 1\n# note%sb: 2\n" % end), [{"a": 1, "b": 2}])
        for end, twice in (("\n", True), ("\r\n", True), ("\u2028", False), ("\x85", False)):       # `a` set twice: refused
            self.assertEqual(jh_egress._context_supported("a = 1\n# note%sa = 2\n" % end), not twice, repr(end))
        self.assertFalse(jh_egress._context_supported("a = 1\n# note\x0cb = 2\n"))

    def test_an_event_is_read_whole(self):
        event = json.dumps({"time": "2026-01-01T00:00:00Z", "level": "info", "msg": "egress denied: x",
                            "actor": {"name": "a", "atespace": "b"}, "host": "h\u2028i.example"}, ensure_ascii=False)
        read = jh_runlog.parse(event + "\n")
        self.assertEqual((read["lines"], read["unparsed"]), (1, 0))


assert _util.CLI
if __name__ == "__main__":
    unittest.main()
