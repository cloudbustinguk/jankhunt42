"""A name or a line of the scanned folder is text in a report: it adds no tag, no link and no line to it, and it writes
nothing to the terminal."""
import contextlib
import importlib.machinery
import importlib.util
import io
import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest

from _util import CLI

import jh_core
import jh_sandbox

# what a comment on a pull request would show as something else than text
NAMES = ("a`<img src=x>`.py", "b``` <a href=x>.py", "[c](https:x.example).py", "d<!--.py", "e|f`.py", "g\\`<b>.py", "![h](x).py",
         "i](x.py", "``.py", "j\n<b>k.py", "l</details>.py", "[m]: x.py", "<https:n.example>.py")
_FENCE_RE = re.compile(r"(?ms)^(`{3,})[^\n`]*\n.*?^\1`*[ ]*$")
_ESCAPE_RE = re.compile(r"\\([!-/:-@\[-`{-~])")
_OWN = ("  <details><summary>where</summary>", "  </details>")


def outside_code(markdown):
    """What a reader of Markdown does not take for code, with every escaped character as a dot."""
    out = []
    for line in _FENCE_RE.sub("", markdown).split("\n"):
        if line in _OWN:
            continue
        i = 0
        while i < len(line):
            run = re.match("`+", line[i:])
            if run:
                closing = next((m for m in re.finditer("`+", line[i + run.end():]) if len(m.group()) == run.end()), None)
                if closing:
                    i += run.end() + closing.end()
                    continue
                out.append(run.group())
                i += run.end()
            elif _ESCAPE_RE.match(line, i):
                out.append(".")
                i += 2
            else:
                out.append(line[i])
                i += 1
        out.append("\n")
    return "".join(out)


class Reports(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        loader = importlib.machinery.SourceFileLoader("jh_cli_names", CLI)
        cls.cli = importlib.util.module_from_spec(importlib.util.spec_from_loader("jh_cli_names", loader))
        loader.exec_module(cls.cli)
        cls.root = tempfile.mkdtemp(prefix="jh-names-")
        for name in NAMES:
            with contextlib.suppress(OSError):              # (a system that does not take such a name)
                with open(os.path.join(cls.root, name), "w", encoding="utf-8") as fh:
                    fh.write("import os, requests\nos.system(x)\nrequests.get('https://a.example/`<i>`')\neval(x)  # `<u>` [z](y)\n")
        with open(os.path.join(cls.root, ".mcp.json"), "w", encoding="utf-8") as fh:
            json.dump({"mcpServers": {name: {"command": "npx", "args": ["-y", "p" + name]} for name in NAMES}}, fh)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.root, True)

    def run_(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            self.cli.main(list(args))
        return out.getvalue(), err.getvalue()

    def plain(self, markdown):
        shown = outside_code(markdown)
        self.assertNotRegex(shown, r"<[A-Za-z/!?]")
        self.assertNotRegex(shown, r"\][(\[:]")
        self.assertNotIn("`", shown)
        self.assertNotIn("\n<b>k", markdown)

    def test_scan_map_and_passport(self):
        for args in (("scan", "--min-severity", "info"), ("scan", "--score"), ("map",), ("passport",)):
            with self.subTest(args=args):
                out, _err = self.run_(args[0], self.root, "--md", *args[1:])
                self.assertGreater(len(out), 200)
                self.plain(out)

    @unittest.skipUnless(shutil.which("git"), "git unavailable")
    def test_review(self):
        root = os.path.join(self.root, "r")
        os.mkdir(root)
        env = dict(os.environ, GIT_AUTHOR_NAME="f", GIT_AUTHOR_EMAIL="fixture@example.invalid", GIT_COMMITTER_NAME="f", GIT_COMMITTER_EMAIL="fixture@example.invalid")

        def git(*args):
            subprocess.run(["git", "-C", root, *args], check=True, capture_output=True, env=env)
        git("init", "-q", "-b", "a`<b>`")
        git("commit", "-q", "--allow-empty", "-m", "a")
        for name in os.listdir(self.root):
            if name != "r":
                shutil.copy(os.path.join(self.root, name), os.path.join(root, name))
        git("add", "-A")
        for form in ("--md", "--brief"):
            with self.subTest(form=form):
                out, _err = self.run_("review", root, "--staged", form, "--min-severity", "info")
                self.assertIn("JH103", out)
                self.plain(out)

    def test_sandbox(self):
        hostile = "a`<img src=x>`[b](c)\n<b>k"
        step = {"surface": "install", "name": hostile, "source": hostile, "command": hostile, "exit": 1, "traced": True, "note": hostile}
        event = {"verdict": "ALERT", "kind": "network", "detail": hostile, "process": hostile, "step": hostile}
        out = jh_sandbox.render_markdown({"image": hostile, "engine": hostile, "coverage": {"state": "partial", "gaps": [hostile]}, "steps": [step],
                                          "events": [event], "limits": [hostile]})
        self.assertIn("ALERT", out)
        self.plain(out)

    def test_a_name_writes_nothing_to_the_terminal(self):
        out, err = self.run_("scan", os.path.join(self.root, "no\x1b[2Jsuch\rfolder"), "--json")
        self.assertNotRegex(out + err, "[\x00-\x09\x0b-\x1f\x7f\u202e]")
        self.assertIn("cannot read", err)


class TextAsCode(unittest.TestCase):
    def test_the_text_cannot_end_the_code(self):
        for text in ("", " ", "`", "``", "a`b", "a``b`", "\\`<b>", "`a`", "a\nb", "a\\"):
            with self.subTest(text=text):
                span = jh_core.code_span(text)
                self.assertEqual(outside_code(span).strip(), "")
                self.assertNotIn("\n", span)

    def test_a_pipe_ends_no_cell(self):
        for text in ("a|b", "a\\|b", "a\\\\|b", "|"):
            with self.subTest(text=text):
                row = "| x | %s |" % jh_core.code_span(text, cell=True)
                self.assertEqual(len(re.findall(r"(?<!\\)(?:\\\\)*\|", row)), 3)

    def test_a_line_of_a_report(self):
        for text in ("<b>", "[a](b)", "![a](b)", "[a][b]", "[a]: b", "<!-- a", "`<b>", "`a` <b>", "<https://a.example>"):
            with self.subTest(text=text):
                shown = outside_code(jh_core.finished_markdown(["- " + text]))
                self.assertNotRegex(shown, r"<[A-Za-z/!?]|\][(\[:]|`")
        self.assertEqual(jh_core.finished_markdown(["- a `<b>` c", "  </details>", "a < b, c > d"]), "- a `<b>` c\n  </details>\na < b, c > d")
        self.assertNotIn("\nb", jh_core.finished_markdown(["a\nb"]))


if __name__ == "__main__":
    unittest.main()
