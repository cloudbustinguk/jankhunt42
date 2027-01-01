"""What the shell reader knows of a script that it only reads, against what bash, dash and busybox sh said when they ran the same script.

tests/shell_answers.txt has one script a line (\\n stands for a new line, \u2409 for a tab), and behind it the answers of bash, dash and busybox sh for
every  echo "p1:..."  in it, as they were written down when the scripts were made. Nothing is there where a shell takes no such script,
and = where it says what bash says. A ~ before the number: the reader knows less than the shell, and what the shell says has to be
among the things it takes for possible. No shell is started here."""
import json
import re
import unittest
from pathlib import Path

import _util  # noqa: F401  (puts the scripts on the path)
import jh_filters
import jh_shell
from _judges import OnAMachine, fits, known

ANSWERS = Path(__file__).resolve().parent / "shell_answers.txt"
# what differs between a script in a file and one that is handed over with -c (makefiles), or that runs with other options (workflows)
OTHERWISE = re.compile(r"\$-|\{-|#-\}|\bset -|LINENO|FUNCNAME|BASH_|\$0|\{0|SHELLOPTS|BASHOPTS|shopt|\$_|\{_|caller|\||return|readonly|\beval\b|\. |source|\$\{y-?:-|"
                       r"PWD|1/0|\[-9\]|\[\]|exit|OPTIND|\$\(\(echo|!\(|\+\(|\$'|:\?")


def scripts():
    for number, line in enumerate(ANSWERS.read_text(encoding="utf-8").split("\n"), 1):
        if line:
            script, *cells = line.split("\t")
            cells = [json.loads(cells[0]) if cell == "=" else json.loads(cell) if cell else {} for cell in cells]
            yield number, script.replace("\\n", "\n").replace("\u2409", "\t"), dict(zip(("bash", "dash", "ash"), cells))


class TheShellsAnswers(OnAMachine, unittest.TestCase):
    def judged(self, kind):
        self.on(kind)
        asked, wrong = 0, []
        for number, script, answers in scripts():
            if not answers[kind] or kind != "bash" and answers[kind] == answers["bash"] and number % 3:
                continue                                            # (of what every shell says alike, a third is asked once more)
            reader = self.runs(kind, "#!/bin/sh\n" * (kind != "bash") + script + "\n")               # (so it was asked: the numbers of its lines say so)
            held = known(reader)
            for n, said in answers[kind].items():
                asked += 1
                have = held.get(n.lstrip("~"), set())
                right = all(fits(one, have) for one in said) if n[0] == "~" else have == set(said)
                if not right or reader.count[1]:
                    wrong.append("line %d, p%s: %s says %r, the reader %r" % (number, n, kind, said, sorted(have)))
        self.assertEqual(wrong, [], "\n".join(wrong[:20]))
        return asked

    def test_bash(self):
        self.assertGreater(self.judged("bash"), 5700)

    def test_dash(self):
        self.assertGreater(self.judged("dash"), 1000)

    def test_busybox(self):
        self.assertGreater(self.judged("ash"), 1000)

    def in_another_format(self, form):
        """The same script read out of another file says the same"""
        self.on("bash")
        asked, wrong = 0, []
        for number, script, answers in scripts():
            said = {n: set(one) for n, one in answers["bash"].items() if n[0] != "~"}
            if not said or OTHERWISE.search(script):
                continue
            made = form(script)
            if made is None:
                continue
            held = made
            for n, one in said.items():
                asked += 1
                if held.get(n) != one:
                    wrong.append("line %d, p%s: %r, and here %r" % (number, n, sorted(one), sorted(held.get(n, ()))))
        self.assertEqual(wrong, [], "\n".join(wrong[:20]))
        return asked

    def test_in_a_makefile(self):
        def form(script):
            if "\n" in script or script[:1] in "-+@":
                return None
            text = "SHELL := /bin/bash\nall:\n\t@" + script.replace("$", "$$") + "\n"
            return known(self.runs("bash", text, "make", "Makefile"))
        self.assertGreater(self.in_another_format(form), 800)

    def test_in_a_recipe_that_one_shell_reads(self):
        def form(script):
            if "\n" not in script or re.search(r"\n[ \t]*[-+@]|\n\t", script):
                return None                                         # (make takes such a sign away, and the tabs in front, whatever they are to the shell)
            script = "\n".join(line.lstrip(" \t@+-") for line in script.split("\n"))
            lines = script.replace("$", "$$").split("\n")
            text = "SHELL := /bin/bash\n.ONESHELL:\nall:\n" + "".join(
                "\t%s%s\n" % ("" if n and lines[n - 1].endswith("\\") else "@", line) for n, line in enumerate(lines))         # (a line that goes on is no new one)
            whole = self.runs("bash", text, "make", "Makefile")
            inner = max(whole.inners.values(), key=lambda one: len(one.text), default=whole)
            self.assertIn(inner.text, (script, jh_shell.run_on(script)), "the recipe as one script")
            return known(self.runs("bash", inner.text + "\n"))
        self.assertGreater(self.in_another_format(form), 300)

    def test_in_a_workflow(self):
        def form(script):
            if "${{" in script:
                return None
            text = "on: push\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: |\n" + "".join("          %s\n" % line if line else "\n" for line in script.split("\n"))
            return known(self.runs("bash", text, "yaml", ".github/workflows/a.yml"))
        self.assertGreater(self.in_another_format(form), 1500)

    def test_wherever_a_block_stands_and_however_it_is_written(self):
        """A text over two lines and a here-document in `run: |`: the shell gets them without the blanks that the block is set in by"""
        self.on("bash")
        lines = ["cat <<END > f0.txt", "q", "END", 'echo "p4:$(cat f0.txt)"', "x=$(cat <<END", "ab", "  c", "END", ")", 'echo "p1:$x"', "y='d", "e'", 'echo "p2:$y"', 'z="f\\', 'g"', 'echo "p3:$z"']
        wanted, asked = {"p1:ab\n  c", "p2:d\ne", "p3:fg", "p4:q"}, 0
        for sign, more in (("|", 2), ("|", 4), ("|-", 2), ("|-", 4), ("|+", 2), ("|+", 4), ("| # a remark", 2), ("|2", 2), ("|-2", 2), ("|2-", 2)):
            for first in ("- run: ", "- name: q\n        run: "):
                for above in ([], [""], ["", ""], ["   "], ["   ", "   "]):
                    for below in ("", "\n", "\n\n", "\n      - run: echo\n", "\n  b:\n    runs-on: y\n", "\nenv:\n  Z: 1\n"):
                        text = "on: push\njobs:\n  a:\n    runs-on: x\n    steps:\n      %s%s\n%s%s" % (
                            first, sign, "\n".join(above + [" " * (8 + more) + line for line in lines]), below)
                        reader = self.runs("bash", text, "yaml", ".github/workflows/a.yml")
                        with self.subTest(sign=sign, more=more, first=first, above=above, below=below):
                            self.assertEqual({jh_filters.unparted(one) for held in reader.exact.values() for one in held if one[:1] == "p"}, wanted)
                        asked += 1
        self.assertEqual(asked, 600)


if __name__ == "__main__":
    unittest.main()
