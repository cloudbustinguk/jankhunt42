"""What a script does from line to line, as bash, dash and busybox sh do it: files that it writes and reads again, loops, functions, sub-shells, traps, statuses, here-documents, sums, the
programs for texts, and where a quoted text ends for which of them.

tests/shell_scripts.txt holds the answers that the three gave, one script a line in JSON (see its first lines, and tests/_judges.py for the machine). It was chosen out of about 500,000 scripts
that they were asked: those that an older reader got wrong, one of each shape, those that come by a line of the reader by which few others come, and some of
the rest. No shell is started here."""
import json
import unittest
from pathlib import Path

import _util  # noqa: F401  (puts the scripts on the path)
from _judges import OnAMachine, fits, known

ANSWERS = Path(__file__).resolve().parent / "shell_scripts.txt"


def scripts():
    for number, line in enumerate(ANSWERS.read_text(encoding="utf-8").split("\n"), 1):
        if line and line[0] != "#":
            script, *cells = json.loads(line)
            yield number, script, dict(zip(("bash", "dash", "ash"), cells))


class WhatAScriptDoes(OnAMachine, unittest.TestCase):
    def judged(self, kind):
        self.on(kind)
        exact, among, wrong = 0, 0, []
        for number, script, answers in scripts():
            if not answers[kind]:
                continue
            reader = self.runs(kind, script + "\n")
            held = known(reader)
            for n, said in answers[kind].items():
                have = held.get(n.lstrip("~"), set())
                exact, among = exact + (n[0] != "~"), among + (n[0] == "~")
                right = all(fits(one, have) for one in said) if n[0] == "~" else have == set(said)
                if not right or reader.count[1]:
                    wrong.append("line %d, p%s: %s says %r, the reader %r" % (number, n, kind, said, sorted(have)))
        self.assertEqual(wrong, [], "\n".join(wrong[:20]))
        return exact, among

    def test_bash(self):
        exact, among = self.judged("bash")
        self.assertGreater(exact, 7200)
        self.assertLess(among, 1800)

    def test_dash(self):
        exact, among = self.judged("dash")
        self.assertGreater(exact, 5600)
        self.assertLess(among, 1300)

    def test_busybox(self):
        exact, among = self.judged("ash")
        self.assertGreater(exact, 5600)
        self.assertLess(among, 1450)


if __name__ == "__main__":
    unittest.main()
