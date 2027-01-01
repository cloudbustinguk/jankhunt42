"""Signs that are no plain letters, as bash, dash and busybox sh take them: the escapes of $'...', printf and echo; counting and cutting by letters or
by bytes; signs beyond ASCII and control signs in words, names and numbers; the carriage return, which is a letter to a shell like any other.

tests/shell_signs.txt is made as tests/shell_answers.txt is: one script a line (\\n stands for a new line, a control sign for its picture, U+2400 and
so on), and behind it what bash, dash and busybox sh said for every  echo "p1:..."  in it when the scripts were made. Nothing is there where a
shell takes no such script, and = where it says what bash says. A ~ before the number: the reader knows less than the shell - there the outcome
hangs on the machine (whether it counts letters or bytes, how it orders texts), or on a step that is not followed - and what the shell says has to
be among the things it takes for possible. No shell is started here."""
import json
import unittest
from pathlib import Path

import _util  # noqa: F401  (puts the scripts on the path)
from _judges import OnAMachine, fits, known

ANSWERS = Path(__file__).resolve().parent / "shell_signs.txt"
PICTURES = {chr(0x2400 + n): chr(n) for n in range(32)}
PICTURES["\u2421"] = "\x7f"


def scripts():
    for number, line in enumerate(ANSWERS.read_text(encoding="utf-8").split("\n"), 1):
        if line:
            script, *cells = line.split("\t")
            cells = [json.loads(cells[0]) if cell == "=" else json.loads(cell) if cell else {} for cell in cells]
            yield number, "".join(PICTURES.get(sign, sign) for sign in script.replace("\\n", "\n")), dict(zip(("bash", "dash", "ash"), cells))


class TheShellsAnswers(OnAMachine, unittest.TestCase):
    def judged(self, kind):
        self.on(kind)
        asked, wrong = 0, []
        for number, script, answers in scripts():
            if not answers[kind]:
                continue
            reader = self.runs(kind, script + "\n")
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
        self.assertGreater(self.judged("bash"), 7400)

    def test_dash(self):
        self.assertGreater(self.judged("dash"), 6100)

    def test_busybox(self):
        self.assertGreater(self.judged("ash"), 6250)

    def test_a_control_sign_stands_as_its_picture(self):
        text = ANSWERS.read_text(encoding="utf-8")
        self.assertEqual([sign for sign in text if ord(sign) < 32 and sign not in "\n\t"], [])
        self.assertGreater(sum(1 for _, script, _ in scripts() if "\r" in script), 100)


if __name__ == "__main__":
    unittest.main()
