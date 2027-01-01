"""What the reader of makefiles takes a reference for, against what GNU make 4.4.1 said of the same file.

tests/make_answers.txt has one makefile a line, made at random from harmless words, and the references that were asked of it: the reference, a sign, and
what make said. = is there where the reader says the very same. ~ is there where it takes more for possible: a name that no line sets, a value that is set
under a condition or for one rule only. What make says has to be among that, or the mark of what nobody knows. No make and no shell is started here."""
import json
import unittest
from pathlib import Path

import _util  # noqa: F401  (puts the scripts on the path)
import jh_filters
import jh_refs
import jh_shell

ANSWERS = Path(__file__).resolve().parent / "make_answers.txt"


def made_of(text):
    return jh_refs.Make(text, jh_shell._Shell("", "shell").printed)


class Answers(unittest.TestCase):
    def test_every_reference(self):
        asked = 0
        for number, line in enumerate(ANSWERS.read_text(encoding="utf-8").splitlines(), 1):
            text, rows = json.loads(line)
            make = made_of(text)
            for reference, sign, answer in rows:
                asked += 1
                got = make.fill(reference, {})
                with self.subTest(line=number, asked=reference):
                    if sign == "=":
                        self.assertEqual(got, [answer])
                    else:
                        self.assertTrue(answer in got + [""] or any(mark in one for one in got for mark in (jh_filters.HOLE, jh_filters.HIDDEN)), (answer, got))
        self.assertGreater(asked, 700)


class NamesOfMake(unittest.TestCase):
    """The names that make itself gives a value"""

    def test_what_they_are(self):
        for text, asked, said in (("", "$(CC) $(CXX) $(RM) $(CPP) $(F77) $(MAKE) $(SHELL)", ["cc g++ rm -f cc -E f77 make /bin/sh"]), ("CC = a b", "$(CC)", ["a b"]),
                                  ("CC += -O2", "$(CC)", ["cc -O2"]), ("CC := $(CC) -O2\nCC += -g", "$(CPP)", ["cc -O2 -g -E"]), ("RM =", "$(RM)x", ["x"]),
                                  ("CC ?= a", "$(CC)", ["a", "cc"]), ("X ?= a", "$(X)", ["a"]), ("all: CC = a", "$(CC)", ["a", "cc"]), ("", "$(NOBODY)", [jh_filters.HOLE])):
            with self.subTest(text, asked=asked):
                self.assertEqual(made_of(text).fill(asked, {}), said)

    def test_a_name_that_is_set_under_a_condition(self):
        """It can be nothing, too"""
        hole = jh_filters.HOLE
        for text, said in (("ifdef Q\nX = z\nendif", [hole, "z"]), ("ifdef Q\nX += z\nendif", [hole, "z"]), ("ifdef Q\ndefine X\nz\nendef\nendif", [hole, "z"]), ("X = a\nifdef Q\nX = z\nendif", ["a", "z"]),
                           ("ifdef Q\nX = z\nelse\nX = y\nendif", [hole, "z", "y"]), ("ifdef Q\nCC = z\nendif\nX = $(CC)", ["cc", "z"]), ("ifdef Q\nendif\nX = z", ["z"]),
                           ("ifdef Q\nX = z\nendif\nX = y", [hole, "z", "y"])):
            with self.subTest(text):
                self.assertEqual(made_of(text).fill("$(X)", {}), said)


if __name__ == "__main__":
    unittest.main()
