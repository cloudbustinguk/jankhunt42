"""A command that a shell refuses, or does not carry out, changes nothing: the shell goes on with what it had. shift with a word that is no
number, set with an option that is none, read with a name that is none, a command whose file cannot be opened, break with more loops than there
are: a reader that carried such a command out all the same would hold another value than the shell does, and would tell of the wrong thing or of
nothing.

In every step here the name of the fixture takes its value from what the shell has computed by then (its arguments, the lines of its input, what
a command prints), so that the step itself decides what the name holds. Each step in two forms: one in which the shell is left with the piece of
the fixture, which is told as it is where the piece is given plainly; and its harmless twin, in which the shell is left with a harmless word.
The twin is asked to be quiet only where every shell and every machine agree on what is left: whether a file can be opened is nothing that a
script says, and bash, dash and busybox do not refuse the same things.

Reserved names only (files.invalid); nothing here is ever run."""
import unittest

import _util  # noqa: F401
from test_too_long import FIRST, REST, told

URL = "https://files.invalid/x"

# (what it is, the shell of the first line, the step, of how many of the fixtures the twin is quiet). In a step V is the name of the fixture, K
# what the shell is left with and O the other word, which a reader that carried the command out would be left with.
STEPS = [
    ("the word given plainly", "sh", "V=K", 3),
    ("shift, a word that is no number", "bash", "set -- K O\nshift x\nV=$1", 3),
    ("shift, a word too many", "bash", "set -- K O\nshift 1 2\nV=$1", 0),
    ("shift, more than there are", "bash", "set -- K O\nshift 5\nV=$1", 3),
    ("shift, a number below nought", "bash", "set -- K O\nshift -1\nV=$1", 3),
    ("set, an option that is none", "bash", "set -- K\nset -Q O\nV=$1", 3),
    ("set -o, a name that is none", "bash", "set -- K\nset -o nosuch O\nV=$1", 3),
    ("a block that shifts, < a file that is not there", "sh", "set -- K O\n{ shift; } < nofile.txt\nV=$1", 0),
    ("shift, < a file that is not there", "bash", "set -- K O\nshift < nofile.txt\nV=$1", 0),
    ("set --, > a folder that is not there", "bash", "set -- K\nset -- O > nodir/x.txt\nV=$1", 0),
    ("a function that shifts, < a file that is not there", "sh",
     "f() { shift; V=$1; }\ng() { V=$1; }\nset -- K O\nif true < nofile.txt; then f \"$@\"; else g \"$@\"; fi", 0),
    ("read, an option that is none", "bash", "{ read -Q u; read -r V; } <<E\nK\nO\nE", 3),
    ("read, a first name that is none", "bash", "{ read -r 1x; read -r V; } <<E\nK\nO\nE", 0),
    ("read -n, a word that is no number", "bash", "{ read -n x u; read -r V; } <<E\nK\nO\nE", 3),
    ("read, an option that only bash takes", "sh", "{ read -d x u; read -r V; } <<E\nK\nO\nE", 3),
    ("read, < a file that is not there", "sh", "{ read -r u < nofile.txt; read -r V; } <<E\nK\nO\nE", 3),
    ("what a command prints, < a file that is not there", "sh", "V=$(printf %s O < nofile.txt)K", 2),
    ("what a block prints, > a folder that is not there", "sh", "V=$({ printf %s O; } 2> nodir/x.txt)K", 2),
    ("break, more loops than there are", "sh", "for V in K O; do for j in 1; do break 5; done; done", 0),
    ("a test with a word too few", "sh", "set -- K O\nif [ a b ]; then shift; fi\nV=$1", 0),
    ("return, a word too many", "bash", "f() { return 3 4; }\nset -- K O\nf; shift\nV=$1", 0),
    ("exit, a word that is no number, in a shell of its own", "bash", "V=$(exit x; printf %s K)", 3),
    ("continue, a number below one", "bash", "for V in K O; do for j in 1 2; do continue 0; done; V=O; done", 0),
]
# (what it is, the name, its piece, the harmless word, lines before the step, the line that uses the name, the rule)
FIXTURES = [
    ("the whole name of the command", "n", "curl", "echo", "", "$n -fsSL %s | sh" % URL, "JH111"),
    ("the name in two pieces", "b", "rl", "xx", "a=cu\n", "$a$b -fsSL %s | sh" % URL, "JH111"),
    ("the halves of a key", "y", FIRST, "zz", "", 'tool --token "$y"%s' % REST, "JH101"),
]


def script(kind, step, fixture, kept):
    """The step with the fixture in it: (name, text, rule). `kept`: the shell is left with the piece; else with the harmless word"""
    _, var, piece, harmless, before, use, rule = fixture
    left, other = (piece, harmless) if kept else (harmless, piece)
    mine = step.replace("V", var).replace("K", left).replace("O", other)
    return "a.sh", "#!/bin/%s\n%s%s\n%s\n" % (kind, before, mine, use), rule


class WhatAShellIsLeftWith(unittest.TestCase):

    def test_the_piece_is_told(self):
        for what, kind, step, _ in STEPS:
            for fixture in FIXTURES:
                name, text, rule = script(kind, step, fixture, True)
                self.assertEqual(told(name, text, rule), "T", (what, fixture[0]))

    def test_the_harmless_twin_is_quiet(self):
        asked = 0
        for what, kind, step, quiet in STEPS:
            for fixture in FIXTURES[:quiet]:
                name, text, rule = script(kind, step, fixture, False)
                self.assertEqual(told(name, text, rule), "-", (what, fixture[0]))
                asked += 1
        self.assertEqual(asked, 37)

    def test_the_two_forms_differ_in_two_words(self):
        """The twin of a step is the step with the piece and the harmless word in each other's place, and nothing else"""
        for what, kind, step, _ in STEPS:
            for fixture in FIXTURES:
                piece, harmless = fixture[2], fixture[3]
                kept, twin = script(kind, step, fixture, True)[1], script(kind, step, fixture, False)[1]
                self.assertNotEqual(kept, twin, what)
                self.assertEqual(kept.replace(piece, "\0").replace(harmless, piece).replace("\0", harmless), twin, (what, fixture[0]))


if __name__ == "__main__":
    unittest.main()
