"""tests/among_many.txt: a row for each of twenty-five cases in four kinds of file - a makefile, a shell script, a step of a workflow, and a workflow
whose values stand in a list. In each case a piece of what a rule asks for (of an option that only an agent has, of an agent's name with its option,
of a key) is one of many values of a name, and the rest of it stands in the line that uses the name, or in a second name.

Each case is made thirty times: with the piece as the first, the middle and the last of 1, 2, 8, 9, 10, 17, 40, 65, 66 and 100 values. For each of the
thirty the row has a letter: T - the rule tells of it; N - the file is named as not read in full, and the rule tells nothing.

A reader keeps a limited number of the texts that a name can be. However many there are: a piece that matters among them is told of, or the file is
named. Never neither; and where the table says that it is told of, naming the file is not enough.

A row: the kind of file, what the case is, the rule, the thirty letters, and (JSON) the pieces by the names that have them and the line that uses the
names. The table is made from measured answers; the texts are put together here."""
import collections
import json
import os
import unittest

import _util  # noqa: F401
import jh_core
import jh_rules

ROWS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "among_many.txt")
KS = (1, 2, 8, 9, 10, 17, 40, 65, 66, 100)
NAMED_ONLY = {"make": 39, "sh": 0, "step": 0, "list": 0}                                              # of the 750 files of each kind: how many are named, with nothing told


def alts(kind, var, k, at, value):
    """k values of a name, the i-th is the piece"""
    words = [value if i == at else "w%d" % i for i in range(k)]
    if kind == "make":
        return "".join("ifdef X%d\n%s = %s\nendif\n" % (i, var, one) for i, one in enumerate(words))
    if kind == "list":
        return "        %s: [%s]\n" % (var, ", ".join(words))
    return "".join("if [ \"$X\" = %d ]; then %s='%s'; fi\n" % (i, var, one) for i, one in enumerate(words))


def ref(kind, var):
    return "$(%s)" % var if kind == "make" else "${{ matrix.%s }}" % var if kind == "list" else "${%s}" % var


def frame(kind, sets, line):
    if kind == "make":
        return "Makefile", sets + "all:\n\t%s\n" % line
    if kind == "sh":
        return "a.sh", "#!/bin/sh\n" + sets + line + "\n"
    if kind == "step":
        body = sets + line + "\n"
        return ".github/workflows/a.yml", "jobs:\n  a:\n    runs-on: x\n    steps:\n      - run: |\n" + "".join("          %s\n" % one for one in body.splitlines())
    return ".github/workflows/a.yml", "jobs:\n  a:\n    runs-on: x\n    strategy:\n      matrix:\n" + sets + "    steps:\n      - run: %s\n" % line


def rows():
    out = []
    with open(ROWS, encoding="utf-8") as lines:
        for line in lines:
            kind, what, rule, letters, more = line.rstrip("\n").split("\t")
            out.append((kind, what, rule, letters, *json.loads(more)))
    return out


def files(kind, pieces, line):
    """The thirty files of a row, in the order of its letters: (name, text)"""
    for place in range(3):
        for k in KS:
            at = (0, k // 2, k - 1)[place]
            sets = "".join(alts(kind, var, k, at, piece) for var, piece in pieces.items())
            yield frame(kind, sets, line.format(**{var: ref(kind, var) for var in pieces}))


def told(name, text, rule):
    """Is the rule told of in this file, and is the file named as not read in full?"""
    got = jh_rules.scan_sources([jh_core.source_from_text(name, name, text)])
    return any(one.rule == rule for one in got.findings), "not_read_in_full" in json.dumps(got.set_aside, default=str)


class AmongMany(unittest.TestCase):
    def test_the_table_is_whole(self):
        count, named = collections.Counter(), collections.Counter()
        for kind, what, rule, letters, pieces, line in rows():
            count[kind] += 1
            named[kind] += letters.count("N")
            self.assertEqual((len(letters), set(letters) <= set("TN")), (3 * len(KS), True), (kind, what))
            self.assertTrue(pieces and all("{%s}" % var in line for var in pieces), (kind, what))
        self.assertEqual(dict(count), {kind: 25 for kind in NAMED_ONLY})
        self.assertEqual(dict(named), NAMED_ONLY)

    def test_told_of_or_named(self):
        n = 0
        for kind, what, rule, letters, pieces, line in rows():
            got = []
            for name, text in files(kind, pieces, line):
                n += 1
                is_told, named = told("m%d/%s" % (n, name), text, rule)
                got.append("T" if is_told else "N" if named else "-")
            with self.subTest(kind=kind, what=what):
                self.assertEqual("".join(got), letters)

    def test_the_plain_twins(self):
        """What the cases are pieces of is told of when it is written plainly, in each kind of file"""
        for n, (kind, what, rule, letters, pieces, line) in enumerate(rows()):
            name, text = frame(kind, "", line.format(**pieces))
            with self.subTest(kind=kind, what=what):
                self.assertEqual(told("twin%d/%s" % (n, name), text, rule), (True, False))


if __name__ == "__main__":
    unittest.main()
