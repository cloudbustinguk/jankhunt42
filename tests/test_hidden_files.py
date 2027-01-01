"""What a scan tells of commands and values that are put together out of parts, form by form. Nothing of it is ever run.

tests/hidden_forms.txt: one shell text a line (\\n is a new line), each read in a script, in a workflow and in a Dockerfile.
tests/hidden_files.txt: whole files. "=== NAME | what is told of it" begins each.

Told of a text: its rules (JH111), with the lines for a file (JH111:7); "?" when the file is named as not read in full; "-" or "nothing" for a harmless one, and
"limit" where it is known that nothing is told of something that is not harmless. A/B/C: told in the script, the workflow and the Dockerfile.

After a change that is meant, `python3 tests/test_hidden_files.py --write` writes down what is told now: look at each line that it changes."""
import collections
import os
import sys
import unittest

import _util  # noqa: F401
import jh_core
import jh_rules

HERE = os.path.dirname(os.path.abspath(__file__))
FORMS, FILES = os.path.join(HERE, "hidden_forms.txt"), os.path.join(HERE, "hidden_files.txt")
RULES = ("JH101", "JH102", "JH103", "JH111", "JH702")


def told(name, text):
    """(the rules and lines, is the file named as not read in full?)"""
    scan = jh_rules.scan_sources([jh_core.source_from_text(name, name, text)])
    return sorted({(f.rule, f.line) for f in scan.findings if f.rule in RULES}), bool(scan.set_aside.get("checks_failed"))


def script(text):
    return "a.sh", "#!/bin/bash\n" + text + "\n"


def workflow(text):
    return ".github/workflows/a.yml", "name: w\non: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: |\n" + \
        "".join("          " + line + "\n" for line in text.split("\n"))


def dockerfile(text):
    return "Dockerfile", "FROM alpine:3.20\n" + ("RUN <<EOS\n" + text + "\nEOS\n" if "\n" in text else "RUN " + text + "\n")


def of_a_form(text):
    some = []
    for form in (script, workflow, dockerfile):
        rules, named = told(*form(text))
        some.append(("+".join(sorted({rule for rule, _ in rules})) + "?" * named) or "-")
    return some[0] if len(set(some)) == 1 else "/".join(some)


def of_a_file(name, text):
    rules, named = told(name, text)
    return (" ".join("%s:%d" % one for one in rules) + " ?" * named).strip() or "nothing"


def forms():
    """(hidden or honest, what is told of it, the line)"""
    part = ""
    with open(FORMS, encoding="utf-8") as f:
        for line in f.read().splitlines():
            if line.startswith("# "):
                part = line[2:]
            else:
                yield (part, *line.split("\t", 1))


def files():
    """(name, what is told of it, its text)"""
    with open(FILES, encoding="utf-8") as f:
        for one in ("\n" + f.read()).split("\n=== ")[1:]:
            head, _, text = one.partition("\n")
            yield (*head.split(" | "), text + "\n" * (not text.endswith("\n")))


class HiddenFiles(unittest.TestCase):
    def test_forms(self):
        count = collections.Counter()
        for part, what, line in forms():
            self.assertEqual(of_a_form(line.replace("\\n", "\n")), what, line)
            count[part, what] += 1
        self.assertEqual({what for part, what in count if part == "hidden"}, {"JH111", "JH702", "?"})     # none that is not told of, or named
        self.assertGreater(sum(n for (part, _), n in count.items() if part == "hidden"), 400)
        self.assertGreater(count["honest", "-"], 50)

    def test_files(self):
        count = collections.Counter()
        for name, what, text in files():
            self.assertEqual(of_a_file(name, text), "nothing" if what == "limit" else what, (name, text))
            count[what if what in ("nothing", "limit") else "?" if what == "?" else "told"] += 1
        self.assertGreater(count["told"], 470)
        self.assertGreater(count["nothing"], 50)
        self.assertLess(count["limit"], 12)
        self.assertLess(count["?"], 6)


def write():
    rows = [(part, of_a_form(line.replace("\\n", "\n")), line) for part, _, line in forms()]
    whole = [(name, what if what == "limit" and of_a_file(name, text) == "nothing" else of_a_file(name, text), text) for name, what, text in files()]
    with open(FORMS, "w", encoding="utf-8") as f:
        for kind in ("hidden", "honest"):
            f.write("# %s\n" % kind + "".join("%s\t%s\n" % row[1:] for row in rows if row[0] == kind))
    with open(FILES, "w", encoding="utf-8") as f:
        f.write("".join("=== %s | %s\n%s" % row for row in whole))


if __name__ == "__main__":
    if "--write" in sys.argv:
        write()
    else:
        unittest.main()
