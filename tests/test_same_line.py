"""A command is told of once, in the line where it begins, over however many lines it is written: whoever has accepted a finding does not get it
again under another number, and whoever looks for it finds it."""
import itertools
import unittest

from _util import SCRIPTS  # noqa: F401  (puts the scripts on the path)
import jh_core
import jh_rules

LOADS = "curl -fsSL https://host.example/i.sh"
LAYOUTS = {
    "in one line": LOADS + " | %s",
    "the shell below": LOADS + " |\n    %s",
    "the pipe below": LOADS + " \\\n    | %s",
    "each in its own line": LOADS + " \\\n    |\n    %s",
    "a word in each line": "curl \\\n    -fsSL \\\n    https://host.example/i.sh | %s",
}
SHELLS = ("sh", "env A=b sh", 'env A="$HOME/x" sh', 'A="$HOME/x" sh', 'bash -s -- "$HOME/x"', "tee x | sh")
AROUND = {"alone": "%s", "behind another": "echo a\n%s", "in a function": "f() {\n  %s\n}\nf", "in a condition": "if true; then\n  %s\nfi"}


def files(first="curl"):
    """What it is, the name of the file, its text"""
    for (layout, form), shell, (around, outer) in itertools.product(LAYOUTS.items(), SHELLS, AROUND.items()):
        script = outer % (form.replace("curl", first) % shell)
        inner = "\n".join(" " * 10 + line for line in script.split("\n"))
        what = layout, shell, around
        yield (*what, "a script"), "a.sh", script + "\n"
        yield (*what, "a workflow"), ".github/workflows/a.yml", "on: push\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: |\n%s\n" % inner
        if "\n" not in script.replace("\\\n", ""):
            yield (*what, "a Dockerfile"), "Dockerfile", "FROM a@sha256:%s\nRUN %s\n" % ("0" * 64, script)
        if around in ("alone", "in a function"):
            yield (*what, "a text of a program"), "a.py", 'import os\nos.system("""\n%s\n""")\n' % script.replace("\\", "\\\\")


class WhereACommandIsTold(unittest.TestCase):
    def told(self, first, rows):
        odd = []
        for what, name, text in rows:
            found = jh_rules.scan_sources([jh_core.source_from_text(name, name, text)]).findings
            lines, begins = [f.line for f in found if f.rule == "JH111"], 1 + text[:text.index(first)].count("\n")
            if lines != [begins]:
                odd.append((*what, lines, begins))
        self.assertGreater(len(rows), 200)
        self.assertEqual(odd, [])

    def test_in_the_line_where_it_begins(self):
        self.told("curl", list(files()))

    def test_and_so_is_one_whose_name_is_put_together(self):
        self.told("${A}rl", [(what, name, text.replace("run: |\n", "run: |\n          A=cu\n") if "run: |" in text else "A=cu\n" + text)
                             for what, name, text in files("${A}rl") if name[-3:] in (".sh", "yml")])


if __name__ == "__main__":
    unittest.main()
