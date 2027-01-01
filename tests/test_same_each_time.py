"""A file is read the same way each time: whatever the order of a set of texts is in this run, and wherever things stand in memory. (A shell that was
done with gave its place to another one, and what was known of the first was then taken for the second.)"""
import itertools
import os
import subprocess
import sys
import unittest

from _util import SCRIPTS

TESTS = os.path.dirname(os.path.abspath(__file__))
CHILD = r'''
import sys
sys.path[:0] = sys.argv[1:3]
junk = [[i] for i in range(int(sys.argv[3]))]                       # what is made from now on stands elsewhere
del junk[::3]
import hidden_places, jh_core, jh_layout, jh_shell, jh_values, jh_words
from test_same_each_time import some

for what, name, text in some():
    sf = jh_core.source_from_text(name, name, text)
    plain = jh_layout.plain(sf, sf)
    print(what, "|", None if plain is None else (plain.source.raw, plain.cut, sorted(plain.notes)))
    if sf.lang in ("shell", "yaml", "docker", "make"):
        count = [0, 0, 3_000_000, 0] + [0] * len(jh_shell.WORLDS)
        print(what, "|", jh_shell.in_shell(text, sf.lang, None, name) if sf.lang != "shell" else None, end=" ")
        jh_shell._Shell(text, sf.lang, None, None, count, name).run()
        print(count)
    elif sf.lang in ("python", "js", "php", "ruby"):
        read = {"python": jh_values.in_python, "js": lambda said: jh_values.in_script(said, False)}
        print(what, "|", read[sf.lang](text) if sf.lang in read else jh_words.in_words(text, sf.lang))
'''
# functions that call each other, branches that no run takes by itself, texts in texts, tables: much of what is noted while a script is followed
LONG = "#!/bin/bash\nset -- \"$1\" b\n" + "".join('''
f%(n)d() {
  local a=${1:-$(g%(n)d "$2" ${b%(n)d:-"$(h%(n)d)"})}
  if [ "$a" = x ]; then g%(n)d "$a"; elif [ -f "$2" ]; then for i in a b "$a"; do h%(n)d $i; done; else case $a in a*) k%(n)d=${a#a};; *) eval "t%(n)d=\\$k%(n)d";; esac; fi
}
g%(n)d() { while read -r l; do [ "$l" ] && f%(m)d "$l" || bash -c "echo $l; x%(n)d=\\$(h%(m)d)"; done < "$1"; echo "${t%(n)d:=$(echo "$l" | tr a b)}"; }
h%(n)d() { declare -A r%(n)d=([a]=1 [$1]=2); echo "${r%(n)d[$2]:-${r%(n)d[a]}}" | sed "s/1/$1/"; [ -z "$2" ] || return 1; f%(m)d; }
''' % {"n": n, "m": (n + 1) % 9} for n in range(9)) + 'for one in f0 g1 "$2"; do $one a b; done\n[ "$1" ] && f3 || (h4 "$1"; f5) | while read x; do g6 $x; done\n'


def many(functions, calls, inner):
    """Many functions, each of which calls others in branches of its own: a run can come to a place in more ways than are ever tried"""
    out = ["#!/bin/bash"]
    for i in range(functions):
        out += ["f%d() {" % i, '  case "$1" in']
        for n in range(calls):
            on = (i + n + 2) % functions
            out.append('    %s) f%d a; if [ -e "$2" ]; then echo %d; else %s; fi;;' % ("abcdefgh"[n], (i * 3 + n * 7 + 1) % functions, n, "x=${y:-$(f%d b)}" % on if inner else "f%d c" % on))
        out += ["  esac", "}"]
    return "\n".join(out + ["while read -r a b; do", "  f0 $a $b", "done", ""])


def some():
    """(what it is, the name of the file, its text)"""
    import hidden_places as h
    for each, step in ((h.in_shell, 9), (h.of_tools, 9), (h.of_make, 9), (h.in_references, 9), (h.with_the_same_elsewhere_in_a_program, 5),
                       (h.at_unknown_places, 7), (h.scripts_in_scripts, 11), (h.in_branches, 9), (h.in_toml, 9)):
        for row in itertools.islice(each(), 0, None, step):
            yield row[:3]
    yield "a long script", "a.sh", LONG
    yield "many functions", "a.sh", many(20, 3, True)
    yield "steps", ".github/workflows/a.yml", "on: push\njobs:\n  a:\n    runs-on: a\n    steps:\n      - run: |\n" + "".join("          %s\n" % line for line in LONG.split("\n"))


class TheSameEachTime(unittest.TestCase):
    def test_in_another_order_and_at_another_place(self):
        """The second reading, what each reader gives, and the steps that it takes"""
        def read(seed, junk):
            return subprocess.Popen([sys.executable, "-W", "ignore", "-B", "-c", CHILD, SCRIPTS, TESTS, str(junk)], stdout=subprocess.PIPE, text=True, encoding="utf-8",
                                    env=dict(os.environ, PYTHONHASHSEED=str(seed), PYTHONIOENCODING="utf-8"))
        runs = [read(*how) for how in ((0, 0), (1, 50_000), (77, 7_001))]
        first, *others = [run.communicate()[0].splitlines() for run in runs]
        self.assertEqual([run.returncode for run in runs], [0, 0, 0])
        self.assertGreater(len(first), 600)
        for other in others:
            self.assertEqual(len(first), len(other))
            for a, b in zip(first, other):
                self.assertEqual(a, b)


if __name__ == "__main__":
    unittest.main()
