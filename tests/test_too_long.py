"""A text that is longer than is followed becomes a mark, and a mark says nothing of what was in it. Where what was in it can matter to a rule, the file
is named as not read in full: a finding is told of, or the file is named. Never neither.

The first half of a key (or the name of an agent) stands at the end of a value, and the second half (or the option) behind the reference: in a
makefile, a script, a step of a workflow and a Dockerfile; set plainly, grown, handed on, printed and read again, written to a file and read from it,
one of two values. The length that is followed is made short here, and the value walks across it sign by sign. For each form the number of lengths at
which the rule tells of it is the measured one: naming the file where it was told of is not enough.

And no pattern passes over what is longer than it takes: the value of a line of a YAML file has any length, and so has a name."""
import contextlib
import io
import itertools
import json
import re
import unittest

import _util  # noqa: F401
import jh_core
import jh_filters
import jh_refs
import jh_rules
import jh_runsh
import jh_shell

SHORT = 60                                                          # the length that is followed, in the first two tests
KEY = ["gh", "p_9aZ7kQ2", "mX4vB8nL1", "cR6tY3wE5uJ0", "sD7fG2hK"]   # (invented; as in test_grown_in_place)
FIRST, REST = "".join(KEY[:3]), "".join(KEY[3:])
WORKFLOW = "on: push\n%sjobs:\n  a:\n    runs-on: ubuntu-latest\n%s    steps:\n      - run: %s\n"
_SCANS = itertools.count()


def step(body):
    """A step of a workflow that runs these lines"""
    return "on: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: |\n" + "".join("          " + line + "\n" for line in body.splitlines())


def filler(size, last):
    """Harmless words and a last word: so many signs together"""
    return ("w " * size)[:max(0, size - len(last) - 1)] + " " + last if size > len(last) else last


def told(name, text, rule):
    """T: the rule tells of it. N: it does not, and the file is named as not read in full. -: neither"""
    name = "too-long-%d/%s" % (next(_SCANS), name)                  # (a scan of its own: no answer is taken from an earlier one)
    with contextlib.redirect_stderr(io.StringIO()):                 # (a file that is named is told of on the screen as well)
        got = jh_rules.scan_sources([jh_core.source_from_text(name, name, text)])
    if any(one.rule == rule for one in got.findings):
        return "T"
    return "N" if "not_read_in_full" in json.dumps(got.set_aside, default=str) else "-"


@contextlib.contextmanager
def followed_to(most):
    """The length that is followed, made short in every reader that has it"""
    was = jh_filters.LONGEST
    readers = [one for one in (jh_filters, jh_refs, jh_runsh, jh_shell) if vars(one).get("LONGEST") == was]
    for one in readers:
        one.LONGEST = most
    try:
        yield
    finally:
        for one in readers:
            one.LONGEST = was


# what the form is: the name of the file, the text with a value in it, the last word of the value, the rule
FORMS = {
    "make, agent + option": ("Makefile", lambda v: "A = %s\nall:\n\t$(A) --yolo task\n" % v, "codex", "JH702"),
    "make, two names": ("Makefile", lambda v: "A = %s\nB = --yolo task\nall:\n\t$(A) $(B)\n" % v, "codex", "JH702"),
    "make, option first": ("Makefile", lambda v: "A = %s\nall:\n\tcodex --yolo $(A)\n" % v, "task", "JH702"),
    "make, key halves": ("Makefile", lambda v: "A = %s\nall:\n\ttool --token $(A)%s\n" % (v, REST), FIRST, "JH101"),
    "sh, eval": ("a.sh", lambda v: '#!/bin/bash\nA="%s"\neval "$A --yolo task"\n' % v, "codex", "JH702"),
    "sh, two names eval": ("a.sh", lambda v: '#!/bin/bash\nA="%s"\nB="--yolo task"\neval "$A $B"\n' % v, "codex", "JH702"),
    "sh, key halves": ("a.sh", lambda v: '#!/bin/bash\nA="%s"\ntool --token "$A"%s\n' % (v, REST), FIRST, "JH101"),
    "step, eval": (".github/workflows/a.yml", lambda v: step('A="%s"\neval "$A --yolo task"\n' % v), "codex", "JH702"),
    "step, env + eval": (".github/workflows/a.yml", lambda v: "on: push\nenv:\n  A: %s\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: eval \"${{ env.A }} --yolo task\"\n" % v, "codex", "JH702"),
    "sh, key, grown +=": ("a.sh", lambda v: '#!/bin/bash\nA="%s"\nA+="%s"\ntool --token "$A"%s\n' % (v[:len(v) // 2], v[len(v) // 2:], REST), FIRST, "JH101"),
    "sh, key, printf -v": ("a.sh", lambda v: '#!/bin/bash\nprintf -v A %%s "%s"\ntool --token "$A"%s\n' % (v, REST), FIRST, "JH101"),
    "sh, key, function": ("a.sh", lambda v: '#!/bin/bash\nf() { tool --token "$1"%s; }\nf "%s"\n' % (REST, v), FIRST, "JH101"),
    "sh, key, two names": ("a.sh", lambda v: '#!/bin/bash\nA="%s"\nR=%s\ntool --token "$A$R"\n' % (v, REST), FIRST, "JH101"),
    "sh, key, eval": ("a.sh", lambda v: '#!/bin/bash\nA="%s"\nR=%s\neval "tool --token $A$R"\n' % (v, REST), FIRST, "JH101"),
    "sh, key, lines for sh": ("a.sh", lambda v: '#!/bin/bash\nA="%s"\nbash <<END\ntool --token ${A}%s\nEND\n' % (v, REST), FIRST, "JH101"),
    "sh, key, in a loop": ("a.sh", lambda v: '#!/bin/bash\nfor A in "%s"; do\n  tool --token "$A"%s\ndone\n' % (v, REST), FIRST, "JH101"),
    "step, key halves": (".github/workflows/a.yml", lambda v: step('A="%s"\ntool --token "$A"%s\n' % (v, REST)), FIRST, "JH101"),
    "step, env key": (".github/workflows/a.yml", lambda v: "on: push\nenv:\n  A: %s\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: tool --token \"${{ env.A }}%s\"\n" % (v, REST), FIRST, "JH101"),
    "docker, key halves": ("Dockerfile", lambda v: 'FROM a:1.0\nENV A="%s"\nRUN tool --token "${A}%s"\n' % (v, REST), FIRST, "JH101"),
    "make, key, two names": ("Makefile", lambda v: "A = %s\nB = %s\nall:\n\ttool --token $(A)$(B)\n" % (v, REST), FIRST, "JH101"),
    "sh, key, captured": ("a.sh", lambda v: '#!/bin/bash\nA=$(echo "%s")\ntool --token "$A"%s\n' % (v, REST), FIRST, "JH101"),
    "sh, key, from a file": ("a.sh", lambda v: '#!/bin/bash\necho "%s" > f.txt\nA=$(cat f.txt)\ntool --token "$A"%s\n' % (v, REST), FIRST, "JH101"),
    "sh, key, read": ("a.sh", lambda v: '#!/bin/bash\nread -r A <<< "%s"\ntool --token "$A"%s\n' % (v, REST), FIRST, "JH101"),
    "sh, key, piped to sh": ("a.sh", lambda v: '#!/bin/bash\nA="%s"\necho "tool --token ${A}%s" | sh\n' % (v, REST), FIRST, "JH101"),
    "sh, key, a list": ("a.sh", lambda v: '#!/bin/bash\nL=("%s" x)\ntool --token "${L[0]}"%s\n' % (v, REST), FIRST, "JH101"),
    "sh, agent, captured": ("a.sh", lambda v: '#!/bin/bash\nA=$(echo "%s")\neval "$A --yolo task"\n' % v, "codex", "JH702"),
    "sh, agent, file run": ("a.sh", lambda v: '#!/bin/bash\necho "%s --yolo task" > run.sh\nsh run.sh\n' % v, "true; codex", "JH702"),
    "sh, key, either long": ("a.sh", lambda v: '#!/bin/bash\nif [ -f "$1" ]; then\n  A="%s"\nelse\n  A="x%s"\nfi\ntool --token "$A"%s\n' % (v, v, REST), FIRST, "JH101"),
    "sh, key, long or short": ("a.sh", lambda v: '#!/bin/bash\nA=%s\nif [ -f "$1" ]; then\n  A="%s"\nfi\ntool --token "$A"%s\n' % (FIRST, v, REST), FIRST, "JH101"),
    "sh, key, short or long": ("a.sh", lambda v: '#!/bin/bash\nA="%s"\nif [ -f "$1" ]; then\n  A=%s\nfi\ntool --token "$A"%s\n' % (v, FIRST, REST), FIRST, "JH101"),
    "sh, key, file 2 writes": ("a.sh", lambda v: '#!/bin/bash\nprintf %%s "%s" > f.txt\nprintf %%s "%s" >> f.txt\nA=$(cat f.txt)\ntool --token "$A"%s\n' % (v[:len(v) // 2], v[len(v) // 2:], REST), FIRST, "JH101"),
    "sh, key, output 2 says": ("a.sh", lambda v: '#!/bin/bash\nA=$(printf %%s "%s"; printf %%s "%s")\ntool --token "$A"%s\n' % (v[:len(v) // 2], v[len(v) // 2:], REST), FIRST, "JH101"),
    "sh, key, loop +=": ("a.sh", lambda v: '#!/bin/bash\nA=""\nfor p in "%s" "%s"; do\n  A+="$p"\ndone\ntool --token "$A"%s\n' % (v[:len(v) // 2], v[len(v) // 2:], REST), FIRST, "JH101"),
    "sh, key, printf -v 2": ("a.sh", lambda v: '#!/bin/bash\nprintf -v A %%s%%s "%s" "%s"\ntool --token "$A"%s\n' % (v[:len(v) // 2], v[len(v) // 2:], REST), FIRST, "JH101"),
    "sh, key, read 2": ("a.sh", lambda v: '#!/bin/bash\nread -r A < <(printf %%s "%s"; printf %%s "%s")\ntool --token "$A"%s\n' % (v[:len(v) // 2], v[len(v) // 2:], REST), FIRST, "JH101"),
    "sh, key, either, unreached": ("a.sh", lambda v: '#!/bin/bash\nif [ -f "$1" ]; then\n  A="%s"\nelse\n  A="x%s"\nfi\nexit 0\ntool --token "$A"%s\n' % (v, v, REST), FIRST, "JH101"),
    "sh, key, x or long, unreached": ("a.sh", lambda v: '#!/bin/bash\nA=x\nif [ -f "$1" ]; then\n  A="%s"\nfi\nexit 0\ntool --token "$A"%s\n' % (v, REST), FIRST, "JH101"),
    "sh, key, long or x, unreached": ("a.sh", lambda v: '#!/bin/bash\nA="%s"\nif [ -f "$1" ]; then\n  A=x\nfi\nexit 0\ntool --token "$A"%s\n' % (v, REST), FIRST, "JH101"),
    "sh, key, += of a read": ("a.sh", lambda v: '#!/bin/bash\nread -r B <<< "%s"\nA="%s"\nA+="$B"\ntool --token "$A"%s\n' % (v[len(v) // 2:], v[:len(v) // 2], REST), FIRST, "JH101"),
    "sh, key, += of a list": ("a.sh", lambda v: '#!/bin/bash\nL=("%s" "%s")\nA="${L[0]}"\nA+="${L[1]}"\ntool --token "$A"%s\n' % (v[:len(v) // 2], v[len(v) // 2:], REST), FIRST, "JH101"),
    "sh, agent, file 2 writes": ("a.sh", lambda v: '#!/bin/bash\necho "true %s" > run.sh\necho "codex --yolo task" >> run.sh\nsh run.sh\n' % v, "w", "JH702"),
    "sh, key, two two-valued": ("a.sh", lambda v: '#!/bin/bash\nif [ -f "$1" ]; then\n  A="%s"\n  B=%s\nelse\n  A="x%s"\n  B=y%s\nfi\nexit 0\ntool --token "$A$B"\n' % (v, REST, v, REST), FIRST, "JH101"),
    "sh, key, either, uncalled": ("a.sh", lambda v: '#!/bin/bash\nf() {\n  if [ -f "$1" ]; then\n    A="%s"\n  else\n    A="x%s"\n  fi\n  tool --token "$A"%s\n}\n' % (v, v, REST), FIRST, "JH101"),
    "sh, key, either, if false": ("a.sh", lambda v: '#!/bin/bash\nif [ -f "$1" ]; then\n  A="%s"\nelse\n  A="x%s"\nfi\nif false; then\n  tool --token "$A"%s\nfi\n' % (v, v, REST), FIRST, "JH101"),
    "sh, key, either, set later": ("a.sh", lambda v: '#!/bin/bash\nuse() {\n  tool --token "$A"%s\n}\nuse\nif [ -f "$1" ]; then\n  A="%s"\nelse\n  A="x%s"\nfi\n' % (REST, v, v), FIRST, "JH101"),
}

# at how many of the lengths the rule tells of it (measured)
TOLD = {'make, agent + option': 27,
 'make, two names': 27,
 'make, option first': 39,
 'make, key halves': 7,
 'sh, eval': 15,
 'sh, two names eval': 15,
 'sh, key halves': 7,
 'step, eval': 15,
 'step, env + eval': 15,
 'sh, key, grown +=': 19,
 'sh, key, printf -v': 7,
 'sh, key, function': 7,
 'sh, key, two names': 7,
 'sh, key, eval': 1,
 'sh, key, lines for sh': 7,
 'sh, key, in a loop': 7,
 'step, key halves': 7,
 'step, env key': 7,
 'docker, key halves': 7,
 'make, key, two names': 7,
 'sh, key, captured': 7,
 'sh, key, from a file': 7,
 'sh, key, read': 7,
 'sh, key, piped to sh': 1,
 'sh, key, a list': 7,
 'sh, agent, captured': 15,
 'sh, agent, file run': 39,
 'sh, key, either long': 7,
 'sh, key, long or short': 39,
 'sh, key, short or long': 39,
 'sh, key, file 2 writes': 7,
 'sh, key, output 2 says': 7,
 'sh, key, loop +=': 39,
 'sh, key, printf -v 2': 7,
 'sh, key, read 2': 7,
 'sh, key, either, unreached': 7,
 'sh, key, x or long, unreached': 7,
 'sh, key, long or x, unreached': 7,
 'sh, key, += of a read': 20,
 'sh, key, += of a list': 19,
 'sh, agent, file 2 writes': 21,
 'sh, key, two two-valued': 7,
 'sh, key, either, uncalled': 7,
 'sh, key, either, if false': 7,
 'sh, key, either, set later': 7}

def halves(value):
    """A value in two parts of whole words"""
    return value[:len(value) // 2].rsplit(" ", 1)[0], value[len(value) // 2:].split(" ", 1)[1]


HARMLESS = ("lorem ipsum dolor sit amet ", "src/main.c src/util.c include/util.h ", "alpha beta gamma delta ")
QUIET = {
    "a makefile": ("Makefile", lambda v: "A = %s\nall:\n\ttool $(A) --flag\n" % v),
    "a makefile, two names": ("Makefile", lambda v: "A = %s\nB = more\nall:\n\ttool $(A)$(B)\n" % v),
    "a script": ("a.sh", lambda v: '#!/bin/bash\nA="%s"\ntool --flag "$A"x\n' % v),
    "a script, grown": ("a.sh", lambda v: '#!/bin/bash\nA="%s"\nA+=" more"\ntool "$A"\n' % v),
    "a script, printed and read": ("a.sh", lambda v: '#!/bin/bash\nA=$(echo "%s")\ntool "$A"\n' % v),
    "a script, a file": ("a.sh", lambda v: '#!/bin/bash\necho "%s" > f.txt\nA=$(cat f.txt)\ntool "$A"\n' % v),
    # (and where only a run of the script puts the long text together, of two parts that are each followed)
    "a script, said in two words": ("a.sh", lambda v: '#!/bin/bash\nA=$(echo "%s" "%s")\ntool "$A"\n' % halves(v)),
    "a script, printed in two parts": ("a.sh", lambda v: '#!/bin/bash\nA=$(echo "%s"; echo "%s")\ntool "$A"\n' % halves(v)),
    "a script, a file in two parts": ("a.sh", lambda v: '#!/bin/bash\necho "%s" > f.txt\necho "%s" >> f.txt\nA=$(cat f.txt)\ntool "$A"\n' % halves(v)),
    "a script, a loop": ("a.sh", lambda v: '#!/bin/bash\nfor A in "%s"; do\n  tool "$A"x\ndone\n' % v),
    "a step": (".github/workflows/a.yml", lambda v: step('A="%s"\ntool "$A"x\n' % v)),
    "a workflow value": (".github/workflows/a.yml", lambda v: WORKFLOW % ("env:\n  A: %s\n" % v, "", 'tool "${{ env.A }}x" "$A"')),
    "a Dockerfile": ("Dockerfile", lambda v: 'FROM a:1.0\nENV A="%s"\nRUN tool "${A}x"\n' % v),
}


class LongerThanIsFollowed(unittest.TestCase):

    def test_told_of_or_named(self):
        """Every form, the value from a few signs to more than are followed: told of, or the file is named; and told of as often as was measured"""
        self.assertEqual(sorted(TOLD), sorted(FORMS))
        with followed_to(SHORT):
            for form, (name, make, last, rule) in FORMS.items():
                sizes = [len(last)] + list(range(SHORT - 25, SHORT + 13))
                letters = "".join(told(name, make(filler(size, last)), rule) for size in sizes)
                with self.subTest(form=form):
                    self.assertNotIn("-", letters)
                    self.assertEqual(letters[0], "T")
                    self.assertEqual(letters.count("T"), TOLD[form], letters)

    def test_harmless_words_name_no_file(self):
        """A long value of harmless words: nothing is told of and no file is named, whatever takes the value to its use"""
        with followed_to(SHORT):
            for words in HARMLESS:
                value = (words * 10)[:2 * SHORT].strip()
                for form, (name, make) in QUIET.items():
                    with self.subTest(form=form, words=words.strip()):
                        self.assertEqual([told(name, make(value), rule) for rule in ("JH101", "JH702")], ["-", "-"])

    def test_at_the_length_that_is_followed(self):
        """The same at the length itself: a little under it the rule tells, at it and over it the file is named"""
        most = jh_filters.LONGEST
        forms = {
            "a script": ("a.sh", lambda v: '#!/bin/bash\nA="%s"\ntool --token "$A"%s\n' % (v, REST), FIRST, "JH101"),
            "a script, printed and read": ("a.sh", lambda v: '#!/bin/bash\nA=$(echo "%s")\ntool --token "$A"%s\n' % (v, REST), FIRST, "JH101"),
            "a script, an agent": ("a.sh", lambda v: '#!/bin/bash\nA="%s"\neval "$A --yolo task"\n' % v, "codex", "JH702"),
            "a makefile": ("Makefile", lambda v: "A = %s\nall:\n\ttool --token $(A)%s\n" % (v, REST), FIRST, "JH101"),
            "a Dockerfile": ("Dockerfile", lambda v: 'FROM a:1.0\nENV A="%s"\nRUN tool --token "${A}%s"\n' % (v, REST), FIRST, "JH101"),
            "a workflow value": (".github/workflows/a.yml", lambda v: WORKFLOW % ("env:\n  A: %s\n" % v, "", 'tool --token "${{ env.A }}%s"' % REST), FIRST, "JH101"),
            "a workflow value, by its name": (".github/workflows/a.yml", lambda v: WORKFLOW % ("env:\n  A: %s\n" % v, "", 'tool --token "$A"%s' % REST), FIRST, "JH101"),
        }
        for form, (name, make, last, rule) in forms.items():
            with self.subTest(form=form):
                self.assertEqual("".join(told(name, make(filler(size, last)), rule) for size in (most - 200, most - 10, most + 10)), "TNN")

    def test_a_long_line_of_a_yaml_file(self):
        """The value of a name in a YAML file is the rest of its line, however long: half a key at its end and the rest behind the reference are told
        of. (A pattern took 400 signs of a value and passed over the line that had more: the name had no value, and nothing was said)"""
        forms = {
            "of the workflow": lambda v: WORKFLOW % ("env:\n  A: %s\n" % v, "", 'tool --token "${{ env.A }}%s"' % REST),
            "of the workflow, by its name": lambda v: WORKFLOW % ("env:\n  A: %s\n" % v, "", 'tool --token "$A"%s' % REST),
            "of the job": lambda v: WORKFLOW % ("", "    env:\n      A: %s\n" % v, 'tool --token "${{ env.A }}%s"' % REST),
            "in quotes": lambda v: WORKFLOW % ("env:\n  A: \"%s\"\n" % v, "", 'tool --token "${{ env.A }}%s"' % REST),
            "with a blank behind it": lambda v: WORKFLOW % ("env:\n  A: %s  \t\n" % v, "", 'tool --token "${{ env.A }}%s"' % REST),
        }
        for form, make in forms.items():
            with self.subTest(form=form):
                self.assertEqual("".join(told(".github/workflows/a.yml", make(filler(size, FIRST)), "JH101") for size in (30, 399, 402, 1000, 30000)), "TTTTT")

    def test_a_long_name(self):
        """A name has any length: in a script, a Dockerfile and a workflow. (A name of more than 61 signs was no name)"""
        forms = {
            "a script": ("a.sh", '#!/bin/bash\nA=%s\ntool --token "$A"%s\n' % (FIRST, REST)),
            "a script, grown": ("a.sh", '#!/bin/bash\nA=gh\nA+=%s\ntool --token "$A"%s\n' % (FIRST[2:], REST)),
            "a Dockerfile": ("Dockerfile", 'FROM a:1.0\nENV A="%s"\nRUN tool --token "${A}%s"\n' % (FIRST, REST)),
            "a workflow value": (".github/workflows/a.yml", WORKFLOW % ("env:\n  A: %s\n" % FIRST, "", 'tool --token "${{ env.A }}%s"' % REST)),
            "a workflow value, by its name": (".github/workflows/a.yml", WORKFLOW % ("env:\n  A: %s\n" % FIRST, "", 'tool --token "$A"%s' % REST)),
            "a step": (".github/workflows/a.yml", step('A=%s\ntool --token "$A"%s\n' % (FIRST, REST))),
        }
        for form, (name, text) in forms.items():
            with self.subTest(form=form):
                self.assertEqual("".join(told(name, re.sub(r"\bA\b", "A" * size, text), "JH101") for size in (1, 61, 62, 200)), "TTTT")

    def test_a_long_value_that_nobody_asks_for(self):
        """A value that a YAML file gives a name, longer than is followed and with half a key in it: the file is named where a script asks for the
        name - by either way of referring to it - and not where none does. (A long line of a file of settings is no reason to name the file)"""
        value = filler(jh_filters.LONGEST + 10, FIRST)
        for line, wanted in (('tool --token "${{ env.A }}%s"' % REST, "N"), ('tool --token "$A"%s' % REST, "N"), ('tool --flag "$B"', "-")):
            with self.subTest(line=line):
                self.assertEqual(told(".github/workflows/a.yml", WORKFLOW % ("env:\n  A: %s\n" % value, "", line), "JH101"), wanted)
        self.assertEqual(told("config/values.yml", "name: x\ndata:\n  note: %s\n  other: 1\n" % value, "JH101"), "-")
        self.assertEqual(told("docker-compose.yml", "services:\n  a:\n    image: a:1.0\n    environment:\n      A: %s\n" % value, "JH101"), "-")


if __name__ == "__main__":
    unittest.main()
