"""The machines whose answers the tests hold: a shell reader that is asked about a script is told on which of them it was run.

The answers in tests/shell_answers.txt, shell_signs.txt and text_answers.txt were written down on one machine: bash 5.3, dash 0.5.12, GNU sed and grep, mawk,
and the other programs for texts from the Rust rewrite of coreutils; for busybox sh with the programs of busybox 1.37. The shell stood in a folder of its
own with nothing in it, was given no arguments, and nobody set a name for it."""
import re
import sys

import _util  # noqa: F401  (puts the scripts on the path)
import jh_filters
import jh_runsh
import jh_sed
import jh_shell

# what goes by the name sh there, the programs for texts, and the versions of bash and of busybox
MACHINES = {"bash": ("dash", "rust", 53, 37), "dash": ("dash", "rust", 53, 37), "ash": ("ash", "box", 53, 37)}


MARKS = "\0\2\5"                                                    # nobody knows it; it is not followed; it comes from a download
STAND_INS = re.compile("[\U0010ef02-\U0010ef05]")                    # the signs 2 to 5 of a script stand so much higher in what the reader holds


def known(reader):
    """What the reader has written down for each echo "pN:..." """
    out = {}
    for m in re.finditer(r'"p(\d+):', reader.text):
        end = reader.text.find('"', m.end()) + 1
        for held in reader.exact.get((m.start(), end), []):
            for part in held.split("\3"):                           # (and where a folder of somebody would stand, nobody here knows which one)
                part = jh_filters.HOMES_RE.sub("\0", jh_filters.unparted(part))
                out.setdefault(m.group(1), set()).add(STAND_INS.sub(lambda sign: chr(ord(sign.group()) - 0x10EF00), part))
    return out


def fits(answer, held):
    """Is it one of those, or like one that has a mark in it?"""
    return answer in held or any(re.fullmatch(".*".join(map(re.escape, re.split("[%s]+" % MARKS, one))), answer, re.S)
                                 for one in held if any(mark in one for mark in MARKS))


def world(kind, **other):
    """That machine, as a run of the reader knows it"""
    said = {"name": "", "opens": True, "tools": MACHINES[kind][1], "bash": MACHINES[kind][2], "ash": MACHINES[kind][3], "groups": False, "finds": False,
            "keeps": False, "lends": False, "dash": 12, "bare": True}
    said.update(other)
    return jh_runsh.World(**said)


class OnAMachine:
    """For a test case: what the reader takes a script to run on, until the test is over"""

    def setUp(self):
        limit = sys.getrecursionlimit()
        for where, name in ((jh_shell, "KINDS"), (jh_shell, "WORLDS"), (jh_runsh.State, "world"), (jh_runsh, "_NOT_EVERYWHERE"), (jh_shell._Shell, "left_over"),
                            (jh_shell._Shell, "held_runs")):
            self.addCleanup(setattr, where, name, getattr(where, name))
        self.addCleanup(sys.setrecursionlimit, limit)
        sys.setrecursionlimit(max(limit, 4000))

    def on(self, kind):
        """Only that one: what a script does on the others, and what a run finds that looks for commands which no other run came to, is not asked"""
        jh_shell.KINDS = (MACHINES[kind][0],)
        jh_shell.WORLDS = ()
        jh_runsh.State.world = world(kind)
        jh_runsh._NOT_EVERYWHERE = frozenset()
        jh_shell._Shell.left_over = lambda self, *more: False
        jh_shell._Shell.held_runs = lambda self, nobody: None

    @staticmethod
    def runs(kind, text, lang="shell", name="s.sh"):
        """The reader, once it has gone through this script as one that `kind` runs. (As a scan reads it: without the line ends that a shell leaves out)"""
        spans = jh_shell._left_out(jh_shell._Shell(text, lang, None, None, None, name)) if "\\\n" in text else []
        text = "".join(text[a:b] for (_, a), (b, _) in zip([(0, 0), *spans], [*spans, (len(text), 0)]))
        reader = jh_shell._Shell(text, lang, None, None, None, name)
        reader.by_name = kind != "bash"                             # (bash ran it, or what goes by the name sh)
        reader.run()
        return reader


def with_its_programs(kind, does):
    """does(), where the programs for texts are those of that machine"""
    held, jh_sed.MACHINE[0] = jh_sed.MACHINE[0], MACHINES[kind][1]
    try:
        return does()
    finally:
        jh_sed.MACHINE[0] = held
