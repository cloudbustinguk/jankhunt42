"""A limit of count leaves something out, and so does a loop that is not followed to its end: the items of a list behind the thousandth, the words of
a loop whose turns were not all followed, the lines that it still had to read, the arguments that it still had to take off, the items of a list of
which it read one by its place, the item that a place nobody knows picks. Where what is left out can matter to a rule, a finding is told of or the
file is named as not read in full. Never neither.

The first half of a key is the last of many words - of a list, of the words of a loop, of the lines of a here text, of the arguments - and the second
half stands at the use; and the same with the halves changed over. A command is put together word by word by a loop, and handed to a shell. For each
form and each number of words the answer is the measured one: T - the rule tells of it; N - the file is named, and the rule tells nothing; and a
stroke - neither, which a harmless twin may be and a form with the key never. Where the table says that it is told of, naming the file is not enough.

A harmless twin is named as well where nobody can tell it from the other: a command of a thousand words that is put together and then run, and half
of a key that stands plainly beside what a loop left unfinished.

And what "a key cut short" is, is held to the formats that are reported whole: of a sample of each, every piece from its beginning on is one of the
two."""
import re
import unittest

import _util  # noqa: F401
import jh_core
import jh_refs
from jh_filters import HIDDEN, HOLE
from test_reported_tokens import TOKENS
from test_too_long import FIRST, REST, step, told

URL = "https://files.invalid/x"
USE = 'tool --token "$y"%s' % REST
APART = ("a list, joined",)                                         # (the halves changed over do not stand side by side there: its words are between)
RUN_SIZES = (3, 60, 1002)
EXPECTED = {
    'counted': {
        'a list, its last item': ("TTTTNN", "------", "TTTTNN", "------"),
        'a list, the item by its number': ("TTTTNN", "------", "TTTTNN", "------"),
        'a list, a for over it': ("TTTTNN", "------", "TTTTNN", "----NN"),
        'a list, used in the for': ("TTTTNN", "------", "TTTTNN", "----NN"),
        'a list, joined': ("TTTTNN", "------", "----NN", "------"),
        'a list over lines': ("TTTTNN", "------", "TTTTNN", "------"),
        'a list grown three times': ("TTTTTT", "------", "TTTTTT", "------"),
        'a list with names in it': ("TTTTNN", "----NN", "TTTTNN", "----NN"),
        'read -a of a text': ("TTTTNN", "------", "TTTTNN", "------"),
        'mapfile of a here text': ("TTTTNN", "------", "TTTTNN", "------"),
        'the words of a value': ("TTTTTT", "------", "TTTTTT", "----NN"),
        'the words of a value, used there': ("TTTTTT", "------", "TTTTTT", "----NN"),
        'arguments, a for over them': ("TTTTNN", "------", "TTTTNN", "----NN"),
        'arguments, the last': ("TTTTTT", "------", "TTTTTT", "------"),
        'arguments, shifted': ("TTTTNN", "------", "TTTTNN", "----NN"),
        'lines, while read': ("TTTTNN", "------", "TTTTNN", "----NN"),
        'lines, each to a command': ("TTNNNN", "------", "TTNNNN", "------"),
        'lines of a here text, each to a command': ("TTNNNN", "------", "TTNNNN", "------"),
        'a for over words': ("TTTTTT", "------", "TTTTTT", "----NN"),
        'a for over words, printf -v': ("TTTTNN", "------", "TTTTNN", "----NN"),
        'a for over words, into a file': ("TTTTNN", "------", "TTTTNN", "----NN"),
        'a step, a list': ("TTTTNN", "------", "TTTTNN", "------"),
        'a Dockerfile, a for': ("TTTTNN", "------", "TTTTNN", "----NN"),
    },
    'placed': {
        'an item by an argument': ("TTTTTN", "------", "TTTTTN", "------"),
        'an item by a name nobody sets': ("TTTTTN", "------", "TTTTTN", "------"),
        'an item by a sum nobody knows': ("TTTTTN", "------", "TTTTTN", "------"),
        'an item by the output of a program': ("TTTTTN", "------", "TTTTTN", "------"),
        'a for over the numbers, seq': ("TTTTTN", "------", "TTTTTN", "-----N"),
        'a for over the keys of the list': ("TTTTTN", "------", "TTTTTN", "-----N"),
        'a for over a bracket of numbers': ("TTTTTN", "------", "TTTTTN", "------"),
        'a while, a function reads the item': ("TTTNNN", "------", "TTTNNN", "---NNN"),
        'names by a counter, a while': ("TTTTTN", "------", "TTTTTN", "-----N"),
        'names by a for over their names': ("TTTTTN", "------", "TTTTTN", "-----N"),
        'arguments by a counter': ("TTTTTN", "------", "TTTTTN", "-----N"),
        'arguments by a counter, a slice': ("TTTTTN", "------", "TTTTTN", "-----N"),
        'the signs of a value, one by one': ("TTTNNN", "------", "TTTNNN", "---NNN"),
        'the words of a value, cut off one by one': ("TTTNNN", "------", "TTTNNN", "---NNN"),
    },
    'turned': {
        'while, a counter': ("TTTTTNN", "-------", "TTTTTNN", "---NNNN"),
        'while, a counter, (( ))': ("TTTTTNN", "-------", "TTTTTNN", "---NNNN"),
        'for (( ))': ("TTTTTNN", "-------", "TTTTTNN", "---NNNN"),
        'for (( )), a fixed end': ("TTTTTNN", "-------", "TTTTTNN", "-----NN"),
        'until': ("TTTTTNN", "-------", "TTTTTNN", "---NNNN"),
        'while, shift': ("TTTTTNN", "-------", "TTTTTNN", "-----NN"),
        'for over the list': ("TTTTTNN", "-------", "TTTTTNN", "-----NN"),
        'for over the list, printf -v': ("TTTTTNN", "-------", "TTTTTNN", "-----NN"),
        'for over words, printf -v': ("TTTTTNN", "-------", "TTTTTNN", "-----NN"),
        'for over words, into a list': ("TTTTTTT", "-------", "TTTTTTT", "-----NN"),
        'for over words, into a file': ("TTTTTNN", "-------", "TTTTTNN", "-----NN"),
        'while read of a here text': ("TTTTTNN", "-------", "TTTTTNN", "-----NN"),
    },
    'outside': {
        'a list by a counter, to an argument': ("TTTT", "----", "TTTT", "NNNN"),
        'a list by a counter, to a name nobody sets': ("TTTT", "----", "TTTT", "NNNN"),
        'a list by a counter, for (( )) to an argument': ("TTTT", "----", "TTTT", "NNNN"),
        'a list by a counter, while a file is there': ("TTTT", "----", "TTTT", "NNNN"),
        'a list by a counter, until a program says so': ("TTTT", "----", "TTTT", "NNNN"),
        'names by a counter, to an argument': ("NNNN", "----", "NNNN", "NNNN"),
        'arguments by a counter, to a name nobody sets': ("NNNN", "----", "NNNN", "NNNN"),
        'arguments shifted, while a file is there': ("NNNN", "----", "NNNN", "NNNN"),
        'the signs of a value, to an argument': ("NNNN", "----", "NNNN", "NNNN"),
        'the words of a value, while a file is there': ("TNNN", "----", "TNNN", "NNNN"),
        'lines of a here text, while a program says so': ("TTTN", "----", "TTTN", "NNNN"),
        'a for over words, left by a test nobody knows': ("TTTT", "----", "TTTT", "----"),
        'a for over words, a step skipped by a test': ("TTTT", "----", "TTTT", "----"),
        'a name that only a later turn fetches': ("TTTT", "----", "TTTT", "NNNN"),
        'an item that only a later turn fetches': ("TTTT", "----", "TTTT", "NNNN"),
        'an argument that only a later turn fetches': ("TTTT", "----", "TTTT", "NNNN"),
        'a file that only a later turn reads': ("TTTT", "----", "TTTT", "NNNN"),
        'a line that only a later turn reads': ("TTTT", "----", "TTTT", "NNNN"),
    },
    'run': {
        'for over words; the harmless words behind; eval': ("TTT", "--N"),
        'for over the list; the harmless words behind; eval': ("TTT", "--N"),
        'while, a counter; the harmless words behind; eval': ("TTN", "--N"),
        'for (( )); the harmless words behind; eval': ("TTN", "--N"),
        'while, shift; the harmless words behind; eval': ("TTT", "--N"),
        'while read of a here text; the harmless words behind; eval': ("TTT", "--N"),
        'while, a counter, to an argument; the harmless words behind; eval': ("NNN", "NNN"),
        'for (( )), to an argument; the harmless words behind; eval': ("NNN", "NNN"),
        'while, shift, while a file is there; the harmless words behind; eval': ("NNN", "NNN"),
        'while read of a here text, while a program says so; the harmless words behind; eval': ("TTT", "-NN"),
        'for over words; the harmless words behind; sh -c': ("TTT", "--N"),
        'for over the list; the harmless words behind; sh -c': ("TTT", "--N"),
        'while, a counter; the harmless words behind; sh -c': ("TTN", "--N"),
        'for (( )); the harmless words behind; sh -c': ("TTN", "--N"),
        'while, shift; the harmless words behind; sh -c': ("TTT", "--N"),
        'while read of a here text; the harmless words behind; sh -c': ("TTT", "--N"),
        'while, a counter, to an argument; the harmless words behind; sh -c': ("NNN", "NNN"),
        'for (( )), to an argument; the harmless words behind; sh -c': ("NNN", "NNN"),
        'while, shift, while a file is there; the harmless words behind; sh -c': ("NNN", "NNN"),
        'while read of a here text, while a program says so; the harmless words behind; sh -c': ("TTT", "-NN"),
        'for over words; the harmless words behind; bash -c': ("TTT", "--N"),
        'for over the list; the harmless words behind; bash -c': ("TTT", "--N"),
        'while, a counter; the harmless words behind; bash -c': ("TTN", "--N"),
        'for (( )); the harmless words behind; bash -c': ("TTN", "--N"),
        'while, shift; the harmless words behind; bash -c': ("TTT", "--N"),
        'while read of a here text; the harmless words behind; bash -c': ("TTT", "--N"),
        'while, a counter, to an argument; the harmless words behind; bash -c': ("NNN", "NNN"),
        'for (( )), to an argument; the harmless words behind; bash -c': ("NNN", "NNN"),
        'while, shift, while a file is there; the harmless words behind; bash -c': ("NNN", "NNN"),
        'while read of a here text, while a program says so; the harmless words behind; bash -c': ("TTT", "-NN"),
        'for over words; the harmless words between; eval': ("TTN", "--N"),
        'for over the list; the harmless words between; eval': ("TTN", "--N"),
        'while, a counter; the harmless words between; eval': ("TTN", "--N"),
        'for (( )); the harmless words between; eval': ("TTN", "--N"),
        'while, shift; the harmless words between; eval': ("TTN", "--N"),
        'while read of a here text; the harmless words between; eval': ("TTN", "--N"),
        'while, a counter, to an argument; the harmless words between; eval': ("NNN", "NNN"),
        'for (( )), to an argument; the harmless words between; eval': ("NNN", "NNN"),
        'while, shift, while a file is there; the harmless words between; eval': ("NNN", "NNN"),
        'while read of a here text, while a program says so; the harmless words between; eval': ("TTN", "-N-"),
        'for over words; the harmless words between; sh -c': ("TTN", "--N"),
        'for over the list; the harmless words between; sh -c': ("TTN", "--N"),
        'while, a counter; the harmless words between; sh -c': ("TTN", "--N"),
        'for (( )); the harmless words between; sh -c': ("TTN", "--N"),
        'while, shift; the harmless words between; sh -c': ("TTN", "--N"),
        'while read of a here text; the harmless words between; sh -c': ("TTN", "--N"),
        'while, a counter, to an argument; the harmless words between; sh -c': ("NNN", "NNN"),
        'for (( )), to an argument; the harmless words between; sh -c': ("NNN", "NNN"),
        'while, shift, while a file is there; the harmless words between; sh -c': ("NNN", "NNN"),
        'while read of a here text, while a program says so; the harmless words between; sh -c': ("TTN", "-N-"),
        'for over words; the harmless words between; bash -c': ("TTN", "--N"),
        'for over the list; the harmless words between; bash -c': ("TTN", "--N"),
        'while, a counter; the harmless words between; bash -c': ("TTN", "--N"),
        'for (( )); the harmless words between; bash -c': ("TTN", "--N"),
        'while, shift; the harmless words between; bash -c': ("TTN", "--N"),
        'while read of a here text; the harmless words between; bash -c': ("TTN", "--N"),
        'while, a counter, to an argument; the harmless words between; bash -c': ("NNN", "NNN"),
        'for (( )), to an argument; the harmless words between; bash -c': ("NNN", "NNN"),
        'while, shift, while a file is there; the harmless words between; bash -c': ("NNN", "NNN"),
        'while read of a here text, while a program says so; the harmless words between; bash -c': ("TTN", "-N-"),
        'for over words; the harmless words before; eval': ("TTN", "--N"),
        'for over the list; the harmless words before; eval': ("TTN", "--N"),
        'while, a counter; the harmless words before; eval': ("TTN", "---"),
        'for (( )); the harmless words before; eval': ("TTN", "---"),
        'while, shift; the harmless words before; eval': ("TTN", "--N"),
        'while read of a here text; the harmless words before; eval': ("TTN", "--N"),
        'while, a counter, to an argument; the harmless words before; eval': ("NNN", "---"),
        'for (( )), to an argument; the harmless words before; eval': ("NNN", "---"),
        'while, shift, while a file is there; the harmless words before; eval': ("NNN", "---"),
        'while read of a here text, while a program says so; the harmless words before; eval': ("TNN", "-N-"),
        'for over words; the harmless words before; sh -c': ("TTN", "--N"),
        'for over the list; the harmless words before; sh -c': ("TTN", "--N"),
        'while, a counter; the harmless words before; sh -c': ("TTN", "---"),
        'for (( )); the harmless words before; sh -c': ("TTN", "---"),
        'while, shift; the harmless words before; sh -c': ("TTN", "--N"),
        'while read of a here text; the harmless words before; sh -c': ("TTN", "--N"),
        'while, a counter, to an argument; the harmless words before; sh -c': ("NNN", "---"),
        'for (( )), to an argument; the harmless words before; sh -c': ("NNN", "---"),
        'while, shift, while a file is there; the harmless words before; sh -c': ("NNN", "---"),
        'while read of a here text, while a program says so; the harmless words before; sh -c': ("TNN", "-N-"),
        'for over words; the harmless words before; bash -c': ("TTN", "--N"),
        'for over the list; the harmless words before; bash -c': ("TTN", "--N"),
        'while, a counter; the harmless words before; bash -c': ("TTN", "---"),
        'for (( )); the harmless words before; bash -c': ("TTN", "---"),
        'while, shift; the harmless words before; bash -c': ("TTN", "--N"),
        'while read of a here text; the harmless words before; bash -c': ("TTN", "--N"),
        'while, a counter, to an argument; the harmless words before; bash -c': ("NNN", "---"),
        'for (( )), to an argument; the harmless words before; bash -c': ("NNN", "---"),
        'while, shift, while a file is there; the harmless words before; bash -c': ("NNN", "---"),
        'while read of a here text, while a program says so; the harmless words before; bash -c': ("TNN", "-N-"),
    },
}


def sh(body):
    """A script with these lines"""
    return "a.sh", "#!/bin/bash\n" + body + "\n"


def counted(n, word):
    """Many harmless words and a last one, in the forms in which a limit of count can leave it out: (name, text) by what the form is"""
    ws = ["w%d" % i for i in range(n)]
    many = " ".join(ws)
    lines = "\n".join(ws)
    third = n // 3
    return {
        "a list, its last item": sh("L=(%s %s)\n" % (many, word) + 'tool --token "${L[-1]}"%s' % REST),
        "a list, the item by its number": sh("L=(%s %s)\n" % (many, word) + 'tool --token "${L[%d]}"%s' % (n, REST)),
        "a list, a for over it": sh("L=(%s %s)\n" % (many, word) + 'for x in "${L[@]}"; do\n  y=$x\ndone\n' + USE),
        "a list, used in the for": sh("L=(%s %s)\n" % (many, word) + 'for x in "${L[@]}"; do\n  tool --token "$x"%s\ndone' % REST),
        "a list, joined": sh("L=(%s %s)\n" % (many, word) + 'y="${L[*]}"\n' + USE),
        "a list over lines": sh("L=(\n%s\n%s\n)\n" % (lines, word) + 'tool --token "${L[-1]}"%s' % REST),
        "a list grown three times": sh("L=(%s)\nL+=(%s)\nL+=(%s %s)\n" % (" ".join(ws[:third]), " ".join(ws[third:2 * third]), " ".join(ws[2 * third:]), word) + 'tool --token "${L[-1]}"%s' % REST),
        "a list with names in it": sh("K=%s\nL=(%s \"$K\")\n" % (word, many) + 'tool --token "${L[-1]}"%s' % REST),
        "read -a of a text": sh('read -r -a L <<< "%s %s"\n' % (many, word) + 'tool --token "${L[-1]}"%s' % REST),
        "mapfile of a here text": sh("mapfile -t L <<'EOT'\n%s\n%s\nEOT\n" % (lines, word) + 'tool --token "${L[-1]}"%s' % REST),
        "the words of a value": sh('A="%s %s"\nfor x in $A; do\n  y=$x\ndone\n' % (many, word) + USE),
        "the words of a value, used there": sh('A="%s %s"\nfor x in $A; do\n  tool --token "$x"%s\ndone' % (many, word, REST)),
        "arguments, a for over them": sh("set -- %s %s\nfor x; do\n  y=$x\ndone\n" % (many, word) + USE),
        "arguments, the last": sh("set -- %s %s\n" % (many, word) + 'tool --token "${@: -1}"%s' % REST),
        "arguments, shifted": sh("set -- %s %s\nwhile [ $# -gt 1 ]; do shift; done\n" % (many, word) + 'tool --token "$1"%s' % REST),
        "lines, while read": sh("while read -r x; do\n  y=$x\ndone <<'EOT'\n%s\n%s\nEOT\n" % (lines, word) + USE),
        "lines, each to a command": sh("printf '%%s\\n' %s %s | xargs -I{} tool --token {}%s" % (many, word, REST)),
        "lines of a here text, each to a command": sh("xargs -I{} tool --token {}%s <<'EOT'\n%s\n%s\nEOT" % (REST, lines, word)),
        "a for over words": sh("for x in %s %s; do\n  y=$x\ndone\n" % (many, word) + USE),
        "a for over words, printf -v": sh("for x in %s %s; do\n  printf -v y %%s \"$x\"\ndone\n" % (many, word) + USE),
        "a for over words, into a file": sh("for x in %s %s; do\n  echo \"$x\" > f.txt\ndone\n" % (many, word) + 'tool --token "$(cat f.txt)"%s' % REST),
        "a step, a list": (".github/workflows/a.yml", step("L=(%s %s)\n" % (many, word) + 'tool --token "${L[-1]}"%s\n' % REST)),
        "a Dockerfile, a for": ("Dockerfile", "FROM a:1.0\nRUN for x in %s %s; do printf -v y %%s \"$x\"; done; tool --token \"$y\"%s\n" % (many, word, REST)),
    }


def placed(n, word):
    """The same, and the last one is picked by a place: one that nobody knows, or one that a loop counts up to"""
    ws = ["w%d" % i for i in range(n)]
    many = " ".join(ws)
    L = "L=(%s %s)\n" % (many, word)
    use = 'tool --token "$y"%s' % REST
    names = "".join("v%d=w%d\n" % (i, i) for i in range(n)) + "v%d=%s\n" % (n, word)
    return {
        "an item by an argument": sh(L + 'tool --token "${L[$1]}"%s' % REST),
        "an item by a name nobody sets": sh(L + 'tool --token "${L[$N]}"%s' % REST),
        "an item by a sum nobody knows": sh(L + 'tool --token "${L[$((RANDOM %% 3))]}"%s' % REST),
        "an item by the output of a program": sh(L + 'i=$(date +%%u)\ntool --token "${L[$i]}"%s' % REST),
        "a for over the numbers, seq": sh(L + 'for i in $(seq 0 %d); do\n  y=${L[$i]}\ndone\n' % n + use),
        "a for over the keys of the list": sh(L + 'for i in "${!L[@]}"; do\n  y=${L[$i]}\ndone\n' + use),
        "a for over a bracket of numbers": sh(L + 'for i in {0..%d}; do\n  y=${L[$i]}\ndone\n' % n + use),
        "a while, a function reads the item": sh(L + 'get() { echo "${L[$1]}"; }\ni=0\nwhile [ $i -le %d ]; do\n  y=$(get $i)\n  i=$((i+1))\ndone\n' % n + use),
        "names by a counter, a while": sh(names + 'i=0\nwhile [ $i -le %d ]; do\n  n=v$i\n  y=${!n}\n  i=$((i+1))\ndone\n' % n + use),
        "names by a for over their names": sh(names + 'for n in %s v%d; do\n  y=${!n}\ndone\n' % (" ".join("v%d" % i for i in range(n)), n) + use),
        "arguments by a counter": sh("set -- %s %s\n" % (many, word) + 'i=1\nwhile [ $i -le $# ]; do\n  y=${!i}\n  i=$((i+1))\ndone\n' + use),
        "arguments by a counter, a slice": sh("set -- %s %s\n" % (many, word) + 'i=1\nwhile [ $i -le $# ]; do\n  y=${@:$i:1}\n  i=$((i+1))\ndone\n' + use),
        "the signs of a value, one by one": sh('A="%s %s"\ni=0\ny=\nwhile [ $i -lt ${#A} ]; do\n  y=$y${A:$i:1}\n  i=$((i+1))\ndone\n' % (many, word) + 'tool --token "${y: -20}"%s' % REST),
        "the words of a value, cut off one by one": sh('A="%s %s"\nwhile [ -n "$A" ]; do\n  y=${A%%%% *}\n  [ "$y" = "$A" ] && A= || A=${A#* }\ndone\n' % (many, word) + use),
    }


def turned(n, word):
    """The same, and the turns of a loop carry the last one to the use"""
    many = " ".join("w%d" % i for i in range(n))
    L = "L=(%s %s)\n" % (many, word)
    return {
        "while, a counter": sh(L + "i=0\nwhile [ $i -lt ${#L[@]} ]; do\n  y=${L[$i]}\n  i=$((i+1))\ndone\n" + USE),
        "while, a counter, (( ))": sh(L + "i=0\nwhile (( i < ${#L[@]} )); do\n  y=${L[i]}\n  (( i++ ))\ndone\n" + USE),
        "for (( ))": sh(L + "for ((i=0; i<${#L[@]}; i++)); do\n  y=${L[$i]}\ndone\n" + USE),
        "for (( )), a fixed end": sh(L + "for ((i=0; i<=%d; i++)); do\n  y=${L[$i]}\ndone\n" % n + USE),
        "until": sh(L + "i=0\nuntil [ $i -ge ${#L[@]} ]; do\n  y=${L[$i]}\n  i=$((i+1))\ndone\n" + USE),
        "while, shift": sh("set -- %s %s\nwhile [ $# -gt 0 ]; do\n  y=$1\n  shift\ndone\n" % (many, word) + USE),
        "for over the list": sh(L + 'for x in "${L[@]}"; do\n  y=$x\ndone\n' + USE),
        "for over the list, printf -v": sh(L + 'for x in "${L[@]}"; do\n  printf -v y %s "$x"\ndone\n' + USE),
        "for over words, printf -v": sh("for x in %s %s; do\n  printf -v y %%s \"$x\"\ndone\n" % (many, word) + USE),
        "for over words, into a list": sh("for x in %s %s; do\n  M+=(\"$x\")\ndone\n" % (many, word) + 'tool --token "${M[-1]}"%s' % REST),
        "for over words, into a file": sh("for x in %s %s; do\n  echo \"$x\" > f.txt\ndone\n" % (many, word) + 'tool --token "$(cat f.txt)"%s' % REST),
        "while read of a here text": sh("while read -r x; do\n  y=$x\ndone <<'EOT'\n%s\n%s\nEOT\n" % (many.replace(" ", "\n"), word) + USE),
    }


def outside(n, word):
    """The same, and where the loop ends depends on what the file does not say"""
    ws = ["w%d" % i for i in range(n)]
    many = " ".join(ws)
    L = "L=(%s %s)\n" % (many, word)
    names = "".join("v%d=w%d\n" % (i, i) for i in range(n)) + "v%d=%s\n" % (n, word)
    return {
        "a list by a counter, to an argument": sh(L + 'i=0\nwhile [ $i -lt $1 ]; do\n  y=${L[$i]}\n  i=$((i+1))\ndone\n' + USE),
        "a list by a counter, to a name nobody sets": sh(L + 'i=0\nwhile [ $i -lt $N ]; do\n  y=${L[$i]}\n  i=$((i+1))\ndone\n' + USE),
        "a list by a counter, for (( )) to an argument": sh(L + 'for ((i=0; i<$1; i++)); do\n  y=${L[$i]}\ndone\n' + USE),
        "a list by a counter, while a file is there": sh(L + 'i=0\nwhile [ -e go ]; do\n  y=${L[$i]}\n  i=$((i+1))\ndone\n' + USE),
        "a list by a counter, until a program says so": sh(L + 'i=0\nuntil probe; do\n  y=${L[$i]}\n  i=$((i+1))\ndone\n' + USE),
        "names by a counter, to an argument": sh(names + 'i=0\nwhile [ $i -le $1 ]; do\n  n=v$i\n  y=${!n}\n  i=$((i+1))\ndone\n' + USE),
        "arguments by a counter, to a name nobody sets": sh("set -- %s %s\n" % (many, word) + 'i=1\nwhile [ $i -le $N ]; do\n  y=${!i}\n  i=$((i+1))\ndone\n' + USE),
        "arguments shifted, while a file is there": sh("set -- %s %s\n" % (many, word) + 'while [ -e go ]; do\n  y=$1\n  shift\ndone\n' + USE),
        "the signs of a value, to an argument": sh('A="%s %s"\ni=0\ny=\nwhile [ $i -lt $1 ]; do\n  y=$y${A:$i:1}\n  i=$((i+1))\ndone\n' % (many, word) + 'tool --token "${y: -20}"%s' % REST),
        "the words of a value, while a file is there": sh('A="%s %s"\nwhile [ -e go ]; do\n  y=${A%%%% *}\n  A=${A#* }\ndone\n' % (many, word) + USE),
        "lines of a here text, while a program says so": sh("while probe && read -r x; do\n  y=$x\ndone <<'EOT'\n%s\n%s\nEOT\n" % ("\n".join(ws), word) + USE),
        "a for over words, left by a test nobody knows": sh("for x in %s %s; do\n  y=$x\n  [ -e stop ] && break\ndone\n" % (many, word) + USE),
        "a for over words, a step skipped by a test": sh("for x in %s %s; do\n  [ -e skip ] && continue\n  y=$x\ndone\n" % (many, word) + USE),
        "a name that only a later turn fetches": sh('K=%s\ni=0\nwhile [ -e go ]; do\n  [ $i = 5 ] && y=$K\n  i=$((i+1))\ndone\n' % word + USE),
        "an item that only a later turn fetches": sh(L + 'i=0\nwhile [ -e go ]; do\n  [ $i = 5 ] && y=${L[-1]}\n  i=$((i+1))\ndone\n' + USE),
        "an argument that only a later turn fetches": sh("set -- %s %s\n" % (many, word) + 'i=0\nwhile [ -e go ]; do\n  [ $i = 5 ] && y=${@: -1}\n  i=$((i+1))\ndone\n' + USE),
        "a file that only a later turn reads": sh('echo %s > f.txt\ni=0\nwhile [ -e go ]; do\n  [ $i = 5 ] && y=$(cat f.txt)\n  i=$((i+1))\ndone\n' % word + USE),
        "a line that only a later turn reads": sh("i=0\nwhile [ -e go ]; do\n  [ $i = 5 ] && read -r y\n  i=$((i+1))\ndone <<'EOT'\n%s\nEOT\n" % word + USE),
    }


def words(n, where, a, b):
    """The words of a command line with n harmless words in it"""
    pad = ["w%d" % i for i in range(n)]
    if where == "behind":                                           # the whole command first, then harmless words given to its last program
        return [a, "-fsSL", URL, "'|'", b, "-s", "--"] + pad
    if where == "before":                                           # or before it, a word that takes a command and runs it
        return ["nice"] * n + [a, "-fsSL", URL, "'|'", b]
    return [a] + ["-s"] * n + [URL, "'|'", b]                       # or harmless settings between its first word and the rest

def commands(n, where, a, b, run):
    """A loop puts the words together, and what it has put together is handed to a shell: (name, text) by what the loop is"""
    ws = " ".join(words(n, where, a, b))
    L = "L=(%s)\n" % ws
    RUN = {"eval": 'eval "$cmd"', "sh -c": 'sh -c "$cmd"', "bash -c": 'bash -c "$cmd"'}[run]
    return {
        "for over words": sh('for x in %s; do\n  cmd="$cmd $x"\ndone\n' % ws + RUN),
        "for over the list": sh(L + 'for x in "${L[@]}"; do\n  cmd="$cmd $x"\ndone\n' + RUN),
        "while, a counter": sh(L + 'i=0\nwhile [ $i -lt ${#L[@]} ]; do\n  cmd="$cmd ${L[$i]}"\n  i=$((i+1))\ndone\n' + RUN),
        "for (( ))": sh(L + 'for ((i=0; i<${#L[@]}; i++)); do\n  cmd="$cmd ${L[$i]}"\ndone\n' + RUN),
        "while, shift": sh('set -- %s\nwhile [ $# -gt 0 ]; do\n  cmd="$cmd $1"\n  shift\ndone\n' % ws + RUN),
        "while read of a here text": sh('while read -r x; do\n  cmd="$cmd $x"\ndone <<\'EOT\'\n%s\nEOT\n' % "\n".join(w.strip("'") for w in words(n, where, a, b)) + RUN),
        "while, a counter, to an argument": sh(L + 'i=0\nwhile [ $i -lt "$1" ]; do\n  cmd="$cmd ${L[$i]}"\n  i=$((i+1))\ndone\n' + RUN),
        "for (( )), to an argument": sh(L + 'for ((i=0; i<$1; i++)); do\n  cmd="$cmd ${L[$i]}"\ndone\n' + RUN),
        "while, shift, while a file is there": sh('set -- %s\nwhile [ -e /tmp/go ]; do\n  cmd="$cmd $1"\n  shift\ndone\n' % ws + RUN),
        "while read of a here text, while a program says so": sh('while probe && read -r x; do\n  cmd="$cmd $x"\ndone <<\'EOT\'\n%s\nEOT\n' % "\n".join(w.strip("'") for w in words(n, where, a, b)) + RUN),
    }


XARGS = {
    "key, printf to xargs -I": (sh("printf '%%s\\n' %s | xargs -I{} tool --token {}%s" % (FIRST, REST)), "JH101"),
    "key, echo to xargs -I": (sh("echo %s | xargs -I{} tool --token {}%s" % (FIRST, REST)), "JH101"),
    "key, a here string to xargs -I": (sh("xargs -I{} tool --token {}%s <<< %s" % (REST, FIRST)), "JH101"),
    "key, second half through xargs -I": (sh("echo %s | xargs -I{} tool --token %s{}" % (REST, FIRST)), "JH101"),
    "key, both halves as lines, -n 2": (sh("printf '%%s\\n' %s%s | xargs tool --token" % (FIRST, REST)), "JH101"),
    "key, xargs -I into sh -c": (sh("echo %s | xargs -I{} sh -c 'tool --token {}%s'" % (FIRST, REST)), "JH101"),
    "agent option through xargs -I": (sh("echo --yolo | xargs -I{} codex {} task"), "JH702"),
    "agent option appended by xargs": (sh("echo --yolo task | xargs codex"), "JH702"),
    "agent name through xargs -I": (sh("echo codex | xargs -I{} {} --yolo task"), "JH702"),
    "download through xargs -I into sh -c": (sh("echo https://files.invalid/i | xargs -I{} sh -c 'curl -s {} | sh'"), "JH111"),
    "plain twin, key": (sh("tool --token %s%s" % (FIRST, REST)), "JH101"),
    "plain twin, agent": (sh("codex --yolo task"), "JH702"),
}
XARGS_QUIET = {
    "words to xargs -I, a token option": sh("echo lorem | xargs -I{} tool --token {}ipsum"),
    "a list of files to xargs grep": sh("find . -name '*.txt' | xargs grep -l password"),
    "xargs with a secret name and a file": sh("ls conf | xargs -I{} tool --password-file conf/{}"),
    "xargs -n 2": sh("printf '%s\\n' alpha beta gamma delta | xargs -n 2 tool --token"),
    "names to xargs rm": sh("git ls-files | xargs rm -f"),
    "a here text of words to xargs -I": sh("xargs -I{} tool --token {} <<'EOT'\nlorem\nipsum\nEOT"),
    "what nobody knows to xargs -I": sh("cat list.txt | xargs -I{} tool --token {}"),
    "what nobody knows, a password option": sh("cat list.txt | xargs -I{} tool --password={}"),
    "a download to xargs": sh("curl -s https://files.invalid/list | xargs -I{} tool --token {}"),
    "an environment name": sh('echo "$TOKEN" | xargs -I{} tool --token {}'),
    "hex words": sh("echo deadbeefdeadbeefdeadbeef | xargs -I{} tool --sha {}"),
}
GROUPS = {"counted": (counted, (5, 60, 70, 998, 1005, 2000)), "placed": (placed, (5, 60, 70, 400, 998, 1005)),
          "turned": (turned, (5, 60, 70, 400, 998, 1002, 2000)), "outside": (outside, (3, 5, 20, 70))}


def changed_over(text):
    """The same file with the halves changed over: the half in which no key begins is what the list, the loop or the lines carry, and the half with
    the beginning stands plainly at the use"""
    out = re.sub(r"(--token )(.+?)" + re.escape(REST), lambda m: m.group(1) + "\1" + m.group(2), text)
    assert "\1" in out
    return out.replace(FIRST, REST).replace("\1", FIRST)


def measured(group):
    """Of each form of a group four rows of letters, a letter for each number of words: with the first half of the key as the last word, with a
    harmless word in its place, and both once more with the halves changed over"""
    make, sizes = GROUPS[group]
    out = {}
    for n in sizes:
        for k, word in enumerate((FIRST, "lorem")):
            for what, (name, text) in make(n, word).items():
                rows = out.setdefault(what, ["", "", "", ""])
                rows[k] += told("%s-%d-%d/%s" % (group, n, k, name), text, "JH101")
                rows[k + 2] += told("%s-%d-%d/%s" % (group, n, k + 2, name), changed_over(text), "JH101")
    return {what: tuple(rows) for what, rows in out.items()}


def run_together():
    """Of each form two rows of letters: a download that a loop puts together word by word and that is handed to a shell, and a harmless twin of it"""
    out = {}
    for where in ("behind", "between", "before"):
        for run in ("eval", "sh -c", "bash -c"):
            for n in RUN_SIZES:
                for k, (a, b) in enumerate((("curl", "sh"), ("echo", "cat"))):
                    for what, (name, text) in commands(n, where, a, b, run).items():
                        rows = out.setdefault("%s; the harmless words %s; %s" % (what, where, run), ["", ""])
                        rows[k] += told("run-%d-%d-%s-%s/%s" % (n, k, where, run[:2], name), text, "JH111")
    return {what: tuple(rows) for what, rows in out.items()}


class LeftOut(unittest.TestCase):
    maxDiff = None

    def as_measured(self, got, group):
        want = EXPECTED[group]
        self.assertEqual(sorted(got), sorted(want))
        for what, rows in got.items():
            with self.subTest(what=what):
                for row in rows[:1] if what in APART else rows[::2]:
                    self.assertNotIn("-", row, "neither told of nor named")
                self.assertNotIn("T", "".join(rows[1::2]), "a harmless twin is told of")
                self.assertEqual(rows, tuple(want[what]))

    def test_behind_a_limit_of_count(self):
        self.as_measured(measured("counted"), "counted")

    def test_picked_by_a_place(self):
        self.as_measured(measured("placed"), "placed")

    def test_turns_that_are_not_followed(self):
        self.as_measured(measured("turned"), "turned")

    def test_an_end_that_the_file_does_not_say(self):
        self.as_measured(measured("outside"), "outside")

    def test_a_command_put_together_and_run(self):
        self.as_measured(run_together(), "run")

    def test_only_the_arrays_that_the_loop_reads(self):
        """An array of which an item was read by its place before the loop, and not in it, says nothing of what the other turns are given"""
        loop = 'i=0\nwhile [ $i -lt "$1" ]; do\n  %s\n  i=$((i+1))\ndone\necho "$a $y"'
        name, text = sh("L=(curl -s)\na=${L[0]}\n" + loop % 'y="$y."')
        self.assertEqual(told("before-it/" + name, text, "JH111"), "-")
        name, text = sh("L=(curl -s)\n" + loop % 'y="$y ${L[$i]}"')
        self.assertEqual(told("in-it/" + name, text, "JH111"), "N")
        name, text = sh("L=(a b c d e f)\n" + loop % 'y="$y${L[$i]}"')       # (and not for single signs: a letter out of an alphabet)
        self.assertEqual(told("signs/" + name, text, "JH111"), "-")

    def test_the_reader_does_not_look_for_the_script(self):
        """A function that calls itself, with such a loop in it: the reader asks what the run holds, and that is no look at FUNCNAME by the script.
        (After one, the function would be gone into as deep as is followed, and the file named)"""
        name, text = sh("f() {\n  i=0\n  while [ -e go ]; do\n    i=$((i+1))\n  done\n  f\n}\nf")
        self.assertEqual(told("calls-itself/" + name, text, "JH101"), "-")

    def test_through_xargs(self):
        for what, ((name, text), rule) in XARGS.items():
            with self.subTest(what=what):
                self.assertEqual(told("xargs/" + name, text, rule), "T")
        for what, (name, text) in XARGS_QUIET.items():
            with self.subTest(what=what):
                self.assertEqual(told("quiet/" + name, text, "JH101"), "-")


class KeyCutShort(unittest.TestCase):
    def test_whole_or_cut_short(self):
        """Of a sample of each format that is reported: every piece of it from its beginning on is reported whole, or is a key cut short. Never
        both, never neither"""
        asked = 0
        for what, token in TOKENS.items():
            begin = jh_refs._KEY_BEGINS_RE.search(token)
            self.assertIsNotNone(begin, what)
            for n in range(begin.end(), len(token) + 1):
                whole = any(one.search(token[:n]) for one in jh_core._REPORTED_TOKEN_RES)
                asked += 1
                self.assertNotEqual(whole, jh_refs.cut_key_in(token[:n]), (what, n, len(token)))
        self.assertGreater(asked, 1000)

    def test_no_shape_without_a_sample(self):
        """Each shape is needed: without it, a piece of a sample is neither reported whole nor a key cut short"""
        pieces = [token[:n] for token in TOKENS.values() for n in range(jh_refs._KEY_BEGINS_RE.search(token).end(), len(token) + 1)]
        pieces = [piece for piece in pieces if not any(one.search(piece) for one in jh_core._REPORTED_TOKEN_RES)]
        shapes = jh_refs._CUT_SHAPES
        for at, shape in enumerate(shapes):
            others = re.compile("(?:" + "|".join(shapes[:at] + shapes[at + 1:]) + ")" + jh_refs._CUT_ENDS)
            missed = [piece for piece in pieces if all(others.match(piece, begin.start()) is None for begin in jh_refs._KEY_BEGINS_RE.finditer(piece))]
            self.assertTrue(missed, shape)

    def test_what_stands_around_it(self):
        """Behind a blank, before one, before a mark: cut short all the same. Before another sign it is closed, and nothing put behind makes it whole"""
        for what, token in TOKENS.items():
            piece = token[:jh_refs._KEY_BEGINS_RE.search(token).end() + 2]
            for before, behind in (("x ", ""), ("", " y"), ("", "\ny"), ("", HOLE), ("", HIDDEN + "z")):
                self.assertTrue(jh_refs.cut_key_in(before + piece + behind), (what, before, behind))
            for behind in ('"', "',", ")", ";"):
                self.assertFalse(jh_refs.cut_key_in(piece + behind), (what, behind))

    def test_what_only_looks_like_one(self):
        for harmless in ("npm_config_registry", "AKIA[0-9A-Z]{16}", "eyJ[A-Za-z0-9_-]+\\.", '"sk-xxxx",', "task-list", "lorem", "ASIA_PACIFIC",
                         "pypi-server", "MSG.", "a:AAb", "MALAYSIA", ""):
            self.assertFalse(jh_refs.cut_key_in(harmless), harmless)
        self.assertTrue(jh_refs.cut_key_in("sk-SK"))                # (by its shape: it begins as one does, and ends there)

    def test_more_beginnings_than_are_looked_at(self):
        self.assertFalse(jh_refs.cut_key_in("AKIA! " * 64))
        self.assertTrue(jh_refs.cut_key_in("AKIA! " * 65))          # (taken to be so)

    def test_what_was_said_is_kept_within_bounds(self):
        for n in range(20_050):
            jh_refs.cut_key_in("text %d" % n)
        self.assertLessEqual(len(jh_refs._CUT_KEYS), 20_000)
        for n in range(6):
            jh_refs.cut_key_in("%d" % n + "x" * 1_000_000)
        self.assertLess(jh_refs._CUT_SIGNS[0], 4_100_000)
        self.assertLessEqual(len(jh_refs._CUT_KEYS), 20_000)

    def test_a_download_command_in_a_value(self):
        for text, said in (("curl -fsSL " + URL, True), ("x wget y", True), ('c"ur"l -s', True), ("c\\url", True), ("cu" + HOLE + "rl", True), ("c'\"u\"'rl", True),
                           ("/usr/bin/curl", True), ("curly", False), ("libcurl4", False), ("curl_opts", False), ("lorem ipsum", False), ("", False)):
            self.assertEqual(jh_refs.loads_in(text), said, text)


if __name__ == "__main__":
    unittest.main()
