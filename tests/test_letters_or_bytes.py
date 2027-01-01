"""Letters or bytes. One machine counts the signs of a text by letters and another by bytes - bash where UTF-8 is set and bash where it is not,
dash and busybox sh each in their own way - and they put texts in order by different rules. Where the outcome of a step hangs on that, the reader
takes neither for certain: what either machine comes to is reported, and a twin that only prints stays quiet and is read in full. The same holds
for the bytes of a script that are no text at all (a shell compares and counts them as bytes), and a sign that only looks like a digit stops no
check.

Reserved names only (files.invalid); nothing here is ever run."""
import contextlib
import io
import unittest

import _util  # noqa: F401
import jh_core
import jh_rules

URL = "https://files.invalid/x"
E = "\u00e9"
NAME = "cu" + "rl"
RUN, PRINT = "$n -fsSL %s | sh" % URL, "echo $n -fsSL %s | cat" % URL
PUT, QUIET = "c=cu; d=rl; $c$d -fsSL %s | sh" % URL, "echo -fsSL %s | cat" % URL
COUNT = [0]

# the name of the command is what a step leaves of a text with a letter beyond ASCII: on one machine or on the other
LEFT_BY_A_STEP = {
    "cut": "y='%s%s'; n=${y:2}" % (E, NAME),
    "cut, by letters": "y='%sX%s'; n=${y:2}" % (E, NAME),
    "front": "y='%s%s'; n=${y#??}" % (E, NAME),
    "front, by letters": "y='%sX%s'; n=${y#??}" % (E, NAME),
    "swap": "y='%s%s'; n=${y/??/}" % (E, NAME),
    "end": "y='%s%s%s'; n=${y%%?}; n=${n#??}" % (E, NAME, E),
    "cut -c": "y='%s%s'; n=$(printf %%s \"$y\" | cut -c3-)" % (E, NAME),
    "expr substr": "y='%s%s'; n=$(expr substr \"$y\" 3 4)" % (E, NAME),
    "length": "y='%s'; z='XY%s'; n=${z:${#y}}" % (E, NAME),
    "length, by letters": "y='%s'; z='X%s'; n=${z:${#y}}" % (E, NAME),
    "wc -m": "k=$(printf %%s '%s' | wc -m); z='XY%s'; n=${z:$k}" % (E, NAME),
    "expr length": "k=$(expr length '%s'); z='XY%s'; n=${z:$k}" % (E, NAME),
    "ifs": "IFS=%s; y='cu%srl'; set -- $y; n=$1$3; unset IFS" % (E, E),
    "ifs, by letters": "IFS=%s; y='cu%srl'; set -- $y; n=$1$2; unset IFS" % (E, E),
    "order": "n=$(printf '%s\\nDump\\n' | sort | head -n 1)" % NAME,
    "order, as C has it": "n=$(printf 'cURL\\ndump\\n' | sort | head -n 1 | tr A-Z a-z)",
    "printf": "y='rl%s'; n=cu$(printf %%.2s \"$y\")" % E,
    "read": "read -r -n 3 n <<< '%sc'; n=${n#??}url" % E,
    "case": "y='%s'; case $y in ??) n=%s;; *) n=echo;; esac" % (E, NAME),
}

# a step on y='a<e acute>b', the outcome that one of the machines gives, and a test on it: one of the two branches runs
ONE_OF_TWO = {
    "length": ('r=${#y}', "3"), "cut": ('r=${y:2:1}', "b"), "front": ('r=${y#??}', "b"), "swap": ('r=${y//?/z}', "zzz"),
    "case": ('case $y in ???) r=3;; *) r=no;; esac', "3"), "class": ('case $y in a[[:alpha:]]b) r=3;; *) r=no;; esac', "3"),
    "set": ('r=${y//[!a-z]/_}', "a_b"), "cut -c": ('r=$(printf %s "$y" | cut -c3)', "b"), "expr length": ('r=$(expr length "$y")', "3"),
    "expr substr": ('r=$(expr substr "$y" 3 1)', "b"), "printf": ('r=$(printf %.2s "$y")', "a" + E), "wc -m": ('r=$(printf %s "$y" | wc -m)', "3"),
    "rev": ('r=$(printf %s "$y" | rev)', "b" + E + "a"), "upper": ('r=${y^^}', "A\u00c9B"), "order": ('if [[ a < B ]]; then r=3; else r=no; fi', "3"),
    "order of test": ('if [ a \\< B ]; then r=3; else r=no; fi', "no"), "sort": ('r=$(printf "a\\nB\\n" | sort | head -n 1)', "B"),
    "ifs": ('IFS=%s; set -- $y; r=$#; unset IFS' % E, "2"), "one byte": ("r=$(printf '\\351')", E),
    "two bytes": ("p=$(printf '\\303'); q=$(printf '\\251'); r=$p$q", E), "in quotes": ("r=$'\\351'", E),
    "a number": ("r=$(printf %%d \"'%s\")" % E, "233"), "its letter": ("r=$'\\u00e9'", E), "read": ('read -n 2 r <<< "$y"', "a" + E),
    "first": ('r=$(printf %%c "%sa")' % E, E), "uniq": ('r=$(printf "%s\\n\u00e8\\n" | uniq | wc -l)' % E, "2"),
}

# the bytes of the script are no text in some place
NO_TEXT = {
    "two bytes, a letter": b"p='\xc3'; q='\xa9Xcurl'; w=$p$q; n=${w:2}",
    "two bytes, bytes": b"p='\xc3'; q='\xa9curl'; w=$p$q; n=${w:2}",
    "one byte in front": b"y='\xe9curl'; n=${y:1}",
    "one byte away": b"y='cu\xe9rl'; n=${y/?rl/rl}",
    "are they the same": b"if [ '\xe9' = '\xe8' ]; then n=echo; else n=curl; fi",
    "the same, turned": b"if [ '\xe9' != '\xe8' ]; then n=curl; else n=echo; fi",
    "the same by case": b"case '\xe9' in '\xe8') n=echo;; *) n=curl;; esac",
    "a made name": b"if [ '\xe9' = '\xe8' ]; then z=Xecho; else z=Xcurl; fi; n=${z#?}",
    "length": b"y='\xe9\xe9'; z='XYcurl'; n=${z:${#y}}",
    "taken away": b"y='curl\xe9\xe8'; n=${y%\xe8}; n=${n%?}",
    "printf": b"n=$(printf '%s' 'curl\xe9' | tr -d '\\351')",
}

# a place for a number, given a sign that is a digit to str.isdigit() and none to a shell
NUMBER_PLACES = (
    "shift %s\n", "set -- a b\nshift %s\necho \"$1\"\n", "exit %s\n", "f() {\n  return %s\n}\nf\n", "for a in 1 2; do\n  break %s\ndone\n",
    "for a in 1 2; do\n  continue %s\ndone\n", "a=abcdef\necho ${a:%s}\n", "a=abcdef\necho ${a:1:%s}\n", "echo $((%s + 1))\n",
    "printf 'a\\nb\\n' | head -n %s\n", "printf 'a\\nb\\n' | head -%s\n", "printf 'a\\nb\\n' | tail -n %s\n", "echo abcdef | cut -c %s\n",
    "echo a.b.c | cut -d. -f %s\n", "printf '%%%ss' a\n", "printf '%%.%ss' abc\n", "for i in $(seq %s); do echo $i; done\n",
    "for i in {1..%s}; do echo $i; done\n", "read -n %s a\n", "echo a %s>&1\n", "echo a >&%s\n", "if [ 1 -eq %s ]; then echo a; fi\n",
    "if [[ 1 -lt %s ]]; then echo a; fi\n", "a=(x y z)\necho ${a[%s]}\n", "a[%s]=x\necho ${a[0]}\n", "OPTIND=%s\ngetopts ab: o\n",
    "printf 'a\\nb\\n' | sed -n %sp\n", "echo abcdef | fold -w %s\n", "sleep %s\n", "umask %s\n", "let a=%s\necho $a\n",
    "declare -i a=%s\necho $a\n", "kill -%s 1\n", "trap 'echo a' %s\n", "echo YQ== | base64 -d -w %s\n", "echo a b | awk '{print $%s}'\n",
    "echo a b | xargs -n %s echo\n", "echo abcdef | head -c %s\n", "printf '\\x4%s'\n", "echo $'\\u004%s'\n", "exec %s>out.txt\n", "pushd +%s\n",
    "a=abc\nif [ ${#a} -gt %s ]; then echo a; fi\n", "echo $%s ${%s}\n", "echo abcdef | cut -c%s-\n",
)


def scan(raw, first=b"#!/bin/bash\n"):
    """The rules that tell of something in a script of these bytes; whether it is named as not read in full; whether a check stopped on it"""
    COUNT[0] += 1
    name = "letters-or-bytes-%d/a.sh" % COUNT[0]
    with contextlib.redirect_stderr(io.StringIO()):
        got = jh_rules.scan_sources([jh_core.source_from_bytes(name, name, first + (raw if isinstance(raw, bytes) else raw.encode("utf-8")) + b"\n")])
    stopped = got.set_aside.get("checks_failed") or {}
    named = name in (stopped.get("not_read_in_full") or {}).get("paths", ())
    return sorted({one.rule for one in got.findings}), named, bool(stopped) and not named


class LettersOrBytes(unittest.TestCase):

    def told_and_quiet(self, what, fixture, twin):
        rules, _, stopped = scan(fixture)
        self.assertIn("JH111", rules, what)
        self.assertFalse(stopped, what)
        self.assertEqual(scan(twin), ([], False, False), what)

    def test_a_name_that_a_step_leaves(self):
        for what, step in LEFT_BY_A_STEP.items():
            self.told_and_quiet(what, step + "\n" + RUN, step + "\n" + PRINT)

    def test_either_branch_of_a_test_on_the_outcome(self):
        for what, (step, answer) in ONE_OF_TWO.items():
            before, test = "y='a%sb'\n" % E + step + "\n", 'if [ "$r" = "%s" ]; then %%s; else %%s; fi' % answer
            self.told_and_quiet(what + ", else", before + test % (QUIET, PUT), before + test % (QUIET, QUIET))
            self.assertIn("JH111", scan(before + test % (PUT, QUIET))[0], what + ", then")

    def test_every_arm_of_a_case(self):
        """Arms that nobody can decide between: the name is made in one of them, by a step of its own"""
        for first in (b"#!/bin/bash\n", b"#!/bin/sh\n"):
            for arms in (3, 5, 7):
                patterns = ["?" * (3 + 2 * k) for k in range(arms - 1)] + ["*"]
                for at in range(arms):
                    body = "y='%s%sX'; z='X%s'\ncase $y in %s esac\n%s" % (
                        E, E, NAME, " ".join("%s) %s;;" % (one, "n=${z#?}" if k == at else "n=echo") for k, one in enumerate(patterns)), RUN)
                    self.assertIn("JH111", scan(body, first)[0], (first, arms, at))

    def test_bytes_that_are_no_text(self):
        for what, step in NO_TEXT.items():
            self.told_and_quiet(what, step + b"\n" + RUN.encode(), step + b"\n" + PRINT.encode())

    def test_a_sign_that_only_looks_like_a_digit(self):
        for sign in ("\u00b2", "\u0663", "\uff11"):                 # superscript two, an Arabic-Indic three, a fullwidth one
            for body in NUMBER_PLACES:
                rules, named, stopped = scan(body.replace("%s", sign).replace("%%", "%"))
                self.assertFalse(stopped, (sign, body))
                self.assertFalse(named, (sign, body))


if __name__ == "__main__":
    unittest.main()
