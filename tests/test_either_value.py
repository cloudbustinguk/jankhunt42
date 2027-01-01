"""tests/either_value.txt: one small file a row - the kind of case, the file's name, a rule, and the file's text (JSON). In each of them a name can be one
of two or three texts where it is used: the lines that set it stand in branches of which nobody knows which is taken (two ifs in a row, the arms of a
case, a default that a later line replaces), and the text that makes the command which the rule reports is not the one written last:

  two ifs          the name is set in two or three ifs in a row; eight uses; in a script and in a step of a workflow
  ways             fifteen ways for a name to have two or three texts, eight uses, two rules
  carried          the value comes to its use only where the script is followed as it runs: in a list, by printf -v, as "$@", joined in two steps, in
                   the lines behind << for a shell, in a file that is run
  ways, carried    the fifteen ways and thirty such carriers
  never there      controls: where it is used, the text was never the name's - nothing sets it, a comment has it, another name has it, it is only printed

The first four are told of by the rule. A reader before this one missed 707 of the 2,580: where a word could be several texts it wrote one of them,
and not the one that a rule reports; it let what one way through the script had found take the place of what the reading of the line had told; and
where only a run carries a value, it followed one value a name, the one written last. The last kind is neither told of nor is the file named.

Then the parts of it one by one: the runs in which a value stays that gave way, how many of them are made, and what is said where there are more
values than runs."""
import collections
import json
import os
import unittest
from unittest import mock

import _util  # noqa: F401
import jh_core
import jh_rules
import jh_runsh
import jh_shell
from test_grown_in_place import KEY as PIECES                           # (an invented token, in pieces)

ROWS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "either_value.txt")
KINDS = {"two ifs": 288, "ways": 450, "carried": 372, "ways, carried": 1470, "never there": 325}
QUIET = "never there"
OTHER = "some-long-wrapper"
USE = "F='--yolo task'\nset -- $A $F\n\"$@\"\n"                         # the name and the option come together in a list, and the list is run


def rows():
    by_kind = collections.defaultdict(list)
    with open(ROWS, encoding="utf-8") as lines:
        for line in lines:
            kind, name, rule, text = line.rstrip("\n").split("\t")
            by_kind[kind].append((name, rule, json.loads(text)))
    return by_kind


def told(name, text, rule="JH702"):
    """Is the rule told of in this file, and is the file named as not read in full?"""
    got = jh_rules.scan_sources([jh_core.source_from_text(name, name, text)])
    return any(one.rule == rule for one in got.findings), "not_read_in_full" in json.dumps(got.set_aside, default=str)


def choice(values, last=OTHER, name="A"):
    """A name that gets each of these values in a branch of its own, of which nobody knows whether it is taken; and a harmless one in the last"""
    return "%s=true\n" % name + "".join('if [ "$1" = %s%d ]; then %s=%s; fi\n' % (name, k, name, value) for k, value in enumerate(list(values) + [last]))


class EitherValue(unittest.TestCase):
    def test_the_table_is_whole(self):
        self.assertEqual({kind: len(some) for kind, some in rows().items()}, KINDS)

    def test_the_value_that_is_not_written_last_is_told_of(self):
        for kind, some in rows().items():
            if kind != QUIET:
                with self.subTest(kind=kind):
                    missed = [name for name, rule, text in some if not told(name, text, rule)[0]]
                    self.assertEqual(missed, [], "%d of %d" % (len(missed), len(some)))

    def test_what_was_never_the_names_is_not_told_of(self):
        wrong = [name for name, rule, text in rows()[QUIET] if told(name, text, rule) != (False, False)]
        self.assertEqual(wrong, [])

    def test_with_fewer_ways_the_file_is_named(self):
        """No run is made in which a value stays: what such a run alone finds is not told of, and the file is named for it"""
        some = [one for kind in ("carried", "ways, carried") for one in rows()[kind]][::5]
        with mock.patch.object(jh_shell, "_MOST_WAYS", 0):
            answers = [told(os.path.join(os.path.dirname(name), "few-" + os.path.basename(name)), text + "\n# fewer ways\n", rule) for name, rule, text in some]
        self.assertEqual([one for one in answers if one == (False, False)], [])
        self.assertGreater(sum(named and not found for found, named in answers), 20)


class WhatTheLineTold(unittest.TestCase):
    """The lines are read for all the ways through a script, and a run is one of them: what a run handed to a shell does not take away what the
    reading of the line told"""

    def test_a_key_in_two_halves(self):
        first, rest = "".join(PIECES[:3]), "".join(PIECES[3:])
        text = ('#!/bin/bash\nK=none\nif [ "$1" = a ]; then K=%s; fi\nif [ "$1" = b ]; then K=other; fi\nR=%s\n' % (first, rest)
                + 'bash -c "gh auth login --with-token $K$R"\n')
        self.assertEqual(told("halves.sh", text, "JH101"), (True, False))

    def test_a_key_that_only_the_lines_know(self):
        """Set in a loop: no run is made in which it stays. The reading of the line tells of it, and what a run hands the shell does not take it away"""
        first, rest = "".join(PIECES[:3]), "".join(PIECES[3:])
        text = ('#!/bin/bash\nK=none\nfor k in 1 2; do\n  if [ "$1" = a ]; then K=%s; fi\n  if [ "$1" = b ]; then K=other; fi\ndone\nR=%s\n' % (first, rest)
                + 'bash -c "gh auth login --with-token $K$R"\n')
        self.assertEqual(told("loop-key.sh", text, "JH101"), (True, False))

    def test_a_key_behind_a_redirection_sign(self):
        """The word behind such a sign is read like any other word: what it comes to is told of, whichever of its values a run has"""
        first, rest = "".join(PIECES[:3]), "".join(PIECES[3:])
        sets = '#!/bin/bash\nK=none\nfor k in 1 2; do\n  if [ "$1" = a ]; then K=%s; fi\n  if [ "$1" = b ]; then K=other; fi\ndone\nR=%s\n' % (first, rest)
        for n, sign in enumerate(("<<<", "<", ">", ">>", "2>", "&>", ">|", "<>", "3<")):
            for word in ('"$K$R"', "$K$R"):
                with self.subTest(sign=sign, word=word):
                    self.assertEqual(told("sign%d%d.sh" % (n, len(word)), sets + "tool %s %s\n" % (sign, word), "JH101"), (True, False))
        self.assertEqual(told("sign-plain.sh", "#!/bin/bash\ntool < %s%s\n" % (first, rest), "JH101"), (True, False))
        self.assertEqual(told("sign-none.sh", sets.replace(first, "another") + 'tool < "$K$R"\n', "JH101"), (False, False))

    def test_what_takes_the_place_of_a_line_keeps_its_key(self):
        """A later step writes a text in the place of a line. A key that the reading of the line found there, and that the text does not show, stays
        behind it; one that the text shows is not written twice"""
        key, text = "".join(PIECES), 'tool --token "$K"\n'
        shell = jh_shell._Shell(text, "shell", None)
        shell.edits, shell.start = [(13, 17, key)], 0
        self.assertEqual(shell.and_told(0, len(text) - 1, "tool --token other"), "tool --token other ; " + key)
        self.assertEqual(shell.and_told(0, len(text) - 1, "tool --token " + key), "tool --token " + key)

    def test_an_eval_of_several_words(self):
        """Each of the texts that its words can be together: the one a rule tells of need not be made of the first of each"""
        text = ('#!/bin/bash\nA=true\nif [ "$1" = a ]; then A=codex; fi\nif [ "$1" = b ]; then A=%s; fi\nF=--yolo\n' % OTHER
                + 'eval "$A" "$F" task\n')
        self.assertEqual(told("words.sh", text), (True, False))
        loop = 'A=true\nfor k in 1 2; do\n  if [ "$1" = a ]; then A=/p1/curl; fi\n  if [ "$1" = b ]; then A=codex; fi\n  if [ "$1" = c ]; then A=%s; fi\ndone\n' % OTHER
        self.assertEqual(told("words-loop.sh", "#!/bin/bash\n" + loop + 'F=--yolo\neval "$A" "$F" task\n'), (True, False))


class OneMoreWay(unittest.TestCase):
    """A run is one way through a script. Where a branch that only a guess leads into sets a name anew, what the name was before reaches nothing
    behind it in that run; so one more run is made in which it stays"""

    def runs(self, name, text, rule="JH702"):
        """What is told of the file; and the values that stay, in each of the runs that are made for them"""
        real, seen = jh_shell._Shell.goes, []

        def goes(shell, *args, **more):
            if shell.st is not None and shell.st.held_fast is not None:
                seen.append(dict(shell.st.held_fast))
            return real(shell, *args, **more)

        with mock.patch.object(jh_shell._Shell, "goes", goes):
            return told(name, "#!/bin/bash\n" + text, rule), seen

    def test_a_run_for_the_value_that_gave_way(self):
        self.assertEqual(self.runs("one.sh", choice(["codex"]) + USE), ((True, False), [{"A": "codex"}]))
        self.assertEqual(self.runs("two.sh", choice(["codex", "/p1/curl"]) + USE)[1], [{"A": "codex"}, {"A": "/p1/curl"}])

    def test_one_run_for_the_first_of_every_name(self):
        text = choice(["codex"]) + choice(["/p1/curl", "/p2/curl"], name="B") + USE
        self.assertEqual(self.runs("names.sh", text)[1], [{"A": "codex", "B": "/p1/curl"}, {"B": "/p2/curl"}])

    def test_nothing_that_no_rule_asks_for(self):
        self.assertEqual(self.runs("none.sh", choice(["one-word", "another-word"]) + USE), ((False, False), []))

    def test_nothing_that_nobody_knows(self):
        """What a command printed that is not followed, or a number that the shell draws: no run is made in which that stays"""
        for k, value in enumerate(('"$(cat /etc/hostname)"', '"$(date)"', '"$RANDOM"')):
            with self.subTest(value=value):
                self.assertEqual(self.runs("unknown%d.sh" % k, choice([value]) + USE)[1], [])

    def test_not_what_a_shell_of_its_own_sets(self):
        text = 'A=true\n(\n  if [ "$1" = a ]; then A=codex; fi\n  if [ "$1" = b ]; then A=%s; fi\n)\n' % OTHER + USE
        self.assertEqual(self.runs("alone.sh", text)[1], [])

    def test_not_what_a_loop_sets(self):
        text = 'A=true\nfor k in 1 2; do\n  if [ "$1" = a ]; then A=codex; fi\n  if [ "$1" = b ]; then A=%s; fi\ndone\n' % OTHER + USE
        self.assertEqual(self.runs("loop.sh", text)[1], [])

    def test_what_gave_way_in_one_text_is_for_the_runs_of_that_text(self):
        """A text that is read as a script of its own has runs of its own: those of the file are not made once more for each of them"""
        inner = "".join("bash -c 'B=%d; echo \"$B\"'\n" % k for k in range(20))
        self.assertEqual(self.runs("texts.sh", choice(["codex"]) + inner + USE), ((True, False), [{"A": "codex"}]))

    def test_a_text_inside_a_run_has_a_record_of_its_own(self):
        """A run hands a text to a shell, and in that text stands a text for a shell: its runs begin while a run of the file goes on. What gave way in
        the file so far is not held in the runs of the text, and what gave way in the text is not held in those of the file"""
        inner = "B=codex; if grep -q y /etc/hostname; then B=%s; fi; echo \\$B" % OTHER
        text = ("A=codex\nif grep -q x /etc/hostname; then A=%s; fi\n" % OTHER
                + "T='sh -c \"%s\"'\nbash -c \"$T\"\n" % inner + USE)
        self.assertEqual(self.runs("inside.sh", text), ((True, False), [{"B": "codex"}, {"A": "codex"}]))

    def test_more_telling_values_than_ways(self):
        """Six runs a name. A seventh value that tells of something by itself: the file is named where the name is asked for"""
        others = ["/p%d/curl" % k for k in range(jh_shell._MOST_WAYS)]
        (_, named), seen = self.runs("seven.sh", choice(others + ["/p7/codex"]) + USE)
        self.assertEqual((named, len(seen), any(run.get("A") == "/p7/codex" for run in seen)), (True, 6, False))
        (_, named), seen = self.runs("six.sh", choice(others[1:] + ["/p7/codex"]) + USE)
        self.assertEqual((named, len(seen), any(run.get("A") == "/p7/codex" for run in seen)), (False, 6, True))

    def test_a_telling_value_takes_the_place_of_a_piece(self):
        pieces = ['"curl -o o%d"' % k for k in range(jh_shell._MOST_WAYS)]
        (found, named), seen = self.runs("place.sh", choice(pieces + ["/p7/codex"]) + USE)
        self.assertEqual((found, named, len(seen), [run["A"] for run in seen].count("/p7/codex")), (True, False, 6, 1))

    def test_a_piece_beyond_the_ways_is_left_out(self):
        """Stated as a limit: of the pieces a name has, six are followed in runs of their own. Nothing is said of a seventh"""
        pieces = ["curl -o o%d" % k for k in range(jh_shell._MOST_WAYS + 1)]
        answer, seen = self.runs("pieces.sh", choice(['"%s"' % one for one in pieces]) + USE)
        self.assertEqual((answer, [run["A"] for run in seen]), ((False, False), pieces[:-1]))

    def test_fewer_ways(self):
        with mock.patch.object(jh_shell, "_MOST_WAYS", 1):
            (_, named), seen = self.runs("few1.sh", choice(["/p1/curl", "codex"]) + USE)
        self.assertEqual((named, seen), (True, [{"A": "/p1/curl"}]))
        with mock.patch.object(jh_shell, "_MOST_WAYS", 0):
            (_, named), seen = self.runs("few0.sh", choice(["codex"]) + USE)
        self.assertEqual((named, seen), (True, []))

    def test_a_run_that_is_not_followed_to_its_end(self):
        """With a value that tells of something, the file is named. A run for a piece alone ends where its steps do, and nothing is said"""
        real = jh_shell._Shell.goes

        def goes(shell, *args, **more):
            if shell.st is not None and shell.st.held_fast is not None:
                raise jh_runsh.Enough
            return real(shell, *args, **more)

        with mock.patch.object(jh_shell._Shell, "goes", goes):
            self.assertTrue(told("cut.sh", "#!/bin/bash\n" + choice(["codex"]) + USE)[1])
            self.assertEqual(told("cut-piece.sh", "#!/bin/bash\n" + choice(['"curl -o o1"']) + USE), (False, False))
        self.assertEqual(told("not-cut-piece.sh", "#!/bin/bash\n" + choice(['"curl -o o1"']) + USE), (False, False))

    def test_a_place_is_new_once_in_such_a_run(self):
        """A function that calls itself where a guess leads, and something grows on the way: the run comes there once, as the first run does"""
        for k, call in enumerate(('if [ "$2" = c ]; then f "$@"; fi', '[ "$2" = c ] && f "$@"')):
            with self.subTest(call=call):
                text = ('f() {\n  rows+=(x)\n  if [ "$1" = a ]; then A=codex; fi\n  if [ "$1" = b ]; then A=%s; fi\n  %s\n}\n' % (OTHER, call)
                        + 'A=true\nf "$@"\n' + USE)
                self.assertEqual(self.runs("again%d.sh" % k, text)[0], (True, False))

    def test_a_value_that_gave_way_to_itself_and_more_words(self):
        """a="$a b" in such a branch: the words can part what stands side by side where the name is used"""
        text = ('A=true\nif [ "$1" = a ]; then A=codex; fi\nif [ "$1" = b ]; then A="$A | tee log"; fi\nF=\'--yolo task\'\n'
                'printf -v C \'%s %s\' "$A" "$F"\neval "$C"\n')
        self.assertEqual(self.runs("pipe.sh", text), ((True, False), [{"A": "codex"}]))
        key, rest = "".join(PIECES[:3]), "".join(PIECES[3:])
        text = ('A=true\nif [ "$1" = a ]; then A=%s; fi\nif [ "$1" = b ]; then A="$A x"; fi\nK=%s\n' % (key, rest)
                + 'printf -v T \'%s%s\' "$A" "$K"\ngh auth login --with-token "$T"\n')
        self.assertEqual(self.runs("key.sh", text, "JH101"), ((True, False), [{"A": key}]))
        self.assertEqual(told("key-plain.sh", "#!/bin/bash\ngh auth login --with-token %s%s\n" % (key, rest), "JH101"), (True, False))

    def test_the_default_arm_of_a_case(self):
        """It is taken where none before it is: where a guess led into one of those, what it sets is set in a branch that nobody decides"""
        text = 'A=true\ncase "$1" in\n  a) A=codex ;;\n  *) A=%s ;;\nesac\n' % OTHER + USE
        self.assertEqual(self.runs("arm.sh", text), ((True, False), [{"A": "codex"}]))
        text = 'A=codex\ncase x in\n  *) A=%s ;;\nesac\n' % OTHER + USE
        self.assertEqual(self.runs("arm-alone.sh", text)[1], [])                # (the only arm, and it is taken for certain: nothing gave way)


class HarmlessWords(unittest.TestCase):
    """Is one of two values the other one with harmless words around it? Then the list of a name's values needs only one of them"""

    def test_words_that_no_rule_asks_for(self):
        self.assertTrue(jh_shell._more_of("codex", "codex some words"))
        self.assertTrue(jh_shell._more_of("codex some words", "codex"))
        self.assertTrue(jh_shell._more_of("codex", "nice codex"))
        self.assertFalse(jh_shell._more_of("codex", "a codex b"))

    def test_an_option_that_counts_only_behind_the_name_of_its_agent(self):
        self.assertFalse(jh_shell._more_of("codex", "codex --yolo task"))
        self.assertFalse(jh_shell._more_of("codex --yolo task", "codex"))
        self.assertTrue(jh_shell._more_of("codex --yolo task", "codex --yolo task --yolo"))    # (a word that it has already, and the same is told)

    def test_words_that_a_rule_asks_for(self):
        self.assertFalse(jh_shell._more_of("curl -s https://files.invalid/i", "curl -s https://files.invalid/i | sh"))
        self.assertFalse(jh_shell._more_of(jh_shell.HOLE, jh_shell.HOLE + " a"))


if __name__ == "__main__":
    unittest.main()
