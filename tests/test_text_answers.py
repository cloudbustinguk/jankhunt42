"""What sed, grep, tr, cut, awk, sort and the other programs for texts print, against what the real ones printed for the same arguments and the same input.

tests/text_answers.txt has one question a line, made at random from harmless words: a sign, the program with its arguments, the text on its input, what it
printed, and for grep whether it found something (it ends with 0 then, and else with 1). = is there where the reader has to say the very same. ? is there where it may say that it does not know,
but nothing else than what was printed.

tests/unknown_answers.txt asks what awk, sed, jq, xargs and date put there by themselves, where nobody knows what they read. The text they were given stands
there for the test alone. = is there where what the reader says is what was printed, with a mark for all that came out of the text. ~ is there where each word
of the program that was printed (kw...q) is in it. With ? it may say, too, that something is hidden in there.

GNU sed 4.9 and grep 3.12, uutils coreutils 0.10, mawk, jq; no program is started here."""
import collections
import json
import re
import unittest
from pathlib import Path

import _util  # noqa: F401  (puts the scripts on the path)
import jh_filters
from _judges import with_its_programs

ANSWERS = Path(__file__).resolve().parent / "text_answers.txt"
UNKNOWN = ANSWERS.with_name("unknown_answers.txt")


class Answers(unittest.TestCase):
    def test_every_question(self):
        asked = collections.Counter()
        for line in ANSWERS.read_text(encoding="utf-8").splitlines():
            sign, argv, given, printed, *found = json.loads(line)
            with self.subTest(argv=argv, given=given):
                said = with_its_programs("bash", lambda: jh_filters.prints(list(argv), given))
                if sign == "=" or said.text is not None:
                    self.assertEqual(re.sub("[\U0010ee80-\U0010eeff]", "\ufffd", said.text), printed)       # (a byte that is no letter)
                    if found and argv[0] == "grep":
                        self.assertEqual(said.status, int(not found[0]))
            asked[argv[0], sign] += 1
        self.assertGreater(asked["sed", "="], 700)
        self.assertGreater(asked["grep", "="], 300)
        self.assertGreater(len(asked), 25)

    def test_a_text_that_nobody_knows(self):
        asked = collections.Counter()
        for line in UNKNOWN.read_text(encoding="utf-8").splitlines():
            sign, argv, given, printed = json.loads(line)
            with self.subTest(argv=argv, given=given):
                rows = [jh_filters.by_itself(argv[0], argv[1:], finds) for finds in (True, False)]
                asked[argv[0], sign] += 1
                if any(jh_filters.HIDDEN in one for one in rows):
                    self.assertEqual(sign, "?")
                    continue
                self.assertLessEqual(set(re.findall("kw[a-j]+q", printed.lower())), set(re.findall("kw[a-j]+q", " ".join(rows).lower())))
                if sign == "=":
                    self.assertTrue(any(re.fullmatch(re.escape(one).replace("\0", "(?s:.*)"), printed) for one in rows), rows)
        self.assertGreater(asked["awk", "="] + asked["sed", "="] + asked["jq", "="], 300)


if __name__ == "__main__":
    unittest.main()
