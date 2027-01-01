"""jh_needs says which words a pattern needs, so that a scan asks a pattern only where one of them stands. It may never be wrong: a pattern that is not asked
finds nothing. So here are texts made to fit each pattern of the rules, small patterns with the words they need, and the project's own examples, scanned with it
and without it."""
import ast
import glob
import os
import random
import re
import unittest
from unittest import mock

import _util  # noqa: F401
import jh_checks
import jh_core
import jh_looks
import jh_needs
import jh_rules

TESTS = os.path.dirname(os.path.abspath(__file__))
SOME = {"CATEGORY_DIGIT": "059", "CATEGORY_SPACE": " \t", "CATEGORY_WORD": "azAZ0_\u00e9", "CATEGORY_NOT_DIGIT": "a -", "CATEGORY_NOT_SPACE": "a0-", "CATEGORY_NOT_WORD": " -(",
        "NOT": "azAZ019 _-\"'.,;:=()[]{}<>/\\$%&@!?#"}
OTHERS = {"i": "\u0130\u0131", "s": "\u017f", "k": "\u212a"}            # what (?i)i finds besides i and I


class Maker:
    """Texts that a pattern is likely to find something in, made from the pattern"""

    def __init__(self, seed):
        self.any = random.Random(seed)

    def letter(self, one, flags):
        return self.any.choice([one, one.lower()[:1], one.upper()[:1], *OTHERS.get(one.lower(), "")]) if flags & re.I else one

    def one_of(self, ways, flags):
        if str(ways[0][0]) == "NEGATE":
            fits = [one for one in SOME["NOT"] if not any(
                str(kind) == "LITERAL" and ord(one) == what or str(kind) == "RANGE" and what[0] <= ord(one) <= what[1] or
                str(kind) == "CATEGORY" and re.match({"CATEGORY_DIGIT": r"\d", "CATEGORY_SPACE": r"\s", "CATEGORY_WORD": r"\w"}.get(str(what), "(?!)"), one) for kind, what in ways[1:])]
            return self.any.choice(fits or ["\u00e9"])
        kind, what = self.any.choice(ways)
        return self.any.choice(SOME[str(what)]) if str(kind) == "CATEGORY" else \
            self.letter(chr(what if str(kind) == "LITERAL" else self.any.randint(what[0], min(what[1], what[0] + 99))), flags)

    def text(self, parts, flags):
        out = []
        for sign, what in parts:
            sign = str(sign)
            if sign == "LITERAL":
                out.append(self.letter(chr(what), flags))
            elif sign in ("ANY", "NOT_LITERAL"):
                out.append(self.any.choice([one for one in "ab1 _-\"" if sign == "ANY" or ord(one) != what]))
            elif sign == "IN":
                out.append(self.one_of(what, flags))
            elif sign == "BRANCH":
                out.append(self.text(self.any.choice(what[1]), flags))
            elif sign == "SUBPATTERN":
                out.append(self.text(what[3], (flags | what[1]) & ~what[2]))
            elif sign == "ATOMIC_GROUP":
                out.append(self.text(what, flags))
            elif sign.endswith("_REPEAT"):
                low, high, inner = what
                out += [self.text(inner, flags) for _ in range(min(int(high), low + self.any.choice((0, 0, 1, 2)), 60))]
            elif sign == "ASSERT" and what[0] == 1 and self.any.random() < .5:
                out.append(self.text(what[1], flags))
        return "".join(out)


def patterns():
    """Those of all rules, and of the checks that ask first"""
    jh_rules._compile_rules()
    found = {pattern for some in jh_rules._COMPILED.values() for pattern in some}
    found.update(re.compile(one) for table in (jh_checks._DESERIALIZERS, jh_checks._DEBUG_HOOKS) for some in table.values() for one in some)
    return sorted(found, key=lambda one: (one.pattern, one.flags))


@unittest.skipIf(jh_needs._reader is None, "this Python does not show how it reads a pattern: every pattern is asked")
class WhatAPatternNeeds(unittest.TestCase):
    def test_what_is_made_for_a_pattern_has_a_word_of_it(self):
        met, known = 0, 0
        every = patterns()
        for pattern in every:
            make, parts, here = Maker(pattern.pattern), jh_needs._reader.parse(pattern.pattern, pattern.flags), 0
            for _ in range(25):
                for line in (make.any.choice(("", " ", "x = ")) + make.text(parts, pattern.flags)).split("\n"):
                    if len(line) < 2000 and pattern.search(line):
                        here += 1
                        self.assertTrue(jh_needs.Held(["", line]).may(pattern), (pattern.pattern[:200], line[:200], sorted(jh_needs.needs(pattern) or ())[:9]))
            met += here > 0
            known += jh_needs.needs(pattern) is not None
        self.assertGreater(len(every), 190)
        self.assertGreater(met, len(every) * 9 // 10)               # (a maker that makes nothing that fits shows nothing)
        self.assertGreater(known, len(every) * 9 // 10)             # (one that knows no words saves nothing)

    WORDS = (
        (r"(?i)\bverify\s*=\s*False", {"verify"}), (r"\bmd5\s*\(", {"md5"}), (r"ab|cd", {"ab", "cd"}), (r"(?:ab|cd)ef", {"abef", "cdef"}), (r"abc?d", {"abd", "abcd"}),
        (r"(ab)?cd", {"cd", "abcd"}), (r"[ab]c", {"ac", "bc"}), (r"a{2}b", {"a"}), (r"(?:ab)+", {"ab"}), (r"(?i:AB)c", {"abc"}), (r"a(?=bc)", {"a"}), (r"(?<!x)ab", {"ab"}),
        (r"ab|\w", None), (r"a*", None), (r"\w+", None), (r"(?:ab|c*)", None), (r"[^a]", None), (r"\u00e9", None), (r"x\u00e9abc", {"abc"}), (r"(?:ab){0,1}", None),
        (r"ab.*cdef", {"cdef"}), (r"(?:a|bc)\d(?:xyz|uvw)", {"xyz", "uvw"}), (r"", None), (r"^$", None), (r"(ab)\1", {"ab"}))

    def test_the_words_of_small_patterns(self):
        for pattern, words in self.WORDS:
            some = jh_needs.needs(re.compile(pattern))
            self.assertEqual(None if some is None or "" in some else set(some), words, pattern)

    def test_letters_that_are_others_when_written_small(self):
        for line, pattern in (("\u0130NSECURE", "(?i)insecure"), ("\u0131nsecure", "(?i)insecure"), ("\u017fecret", "(?i)secret"), ("TO\u212aEN", "(?i)token"), ("SECRET", "(?i)secret"),
                              ("\u00c9 secret", "secret"), ("\u00df TOKEN", "(?i)token")):
            self.assertTrue(re.search(pattern, line), line)
            self.assertTrue(jh_needs.Held([line]).may(re.compile(pattern)), line)
        self.assertFalse(jh_needs.Held(["\u00c9 other"]).may(re.compile("(?i)secret")))

    def test_a_long_text_is_asked_the_same(self):
        """In a long text the words are looked for first: with the same answer as that of the pattern"""
        met = missed = 0
        for pattern in (*patterns()[::5], jh_looks._KEY_RE, jh_looks._TELLING_RE, jh_looks._LOADS_RE, jh_looks._MAY_LET_RE):
            make, parts = Maker("long" + pattern.pattern), jh_needs._reader.parse(pattern.pattern, pattern.flags)
            for number in range(12):
                around = " ".join(make.any.choice(("a", "row", "of", "the", "\u00c9t\u00e9", "table", "\u212a" if number % 4 == 0 else "is", "\n")) for _ in range(60))
                for text in (around + " " + make.text(parts, pattern.flags) + " " + around, around):
                    found = pattern.search(text) is not None
                    self.assertEqual(jh_needs.finds(pattern, text), found, (pattern.pattern[:200], text[:400]))
                    met, missed = met + found, missed + (not found)
        self.assertGreater(met, 300)
        self.assertGreater(missed, 300)

    def test_a_long_text_without_the_words_is_not_searched(self):
        class Never:
            def search(self, text):
                raise AssertionError("it is searched")
        one = Never()
        with mock.patch.dict(jh_needs._LOOKED_FOR, {one: ("secret",)}):
            self.assertFalse(jh_needs.finds(one, "the value of a row " * 40))
            for text in ("the value of a row " * 40 + "SECRET", "the value of a \u017fecret " * 40, "short"):
                with self.assertRaises(AssertionError):
                    jh_needs.finds(one, text)

    def test_the_lines_that_were_asked_for_last(self):
        one, other = ["md5(x)"], ["sha(x)"]
        pattern = re.compile("md5")
        for lines, here in ((one, True), (other, False), (list(other), False), (one, True), (list(one), True)):
            self.assertEqual(jh_needs.held(lines).may(pattern), here)
        self.assertIs(jh_needs.held(one), jh_needs.held(one))
        self.assertLessEqual(len(jh_needs._LAST), 4)
        self.assertEqual(jh_needs.held(one).those([pattern, re.compile("sha"), re.compile(r"\w")]), [pattern, re.compile(r"\w")])


class WithAndWithout(unittest.TestCase):
    """The same is told of a file when every pattern is asked"""
    # what a check looks for besides the patterns of its rule
    BESIDES = (("a.py", "import torch\nm = torch.load(p, weights_only=False)\n", "JH106"), ("a.js", "function makeToken() { const a = 1; return Math.random().toString(36) }\n", "JH112"),
               ("a.js", "import { exec as run } from 'child_process'\nrun('ls ' + x)\n", "JH103"), ("a.py", "import hashlib\nh = hashlib.md5(x, usedforsecurity=False)\n", "JH107"),
               ("a.py", "import xml.etree.ElementTree as ET\nt = ET.parse(sys.argv[1])\n", "JH118"), ("a.py", 'key = "AKIA" + "Q7RZ4M2K" + "X9TB5W3N"\n', "JH101"))

    def told(self, name, text):
        source = jh_core.source_from_text(name, name, text)
        return [] if source is None else [(f.rule, f.line, f.column, f.severity, f.confidence, f.message) for f in jh_rules.scan_sources([source]).findings]

    def test_the_examples_of_the_tests(self):
        texts = set()
        for path in glob.glob(os.path.join(TESTS, "test_[a-r]*.py")):
            with open(path, encoding="utf-8") as f:
                texts.update(node.value for node in ast.walk(ast.parse(f.read())) if isinstance(node, ast.Constant) and isinstance(node.value, str) and 12 <= len(node.value) <= 2000)
        rows = [(name, text) for at, text in enumerate(sorted(texts)) if at % 23 == 5 for name in ("a.py", "a.js", "a.php", "a.rb", "a.cs", "a.java", "a.sh", "a.json", "b.yml", "Dockerfile")]
        told = 0
        for name, text in rows + [row[:2] for row in self.BESIDES]:
            here = self.told(name, text)
            with mock.patch.object(jh_needs.Held, "may", lambda self, pattern: True):
                self.assertEqual(here, self.told(name, text), (name, text))
            told += len(here)
        self.assertGreater(len(rows), 2000)
        self.assertGreater(told, 60)

    def test_what_a_check_looks_for_besides_the_patterns(self):
        for name, text, rule in self.BESIDES:
            self.assertIn(rule, [row[0] for row in self.told(name, text)], text)


if __name__ == "__main__":
    unittest.main()
