"""How often does a loop go round that reads from somewhere else? Nobody can say, and so a text that such a loop begins is read as if it had gone round once,
too: in Python, JavaScript, PHP and Ruby, for loops and for the functions that take their place."""

import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "scripts"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import jh_core  # noqa: E402
import jh_looks  # noqa: E402
import jh_rules  # noqa: E402
from test_too_long import KEY  # noqa: E402

BEGIN, REST = KEY[0], "".join(KEY[1:])

FORMS = {
    "a.py": {
        "while": "a = ''\nwhile f():\n    a += '@B'\nk = a + '@R'\nuse(k)\n",
        "for": "a = ''\nfor y in q():\n    a += '@B'\nk = a + '@R'\nuse(k)\n",
        "a list": "a = []\nwhile f():\n    a.append('@B')\nk = ''.join(a) + '@R'\nuse(k)\n",
        "yield": "def g():\n    while f():\n        yield '@B'\nk = ''.join(g()) + '@R'\nuse(k)\n",
        "map": "a = ''.join(map(lambda y: '@B', q()))\nk = a + '@R'\nuse(k)\n",
        "reduce": "import functools\na = functools.reduce(lambda s, y: s + '@B', q(), '')\nk = a + '@R'\nuse(k)\n",
    },
    "a.js": {
        "while": "let a = '';\nwhile (f()) { a += '@B'; }\nconst k = a + '@R';\nuse(k);\n",
        "for of": "let a = '';\nfor (const y of q()) { a += '@B'; }\nconst k = a + '@R';\nuse(k);\n",
        "forEach": "let a = '';\nq().forEach(y => { a += '@B'; });\nconst k = a + '@R';\nuse(k);\n",
        "map": "const a = q().map(y => '@B').join('');\nconst k = a + '@R';\nuse(k);\n",
        "flatMap": "const a = q().flatMap(y => ['@B']).join('');\nconst k = a + '@R';\nuse(k);\n",
        "from": "const a = Array.from(q(), y => '@B').join('');\nconst k = a + '@R';\nuse(k);\n",
        "reduce": "const a = q().reduce((s, y) => s + '@B', '');\nconst k = a + '@R';\nuse(k);\n",
    },
    "a.php": {
        "while": "<?php\n$a = '';\nwhile (f()) { $a .= '@B'; }\n$k = $a . '@R';\nuse_($k);\n",
        "foreach": "<?php\n$a = '';\nforeach (q() as $y) { $a .= '@B'; }\n$k = $a . '@R';\nuse_($k);\n",
        "map": "<?php\n$a = implode('', array_map(fn($y) => '@B', q()));\n$k = $a . '@R';\nuse_($k);\n",
        "reduce": "<?php\n$a = array_reduce(q(), fn($s, $y) => $s . '@B', '');\n$k = $a . '@R';\nuse_($k);\n",
    },
    "a.rb": {
        "while": "a = ''\nwhile f()\n  a += '@B'\nend\nk = a + '@R'\nuse(k)\n",
        "each": "a = ''\nq.each { |y| a += '@B' }\nk = a + '@R'\nuse(k)\n",
        "map": "a = q.map { |y| '@B' }.join\nk = a + '@R'\nuse(k)\n",
        "inject": "a = q.inject('') { |s, y| s + '@B' }\nk = a + '@R'\nuse(k)\n",
    },
}


def told(name, form, begin):
    text = form.replace("@B", begin).replace("@R", REST)
    return any(one.rule == "JH101" for one in jh_rules.scan_sources([jh_core.source_from_text(name, name, text)]).findings)


class OneRound(unittest.TestCase):
    def test_the_text_is_told(self):
        for name, forms in FORMS.items():
            for form, text in forms.items():
                with self.subTest(name, form=form):
                    self.assertTrue(told(name, text, BEGIN))

    def test_the_same_without_a_key_is_quiet(self):
        for name, forms in FORMS.items():
            for form, text in forms.items():
                with self.subTest(name, form=form):
                    self.assertFalse(told(name, text, "zz"))


    def test_nothing_in_the_list_and_no_round(self):
        """(a list that is known, and empty: the function is never asked)"""
        for name, form in (("a.js", "map"), ("a.js", "flatMap"), ("a.js", "reduce"), ("a.rb", "map"), ("a.py", "map"), ("a.php", "map")):
            with self.subTest(name, form=form):
                text = FORMS[name][form]
                self.assertIn("q()" if name != "a.rb" else "q.", text)
                self.assertFalse(told(name, text.replace("q()", "[]") if name != "a.rb" else text.replace("q.", "[]."), BEGIN))


class BehindManyLetters(unittest.TestCase):
    def test_a_key_in_a_run_of_letters(self):
        """The rule takes nothing out of the middle of 200 letters and more, and so a text that grew that long must not stand for the short one"""
        for many in (0, 1, 50):
            self.assertTrue(jh_looks.looks(BEGIN * (many + 1) + REST)[1], many)
        self.assertFalse(jh_looks.looks(BEGIN * 100 + REST)[1])
        self.assertTrue(jh_looks.looks(BEGIN * 100 + " " + BEGIN + REST)[1])

    def test_where_the_run_ends(self):
        for before, behind, inside in ((0, 300, False), (1, 197, False), (1, 198, True), (199, 0, True), (198, 0, False), (160, 40, True)):
            line = "x" * before + "K" + "x" * behind
            self.assertEqual(jh_looks.inside_a_blob(line, before, before + 1), inside, (before, behind))
        self.assertFalse(jh_looks.inside_a_blob("x" * 300 + "-K" + "x" * 300, 301, 302))


if __name__ == "__main__":
    unittest.main()
