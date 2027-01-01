"""${{ ... }} of a workflow, worked out by the reader as GitHub describes it: https://docs.github.com/actions/reference/workflows-and-actions/expressions
Every value that an expression can have is among the answers. HOLE: nobody knows it. HIDDEN: there is more than the reader follows"""
import unittest

import _util  # noqa: F401  (puts the scripts on the path)
from jh_filters import HIDDEN, HOLE
from jh_refs import MOST_GIVEN, Expression
from test_not_followed import AGENT, found_in

HELD = {"A": ["x"], "B": ["x", "y"], "E": [""], "MANY": [str(i) for i in range(MOST_GIVEN)], "J": ['{"k": ["m", "n"]}']}


def texts(said):
    return Expression(said, HELD.get).texts()


class Expressions(unittest.TestCase):
    def check(self, *rows):
        for said, *out in rows:
            with self.subTest(said[:100]):
                self.assertEqual(texts(said), out)

    def test_values(self):
        self.check(("'a'", "a"), ("''", ""), ("'it''s'", "it's"), ("' a '", " a "), ("1", "1"), ("1.0", "1"), ("1.5", "1.5"), ("-2", "-2"), ("+3", "3"), ("0x1F", "31"), ("2e2", "200"),
                   ("true", "true"), ("False", "false"), ("null", ""), ("('a')", "a"), ("(('a'))", "a"))

    def test_names(self):
        self.check(("env.A", "x", HOLE), ("env['A']", "x", HOLE), ("env.B", "x", "y", HOLE), ("env.NOBODY", HOLE), ("github.event.inputs.A", "x", HOLE), ("env[env.A]", HOLE),
                   ("matrix.a.b.B", "x", "y", HOLE), ("env['A', 'B']", HOLE), ("A", HOLE), ("secrets.A", HOLE), ("Secrets.A", HOLE), ("runner.A", HOLE))

    def test_one_or_the_other(self):
        self.check(("'a' || 'b'", "a"), ("'' || 'b'", "b"), ("0 || 'b'", "b"), ("1 || 'b'", "1"), ("false || 'b'", "b"), ("null || 'b'", "b"), ("'0' || 'b'", "0"),
                   ("'a' && 'b'", "b"), ("'' && 'b'", ""), ("0 && 'b'", "0"), ("true && 'b'", "b"), ("'' || null || 'c'", "c"), ("'a' && '' || 'c'", "c"),
                   ("env.NOBODY && 'a' || 'b'", "a", "b"), ("env.A || 'b'", "x", HOLE, "b"), ("env.E || 'b'", HOLE, "b"), ("'a' && ('' || 'c')", "c"))

    def test_a_question(self):
        """Both answers are possible"""
        for asked in ("github.ref == 'a'", "1 < 2", "env.A != 'x'", "2 >= 1", "1 <= 2", "2 > 1", "!env.A", "!'a'", "contains('a', 'b')", "startsWith(env.A, 'a')", "success()", "!(1 == 2)"):
            with self.subTest(asked):
                self.assertEqual(texts(asked + " && 'b' || 'c'"), ["b", "c"])
                self.assertEqual(texts("(%s) && 'b' || 'c'" % asked), ["b", "c"])

    def test_functions(self):
        self.check(("format('{0}-{1}', 'a', 'b')", "a-b"), ("format('{1}{0}{1}', 'a', 'b')", "bab"), ("format('{{0}}{0}', 'a')", "{0}a"), ("format('{0}', 1)", "1"), ("format('{0}', true)", "true"),
                   ("format('{2}', 'a')", HOLE), ("FORMAT('a{0}', env.B)", "ax", "ay", "a" + HOLE), ("format(env.NOBODY, 'a')", HOLE), ("format('{0}', null)", ""),
                   ("join(fromJSON('[\"a\", \"b\"]'), '-')", "a-b"), ("join(fromJSON('[\"a\", 2, true]'))", "a,2,true"), ("join('a', '-')", "a"), ("join(env.NOBODY, '-')", HOLE),
                   ("fromJSON('[\"a\", \"b\"]')[1]", "b"), ("fromJSON('[\"a\"]')[1]", HOLE), ("fromJSON('{\"a\": {\"b\": \"c\"}}').a.b", "c"), ("fromJSON('{\"a\": [7]}')['a'][0]", "7"),
                   ("fromJSON('{\"a\": 1}').b", HOLE), ("fromJSON(env.J).k[1]", "n", HOLE), ("fromJSON('[1]')", "Array"), ("fromJSON('{}')", "Object"), ("fromJSON('[')", HOLE),
                   ("fromJSON(env.NOBODY)", HOLE), ("fromJSON('true') && 'a'", "a"), ("fromJSON('\"a\"')", "a"), ("toJSON('a\"b')", '"a\\"b"'), ("toJSON('\u00e9')", '"\u00e9"'), ("toJSON(2)", "2"),
                   ("toJSON(2.5)", "2.5"), ("toJSON(null)", "null"), ("toJSON(fromJSON('{\"a\": [1]}'))", '{\n  "a": [\n    1\n  ]\n}'), ("toJSON(env.NOBODY)", HOLE), ("join(toJSON('a'))", '"a"'),
                   ("case(env.A, 'x', env.NOBODY, 'y', 'z')", "x", "y", "z"), ("hashFiles('a')", HOLE), ("format()", HOLE), ("join()", HOLE), ("fromJSON()", HOLE), ("toJSON()", HOLE))

    def test_what_is_no_expression(self):
        for said in ("", "  ", "'a' 'b'", "(", "('a'", "'a')", "format('a'", "format('a' 'b')", "'a' ||", "|| 'a'", "'a", "a..b", "env[", "env['A'", "$", "fromJSON('[1]')[0", "fromJSON('{}').", ",", "()"):
            with self.subTest(said):
                self.assertEqual(texts(said), [HOLE])

    def test_more_than_is_followed(self):
        """A mark stands for the rest, and never nothing"""
        self.assertEqual(texts("env.MANY"), HELD["MANY"] + [HOLE])
        said = texts("format('{0}{1}', env.MANY, env.B)")
        self.assertEqual((len(said), said[-1]), (MOST_GIVEN + 2, HIDDEN))
        self.assertEqual(texts("'' || " * 700 + "'b'"), [HIDDEN])
        self.assertEqual(texts("'' || " * 400 + "'b'"), ["b"])
        self.assertEqual(texts("(" * 10 + "'a'" + ")" * 10), ["a"])
        self.assertIn(texts("(" * 300 + "'a'" + ")" * 300), ([HOLE], [HIDDEN]))
        self.assertEqual(texts("format('{0}{0}', '%s')" % ("a" * 60_000)), [HIDDEN])

    def test_in_a_workflow(self):
        """Whichever of the values it is: the command is told of"""
        one = "format('{0}{1}', '%s', '%s')" % (AGENT[:3], AGENT[3:])
        for said in (one, "contains(github.ref, 'a') && %s || 'a'", "contains(github.ref, 'a') && 'a' || %s", "env.NOBODY && 'a' || %s", "github.ref == 'a' && 'a' || %s", "env.NOBODY || %s",
                     "'' || %s", "(success() && 'a') || %s", "!env.NOBODY && %s", "case(env.NOBODY, 'a', %s)", "fromJSON(format('[\"a\", {0}]', toJSON(%s)))[1]", "env.NOBODY && ('' || %s) || 'a'"):
            with self.subTest(said):
                said = said % one if "%s" in said else said
                self.assertEqual(found_in("a.yml", "on: push\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: ${{ %s }}\n" % said), ["JH702"])
                self.assertEqual(found_in("a.yml", "on: push\njobs:\n  a:\n    runs-on: x\n    env:\n      C: ${{ %s }}\n    steps:\n      - run: |\n          cd a\n          $C\n" % said), ["JH702"])
        for said in ("'a' || %s", "'' && %s", "false && %s || 'a'"):                                 # (never this one)
            with self.subTest(said):
                self.assertEqual(found_in("a.yml", "on: push\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: ${{ %s }}\n" % (said % one)), [])


if __name__ == "__main__":
    unittest.main()
