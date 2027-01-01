"""The value sweep asked by itself, without the run through the program, for what the languages themselves answered.

Both readings look for the same things, and so a fault in one of them is hidden by the other. Here only the sweep is asked:
what a program gives to T must be among what the sweep holds at that place, or be a thing of which it says itself that it does
not know all of it. Some are neither (a reference that stands in a list, arguments given by name, an object with a __get of its
own): only the run knows those. How many they are is written down here, and so is how many texts the sweep knows exactly.
Neither may get worse. (When the sweep has learned something, write the better numbers down.)"""
import ast
import collections
import json
import unittest
from pathlib import Path

import _util  # noqa: F401
import jh_jsparse
import jh_values
import jh_words

ANSWERS = Path(__file__).with_name("program_answers.txt")
# language: (texts that it knows at least, texts that it may have wrong)
FLOOR = {"python": (585, 9), "js": (546, 12), "php": (392, 29), "ruby": (623, 22)}
WANTED = {"python": "\neval(q)\n", "js": "\neval(q);\n", "php": "\nunserialize($q);\n", "ruby": "\neval(q)\n"}


def calls_of(lang, sweep):
    """The arguments of each call of T"""
    if lang == "python":
        for node in ast.walk(sweep.tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "T":
                yield node.args
        return
    for node in jh_jsparse.walk(sweep.tree):
        if node.kind == "CallExpression" and getattr(node.callee, "name", "") == ("t" if lang == "php" else "T") or node.kind == "Send" and node.name == "T":
            yield node.arguments


def text_of(lang, shown):
    if lang == "python":
        return ast.literal_eval(shown) if shown[:1] in ("'", '"') else None
    if lang == "js":
        return json.loads(shown) if shown[:1] == '"' else None
    return shown[1:-1] if shown[:1] == "'" else None


def is_open(atom):
    return jh_values.is_hidden(atom) or atom[0] == "s" and atom[1] is None or atom[0] in "eo"          # (a name of a table; what a thing says of itself)


def held_by(lang, text):
    """(number of arguments, place) -> what the sweep holds there, one for each call of T; None where it does not know all of it"""
    out = collections.defaultdict(list)
    real = jh_values._swept

    def swept(sweep, most):
        whole, s = real(sweep, most), sweep.s
        unknown = s.unknown()
        out.clear()                                                 # (the last reading is the one that counts)
        for args in calls_of(lang, sweep):
            for i, at in enumerate(sweep.of.get(arg) for arg in args):
                held = set(s.held[at]) if at is not None else set()
                out[len(args), i].append((held, not held or at in unknown or any(map(is_open, held))))
        return whole
    jh_values._swept = jh_words._swept = swept
    try:
        text += WANTED[lang]
        if lang == "python":
            jh_values.in_python(text)
        elif lang == "js":
            jh_values.in_script(text, False)
        else:
            jh_words.in_words(text if text.lstrip().startswith("<?") or lang == "ruby" else "<?php " + text, lang)
    finally:
        jh_values._swept = jh_words._swept = real
    return out


def compared(lang, text, told):
    """How many texts it holds, how many it leaves open, and those that it has wrong"""
    held, exact, left, wrong = held_by(lang, text), 0, 0, []
    for call in told:
        for i, shown in enumerate(call):
            want = text_of(lang, shown) if shown is not None else None
            here = held.get((len(call), i))
            if want is None or not here:
                continue
            if any(("s", want) in one or any(a[0] == "n" and str(a[1]) == want for a in one) for one, _ in here):
                exact += 1
            elif any(open_ for _, open_ in here):
                left += 1
            else:
                wrong.append(want)
    return exact, left, wrong


class SweepAnswers(unittest.TestCase):
    def test_what_it_knows_by_itself(self):
        exact, wrong = collections.Counter(), collections.Counter()
        for line in ANSWERS.read_text(encoding="utf-8").splitlines():
            lang, text, told = json.loads(line)
            known, _, lost = compared(lang, text, told)
            exact[lang] += known
            wrong[lang] += len(lost)
        for lang, (least, most) in FLOOR.items():
            with self.subTest(lang=lang):
                self.assertGreaterEqual(exact[lang], least)
                self.assertLessEqual(wrong[lang], most)

    def test_the_small_things(self):
        """Each of these it once had wrong"""
        for lang, text, want in (
                ("js", "T('ab'[-1] || 'yes');", "yes"), ("js", "T(Object.keys({b: 1, b: 2}).join());", "b"), ("js", "const [f] = ['e'].flatMap(x => [x + 'f', 1]); T(f);", "ef"),
                ("js", "T([['a', 'b'], ['c']].flat().join(''));", "abc"), ("js", "T([] || 'no');", None), ("php", "$n = 'ab'; $n[4] = 'c'; T($n);", "ab  c"),
                ("php", "$n = 'abc'; $n[-1] = 'd'; T($n);", "abd"), ("php", "T('0' ?: 'yes');", "yes"), ("php", "T([] ?: 'yes');", "yes"),
                ("php", "$l = ['a', 'b', 'c']; array_splice($l, 1, 1, 'yes'); T($l[1]);", "yes"), ("ruby", "a, = 'yes'\nT(a)", "yes"),
                ("ruby", "v = ['yes', '']\nwhile (n = v.pop)\n  T(n)\nend", "yes"), ("ruby", "T({b: 1, b: 2}.keys.join)", "b"), ("python", "T([] or 'yes')", "yes"),
                ("python", "T({} or 'yes')", "yes"), ("python", "T('ab'[-1])", "b")):
            with self.subTest(lang=lang, text=text):
                held = [atoms for atoms, _ in held_by(lang, text)[1, 0]]
                self.assertTrue(held)
                self.assertEqual(want is not None and any(("s", want) in atoms for atoms in held), want is not None)
                if want is None:
                    self.assertFalse(any(("s", "no") in atoms for atoms in held))

    def test_what_a_library_does(self):
        """What a class or a function of the library does with what it is given: (language, program, what T must hold, what it may not)"""
        for lang, text, want, never in (
                ("python", "def g():\n    yield 1\n    return 'yes'\ndef h():\n    r = yield from g()\n    T(r)\nlist(h())\n", "yes", None),
                ("js", "function* g() { yield 1; return 'yes'; } function* h() { const r = yield* g(); T(r); } [...h()];", "yes", None),
                ("js", "function f(a) { a = 'yes'; T(arguments[0]); } f('no');", "yes", None),
                ("python", "def g():\n    yield 'yes'\n    return 'no'\nT(next(g()))\n", "yes", "no"),
                ("python", "def g():\n    yield 'ye'\n    yield 's'\nT(''.join(g()))\n", "yes", None),
                ("python", "def g():\n    yield\n    return 'yes'\ndef h():\n    T((yield from g()))\n", "yes", None),
                ("js", "function* g() { yield 'yes'; return 'no'; } for (const x of g()) T(x);", "yes", "no"),
                ("js", "function* g() { yield 'ye'; yield 's'; return 'no'; } const [a, b] = g(); T(a + b);", "yes", "no"),
                ("js", "function* g() { return 'yes'; } T(g().next().value);", "yes", None),
                ("js", "function* g() { yield; return 'yes'; } function* h() { T(yield* g()); }", "yes", None),
                ("ruby", "T('%{a}%<b>2s' % {a: 'y', b: 'es'}, 1)\nT('%{a}%<b>02x' % {a: 'y', b: 14})\n", "y0e", None),
                ("ruby", "'ye'.each_char { |c| T(c) }\n", "e", "ye"), ("ruby", "[['no']].each { |x, y = 'yes'| T(y) }\n", "yes", None),
                ("ruby", "x = 'yes'.each_char { |c| 1 }\nT(x)\n", "yes", None), ("ruby", "[['a', 'yes']].each { |x, y = 'no'| T(y) }\n", "yes", "no"),
                ("ruby", "module M\n  def m\n    'yes'\n  end\nend\nclass C\n  include M\nend\nT(C.new.m)\n", "yes", None),
                ("ruby", "module M\n  def m\n    'yes'\n  end\nend\nclass C\n  extend M\nend\nT(C.m)\n", "yes", None),
                ("js", "T([1, 2].fill('yes').join(''));", "yesyes", None), ("js", "const a = ['no', 'no']; a.fill('yes', 1); T(a.join(''));", "noyes", None),
                ("js", "T(['ye'] + ['s']);", "yes", None), ("js", "T(`${['y', ['e', 's']]}`);", "y,e,s", None),
                ("python", "import functools\n@functools.singledispatch\ndef f(x):\n    return 'no'\n@f.register(int)\ndef g(x):\n    return 'yes'\nT(f(1))\n", "yes", None),
                ("python", "import functools\n@functools.singledispatch\ndef f(x):\n    return 'no'\n@f.register\ndef g(x: int):\n    return 'yes'\nT(f(1))\n", "yes", None),
                ("python", "import dataclasses\n@dataclasses.dataclass\nclass A:\n    x: str\nT(dataclasses.replace(A('no'), x='yes').x)\n", "yes", None),
                ("python", "x = 'no'\ndef f():\n    x = 'yes'\n    def g():\n        global x\n        x = x + 'j'\n    g()\n    return x\nT(f())\n", "yes", "yesj"),
                ("python", "import dataclasses, typing\n@dataclasses.dataclass\nclass A:\n    a: str\n    b: typing.ClassVar[str] = 'no'\n    c: str = dataclasses.field(init=False, default='no')\n    d: str = 'no'\nT(A('no', 'yes').d)\n", "yes", None),
                ("python", "class A:\n    def __init__(self):\n        object.__setattr__(self, 'a', 'yes')\nT(A().a)\n", "yes", None),
                ("php", "trait A { function m() { return 'yes'; } } class C { use A; } T((new C)->m());", "yes", None),
                ("php", "trait A { function m() { return 'yes'; } } class C { use A { m as n; } } T((new C)->n());", "yes", None),
                ("js", "T([...new Set(['a', 'a', 'b'])].join(''));", "ab", "aab"),
                ("js", "T(Object.keys({b: 1, 10: 2, 2: 3}).join());", "2,10,b", "b,10,2"),
                ("js", "T(Object.values({b: 'c', 1: 'a', 0: 'b'}).join(''));", "bac", "cab"),
                ("js", "class A { #x = 'yes'; x = 'no'; m() { return this.#x; } } T(new A().m());", "yes", "no")):
            with self.subTest(lang=lang, text=text):
                held = [atoms for atoms, _ in held_by(lang, text)[1, 0]]
                self.assertTrue(any(("s", want) in atoms for atoms in held))
                self.assertFalse(never is not None and any(("s", never) in atoms for atoms in held))


if __name__ == "__main__":
    unittest.main()
