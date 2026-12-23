"""Faults of the value-flow reading that random programs found (tests/flow_programs.py), each as small programs written by
hand. The random programs change when their generator does; these stay."""
import json
import os
import tempfile
import unittest

from _util import run_cli

import jh_flow

PY = """import os
from flask import Flask, request
app = Flask(__name__)
K0 = 'ls'


@app.route('/run')
def run():
    os.system(K0)
%s

@app.route('/other')
def other():
    exec(request.args.get('a', ''))
    os.system('ls -l')
    os.system('ls ' + request.args.get('b', ''))
    return 'ok'
"""
BETWEEN = "\n\ndef between():\n    return other()\n"
TOOL = "\n\nclass Tool(object):\n    def go(self):\n        return other()\n"
JS = """const { exec } = require('child_process');
const app = require('express')();
const run = (req, res) => {
  res.send('ok');
%s};
const other = (req, res) => {
  eval(req.query.a);
  exec('ls -l');
  exec('ls ' + req.query.b);
  res.send('ok');
};
app.get('/run', run);
app.get('/other', other);
"""
CS = """using System.Diagnostics;
using Microsoft.AspNetCore.Mvc;
public class HomeController : Controller {
  public IActionResult Run() {
%s    return Ok();
  }
  public IActionResult Other(string a) {
    Process.Start("/bin/sh", "-c \\"ls -l\\"");
    Process.Start("/bin/sh", "-c \\"ls " + a + "\\"");
    return Ok();
  }
}
"""
# Code no path reaches in which `other` is called before the reading has come to it, and what else the file then holds.
PLACES = {
    "after a return": ("    return 'ok'\n    other()\n", ""),
    "after a raise": ("    raise ValueError('x')\n    other()\n", ""),
    "after a branch that returns either way": ("    if request.args.get('b', ''):\n        return 'a'\n    else:\n"
                                               "        return 'b'\n    other()\n", ""),
    "after a loop without an end": ("    while True:\n        pass\n    other()\n", ""),
    "under a test that never holds": ("    if not K0:\n        other()\n    return 'ok'\n", ""),
    "in a function written there": ("    return 'ok'\n    f = lambda: other()\n    f()\n", ""),
    "handed to a call": ("    return 'ok'\n    list(map(lambda x: other(), ['x']))\n", ""),
    "through another function": ("    return 'ok'\n    between()\n", BETWEEN),
    "in a method": ("    return 'ok'\n    Tool().go()\n", TOOL)}


class WhereAFunctionIsFirstMet(unittest.TestCase):
    """A function is read once, for whatever calls it. A call of it in code no path reaches says nothing of its other
    calls: a handler gets its requests from outside the file. Read as that code is, the calls in it passed for ones
    nothing makes, and code the request writes in one of them ended no proof."""

    def said(self, read, text):
        result = read(text, "app")
        self.assertTrue(result.analysed, result.reason)
        return [(s.verdict, s.confidence, s.why) for s in result.sinks]

    def test_python(self):
        plain = self.said(jh_flow.analyse_python, PY % "    return 'ok'\n")
        self.assertEqual([v for v, _c, _w in plain], ["unknown", "request", "fixed", "request"])
        for place, (body, more) in PLACES.items():
            with self.subTest(place=place):
                self.assertEqual(self.said(jh_flow.analyse_python, PY % body + more), plain)

    def test_a_function_only_such_code_calls_is_read_as_any_other(self):
        text = "import os\n\n\ndef run():\n%s\n\ndef helper(p):\n    os.system('ls ' + p)\n"
        for handed in ("'x'", "input()"):
            with self.subTest(handed=handed):
                call = "    helper(%s)\n" % handed
                self.assertEqual(self.said(jh_flow.analyse_python, text % ("    return 'ok'\n" + call)),
                                 self.said(jh_flow.analyse_python, text % (call + "    return 'ok'\n")))

    def test_javascript(self):
        plain = self.said(jh_flow.analyse_js, JS % "")
        self.assertEqual([v for v, _c, _w in plain], ["request", "fixed", "request"])
        for body in ("  return;\n  other(req, res);\n", "  throw new Error('x');\n  other(req, res);\n"):
            with self.subTest(body=body):
                self.assertEqual(self.said(jh_flow.analyse_js, JS % body), plain)

    def test_csharp(self):
        plain = self.said(jh_flow.analyse_cs, CS % "")
        self.assertEqual([v for v, _c, _w in plain], ["fixed", "request"])
        self.assertEqual(self.said(jh_flow.analyse_cs, CS % "    return Ok();\n    Other(\"x\");\n"), plain)


HEAD = """import os
import subprocess
from flask import Flask, request
app = Flask(__name__)


class Box(object):
    t = 'x'


@app.route('/run')
def run():
    text = request.args.get('a', '')
"""
# A loop over a few constants, in whose rounds the call is given now the request's text and now a fixed one.
ROUNDS = {
    "set again at the end of the round": "    for name in ('x', 'y'):\n        os.system(text)\n        text = 'ls'\n",
    "over a list": "    for name in ['x', 'y']:\n        os.system(text)\n        text = 'ls'\n",
    "over numbers": "    for name in (1, 2, 3):\n        os.system(text)\n        text = 'ls'\n",
    "two names that change places": "    other = 'ls'\n    for name in ('x', 'y'):\n        text, other = other, text\n"
                                    "        os.system(other)\n",
    "in the middle round": "    other = 'ls'\n    for name in ('x', 'y', 'z'):\n        os.system(other)\n"
                           "        other, text = text, 'ls'\n",
    "through a name made in the round": "    for name in ('x', 'y'):\n        line = 'echo ' + text\n        os.system(line)\n"
                                        "        text = 'ls'\n",
    "in a list made in the round": "    for name in ('x', 'y'):\n        parts = [text]\n        os.system(parts[0])\n"
                                   "        text = 'ls'\n",
    "in a dict made in the round": "    for name in ('x', 'y'):\n        parts = {'k': text}\n        os.system(parts['k'])\n"
                                   "        text = 'ls'\n",
    "in an object made in the round": "    for name in ('x', 'y'):\n        box = Box()\n        box.t = text\n"
                                      "        os.system(box.t)\n        text = 'ls'\n",
    "as code": "    for name in ('x', 'y'):\n        eval(text)\n        text = '1'\n",
    "in a loop in a loop": "    for name in ('x', 'y'):\n        for other in ('x', 'y'):\n            os.system(text)\n"
                           "            text = 'ls'\n",
    "in a loop with an else": "    for name in ('x', 'y'):\n        os.system(text)\n        text = 'ls'\n    else:\n"
                              "        text = 'df'\n",
    "in a comprehension": "    [(os.system(text), text := 'ls') for name in ('x', 'y')]\n",
    "with a branch in the round": "    for name in ('x', 'y'):\n        if request.args.get('b', ''):\n            os.system(text)\n"
                                  "        text = 'ls'\n",
    "the round that ends the function": "    for name in ('x', 'y'):\n        os.system(text)\n        return 'ok'\n"}

# (C#: `text` holds what the request sent, and the loop's rounds are written out as Python's are)
CS_LOOP = """using System.Collections.Generic;
using System.Diagnostics;
using Microsoft.AspNetCore.Mvc;
public class HomeController : Controller {
  public IActionResult Run(string a) {
    var text = a;
    var psi = new ProcessStartInfo("docker");
%s    return Ok();
  }
}
"""


class RoundsOfALoop(unittest.TestCase):
    """A loop over a few constants is read round by round, in Python and in C#. Each round's call counts, and the worst
    of them stands: the last round used to, so that a command was called fixed text although the first round ran the
    request's."""

    def verdicts(self, text):
        result = jh_flow.analyse_python(text, "app.py")
        self.assertTrue(result.analysed, result.reason)
        return [(s.verdict, s.confidence) for s in result.sinks]

    def test_every_round_counts(self):
        for what, body in ROUNDS.items():
            with self.subTest(what=what):
                self.assertEqual(self.verdicts(HEAD + body + "    return 'ok'\n"), [("request", "high")])

    def test_a_loop_whose_rounds_are_all_fixed_is_still_fixed(self):
        body = "    text = 'df'\n    for name in ('x', 'y'):\n        os.system(text + name)\n        text = 'ls'\n"
        self.assertEqual(self.verdicts(HEAD + body + "    return 'ok'\n"), [("fixed", "high")])

    def test_what_each_round_yields_counts(self):
        text = HEAD.replace("    text = request.args.get('a', '')\n", "    os.system(next(each(request.args.get('a', ''), 'ls')))\n"
                            "    return 'ok'\n") + ("\n\ndef each(first, then):\n    for name in ('x', 'y'):\n"
                                                    "        yield first\n        first = then\n")
        self.assertEqual(self.verdicts(text), [("request", "high")])

    def in_csharp(self, body):
        result = jh_flow.analyse_cs((CS_LOOP % body).encode("utf-8"), "HomeController.cs")
        self.assertTrue(result.analysed, result.reason)
        return [s.verdict for s in result.sinks if s.line > 7]          # (what is said of each call after `psi` is made)

    def test_every_round_counts_in_csharp(self):
        for values in ("new[] { \"x\", \"y\" }", "new string[] { \"x\", \"y\" }", "new List<string> { \"x\", \"y\" }"):
            with self.subTest(values=values):
                self.assertEqual(self.in_csharp("    foreach (var n in %s) { Process.Start(text); text = \"ls\"; }\n" % values),
                                 ["request"])

    def test_a_loop_in_csharp_reads_as_its_calls_written_out(self):
        words = ("\"exec\"", "\"app\"", "\"sh\"", "\"-c\"")
        written = self.in_csharp("".join("    psi.ArgumentList.Add(%s);\n" % w for w in words))
        self.assertEqual(written, ["bound"] * 4)
        self.assertEqual(self.in_csharp("    foreach (var w in new[] { %s }) psi.ArgumentList.Add(w);\n" % ", ".join(words)), ["bound"])


class AnEmptyWord(unittest.TestCase):
    def test_a_shell_handed_an_empty_word_is_read_in_javascript(self):
        for call in ("cp.spawn('sh', [''])", "cp.execFile('sh', ['', '-c', req.query.a])"):
            with self.subTest(call=call):
                result = jh_flow.analyse_js("const cp = require('child_process');\nconst app = require('express')();\n"
                                            "app.get('/x', (req, res) => {\n  %s;\n});\n" % call, "app.js")
                self.assertTrue(result.analysed, result.reason)
                self.assertEqual(len(result.sinks), 1)

    def test_a_shell_handed_an_empty_word_is_read(self):
        # it stopped the reading of the whole file with an internal error
        for call in ("subprocess.call(['sh', ''])", "subprocess.run(['sh', '', '-c', text])", "subprocess.run(['bash', '-c', ''])"):
            with self.subTest(call=call):
                result = jh_flow.analyse_python(HEAD + "    %s\n    return 'ok'\n" % call, "app.py")
                self.assertTrue(result.analysed, result.reason)
                self.assertEqual(len(result.sinks), 1)


ENUMS = """import enum
import os
import mylib
from flask import Flask, request
app = Flask(__name__)


class Shade(enum.Enum):
    A = 'x'


class Text(str, enum.Enum):
    A = 'x'


class Says(enum.Enum):
    A = 'x'

    def __str__(self):
        return request.args.get('a', '')

    def title(self):
        return request.args.get('a', '')


class Base(object):
    def __format__(self, spec):
        return request.args.get('a', '')


class Mixed(Base, enum.Enum):
    A = 'x'


class Ours(mylib.TextEnum):
    A = 'x'


class OursSays(mylib.TextEnum):
    A = 'x'

    def __str__(self):
        return request.args.get('a', '')

    def title(self):
        return request.args.get('a', '')


class Above(mylib.TextEnum):
    pass


class Below(Above):
    A = 'x'


class SaysAbove(Above):
    def __format__(self, spec):
        return request.args.get('a', '')


class BelowSays(SaysAbove):
    A = 'x'


class Repo(mylib.Repo):
    TABLE = 'orders'

    def __init__(self, db):
        self.db = db


class Plain(object):
    A = 'x'

    def __str__(self):
        return request.args.get('a', '')


@app.route('/run')
def run():
"""


class MembersOfAnEnum(unittest.TestCase):
    """A member of an enum is an object of its class, not the text written there. It was taken for that text: a branch
    that always runs counted as one that never does, and a command it makes counted as fixed text."""

    def verdict(self, body):
        result = jh_flow.analyse_python(ENUMS + body + "    return 'ok'\n", "app.py")
        self.assertTrue(result.analysed, result.reason)
        return result.sinks[-1].verdict

    def test_a_member_is_not_equal_to_its_text(self):
        for value in ("Shade.A", "str(Shade.A)", "f'{Shade.A}'", "' '.join([str(Shade.A)])", "Shade.A or 'x'", "str(Text.A)",
                      "Mixed.A", "Ours.A", "str(Ours.A)", "f'{Ours.A}'", "Below.A", "str(Below.A)"):
            for test in ("!= 'x'", "not in ('x', 'y')"):
                with self.subTest(value=value, test=test):
                    self.assertEqual(self.verdict(
                        "    cmd = 'ls'\n    shade = %s\n    if shade %s:\n        cmd = request.args.get('b', '')\n"
                        "    os.system(cmd + ' -l')\n" % (value, test)), "request")
        self.assertNotEqual(self.verdict("    shade = Shade.A\n    os.system({'x': 'ls'}.get(shade, request.args.get('b', '')))\n"),
                            "fixed")

    def test_a_class_may_say_how_its_members_read(self):
        for text in ("f'{Says.A}'", "str(Says.A)", "'%s' % Says.A", "'{}'.format(Says.A)", "Says.A.title()", "f'{Mixed.A}'",
                     "f'{OursSays.A}'", "'ls %s' % OursSays.A", "OursSays.A.title()", "f'{BelowSays.A}'"):
            with self.subTest(text=text):
                self.assertNotEqual(self.verdict("    os.system(%s)\n" % text), "fixed")

    def test_the_constants_of_other_classes_are_still_fixed(self):
        for text in ("'ls ' + Repo.TABLE", "'ls ' + Repo(1).TABLE", "Repo.TABLE.upper()", "'ls ' + Plain.A", "f'ls {Plain.A}'"):
            with self.subTest(text=text):
                self.assertEqual(self.verdict("    os.system(%s)\n" % text), "fixed")


NOTES = """import dataclasses
import os
from flask import Flask, request
app = Flask(__name__)


@dataclasses.dataclass
class Note(object):
    a: str = 'x'
    b: str = 'ls'
    c: str = os.environ['X']


def put(note, text):
    note.b = text


@app.route('/run')
def run():
    note = Note(%s)
%s    os.system(str(note))
    return 'ok'
"""


class TextOfADataClass(unittest.TestCase):
    """An object of a data class reads as all its fields: its defaults, and what is stored later. It was judged by what
    it was made from alone, so that a command was called checked though it held the request's text."""

    def test_what_is_stored_later_counts(self):
        for made in ("str(len(request.args.get('a', '')))", "', '.join('x' for _ in request.args.get('a', ''))"):
            for stored in ("", "    note.b = request.args.get('b', '')\n", "    other = note\n    other.b = input()\n",
                           "    put(note, request.args.get('b', ''))\n"):
                with self.subTest(made=made, stored=stored):
                    result = jh_flow.analyse_python(NOTES % (made, stored), "app.py")
                    self.assertTrue(result.analysed, result.reason)
                    self.assertIn(result.sinks[-1].verdict, ("unknown", "request"))


class TheScan(unittest.TestCase):
    """What the faults did to a scan: a command a request can change was said to hold fixed text, and left out where
    --set-aside-fixed-text is given."""
    FILES = {
        "first_met_after_a_return.py": PY % "    return 'ok'\n    other()\n",
        "first_met_after_a_raise.py": PY % "    raise ValueError('x')\n    other()\n",
        "a_round_of_a_loop.py": HEAD + ROUNDS["set again at the end of the round"] + "    return 'ok'\n",
        "names_that_change_places.py": HEAD + ROUNDS["two names that change places"] + "    return 'ok'\n"}

    def test_the_command_is_listed(self):
        with tempfile.TemporaryDirectory(prefix="jh-found-") as root:
            for name, text in self.FILES.items():
                # (built from a name, so that the patterns report it)
                with open(os.path.join(root, name), "w", encoding="utf-8") as fh:
                    fh.write(text.replace("os.system(K0)", "os.system(K0 + ' -l')"))
            r = run_cli("scan", root, "--json", "--min-severity", "info", "--no-progress", "--no-config", "--rule", "JH103",
                        "--set-aside-fixed-text")
            self.assertEqual(r.returncode, 0, r.stderr)
            report = json.loads(r.stdout)
        listed = set((f["path"], f["line"]) for f in report["findings"])
        for name, text in self.FILES.items():
            with self.subTest(file=name):
                self.assertIn((name, text[:text.index("os.system(")].count("\n") + 1), listed)


if __name__ == "__main__":
    unittest.main()
