"""Faults of the value-flow reading that random programs found (tests/flow_programs.py), each as small programs written by
hand. The random programs change when their generator does; these stay."""
import ast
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
        for text in ("'ls ' + Repo.TABLE", "Repo.TABLE.upper()", "'ls ' + Plain.A", "f'ls {Plain.A}'", "'ls ' + Plain().A"):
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


HEAD2 = """import mylib, os, re, subprocess
from dataclasses import dataclass
from flask import Flask, request
app = Flask(__name__)


"""


def said_of(text):
    """What the reading says of the last reported call of a program."""
    result = jh_flow.analyse_python(HEAD2 + text, "app.py")
    assert result.analysed, result.reason
    return result.sinks[-1].verdict


class ObjectsThatSayWhatTheyAre(unittest.TestCase):
    """A class may say itself what every attribute of its objects reads as (`__getattribute__`), and what a call of it hands
    back (`__new__`). What its body gives a name was taken for what an object reads as."""
    BODIES = {"a constant": "    text = 'ls'\n", "one of a pair": "    text = ('ls', 'df')\n",
              "a field of a data class": "    text: str = 'ls'\n"}

    def programs(self, method):
        for what, body in self.BODIES.items():
            read = "Job().text[0]" if what == "one of a pair" else "Job().text"
            mark = "@dataclass\n" if "data" in what else ""
            use = "\n\ndef f():\n    os.system(%s)\n" % read
            yield what, mark + "class Job(object):\n" + body + "\n" + method + use
            yield what + ", the method above", "class Above(object):\n" + method + "\n\n" + mark + "class Job(Above):\n" + body + use
            yield what + ", the method below", mark + "class Above(object):\n" + body + "\n\nclass Job(Above):\n" + method + use

    def test_a_class_with_getattribute(self):
        for method in ("    def __getattribute__(self, name):\n        return mylib.load()\n",
                       "    def read(self, name):\n        return mylib.load()\n\n    __getattribute__ = read\n"):
            for what, text in self.programs(method):
                with self.subTest(what=what):
                    self.assertNotEqual(said_of(text), "fixed")

    def test_a_method_reads_through_it_too(self):
        text = ("class Job(object):\n    text = 'ls'\n\n    def go(self):\n        os.system(self.text)\n\n\n"
                "class Other(Job):\n    def __getattribute__(self, name):\n        return mylib.load()\n\n\n"
                "def f():\n    Other().go()\n")
        self.assertNotEqual(said_of(text), "fixed")

    def test_a_class_with_new(self):
        for method in ("    def __new__(cls, *a):\n        return mylib.load()\n",
                       "    def __new__(cls, *a):\n        return object.__new__(mylib.Other)\n"):
            for what, text in self.programs(method):
                if "below" not in what:
                    with self.subTest(what=what):
                        self.assertNotEqual(said_of(text), "fixed")
            for use in ("'ls ' + Job()", "f'ls {Job()}'", "'ls %s' % Job()", "' '.join(['ls', Job()])", "'ls {}'.format(Job())"):
                with self.subTest(use=use):
                    self.assertNotEqual(said_of("class Job(object):\n" + method + "\n\ndef f():\n    os.system(%s)\n" % use), "fixed")

    def test_other_classes_are_read_as_before(self):
        for what, text in self.programs("    def __getattr__(self, name):\n        return mylib.load()\n"):
            if "data" not in what:
                with self.subTest(what=what):
                    self.assertEqual(said_of(text), "fixed")
        self.assertEqual(said_of("class Hook(object):\n    def __getattribute__(self, name):\n        return mylib.load()\n\n\n"
                                 "class Job(object):\n    text = 'ls'\n\n\ndef f():\n    os.system(Job().text)\n"), "fixed")


class ObjectsHandedOnInsideSomething(unittest.TestCase):
    """An object in a list, a dict or a field is handed on with it: whoever has the list may store to the object. Only one
    handed on by itself counted."""
    JOB = "@dataclass\nclass Job(object):\n    host: str = 'a'\n\n\ndef f():\n    job = Job('b')\n"
    USE = "    os.system('nc ' + job.host)\n"

    def test_whatever_holds_it(self):
        for given in ("[job]", "(job,)", "{'a': job}", "[[job]]", "[job for _ in 'ab']", "dict(a=job)", "list((job,))",
                      "lambda: job", "*[job]", "**{'a': job}", "set([job])", "zip([job], 'a')"):
            with self.subTest(given=given):
                self.assertNotEqual(said_of(self.JOB + "    mylib.keep(%s)\n" % given + self.USE), "fixed")
        for lines in ("    jobs = []\n    jobs.append(job)\n    mylib.keep(jobs)\n", "    jobs = {}\n    jobs['a'] = job\n    mylib.keep(jobs)\n",
                      "    other = Job('c')\n    other.host = job\n    mylib.keep(other)\n", "    mylib.shelf.job = job\n    mylib.go(1, [])\n",
                      "    mylib.keep([job].copy())\n", "    def jobs():\n        yield job\n    mylib.keep(jobs())\n"):
            with self.subTest(lines=lines):
                self.assertNotEqual(said_of(self.JOB + lines + self.USE), "fixed")

    def test_one_that_stays_here_is_read_as_before(self):
        for lines in ("", "    jobs = [job]\n    print(len(jobs))\n", "    mylib.keep('x', 5)\n    jobs = [job]\n"):
            with self.subTest(lines=lines):
                self.assertEqual(said_of(self.JOB + lines + self.USE), "fixed")


class FieldsSomethingElseFillsIn(unittest.TestCase):
    """What a class body gives a name is what a field holds until something stores there: the constructor of a base from a
    library (one for settings reads each field from the environment), or a library that was given the object or the class. It
    was read as if nothing could."""
    JOB = "class Job(%s):\n    host = 'a'\n\n    def name(self):\n        return self.host\n\n\n"

    def test_a_base_from_a_library(self):
        for base in ("mylib.Settings", "mylib.Base, dict", "Below"):
            for made in ("KEEP = Job()\n\n\ndef f():\n    os.system('nc ' + KEEP.host)\n", "def f():\n    os.system('nc ' + Job().name())\n",
                         "def f():\n    job = Job()\n    job.load()\n    os.system('nc ' + job.host)\n"):
                with self.subTest(base=base, made=made):
                    self.assertNotEqual(said_of("class Below(mylib.Settings):\n    pass\n\n\n" + self.JOB % base + made), "fixed")

    def test_what_such_a_constructor_was_handed(self):
        for made in ("Job('b')", "Job(host='b')", "Job(port='b')", "Job(**{'host': 'b'})"):
            for use in ("job.host", "getattr(job, 'host')", "('c' if job.host in ('a', 'b') else mylib.load())"):
                with self.subTest(made=made, use=use):
                    text = self.JOB % "mylib.Base" + "def f():\n    job = %s\n    os.system('nc ' + %s)\n" % (made, use)
                    self.assertNotEqual(said_of(text), "fixed")

    def test_a_library_that_was_given_it(self):
        for given in ("mylib.fill(job)", "mylib.fill(a=job)", "mylib.fill([job])", "mylib.fill(Job)", "mylib.fill([Job])", "mylib.jobs['a'] = Job",
                      "mylib.jobs['a'] = job", "mylib.job = job", "mylib.jobs = {'a': job}", "Below().job = job", "Below().jobs['a'] = job",
                      "sorted([job], key=mylib.look)", "list(map(mylib.look, [job]))", "min(job, job, key=mylib.look)", "[job].sort(key=mylib.look)",
                      "sorted([job], key=mylib.look if mylib.more() else str)", "sorted([job], key=mylib.table['look'])",
                      "mylib.fill(object.__subclasses__())"):
            for use in ("job.host", "job.name()"):
                with self.subTest(given=given, use=use):
                    text = "class Below(mylib.Settings):\n    jobs = {}\n\n\n" + self.JOB % "object" + (
                        "def f():\n    job = Job()\n    %s\n    os.system('nc ' + %s)\n" % (given, use))
                    self.assertNotEqual(said_of(text), "fixed")

    def test_a_metaclass_says_what_a_call_hands_back(self):
        for base in ("NamedTuple, metaclass=mylib.Meta", "metaclass=mylib.Meta"):
            text = "from typing import NamedTuple\n\n\nclass Job(%s):\n    host: str = 'a'\n\n\ndef f():\n    os.system('nc ' + Job('b').host)\n"
            self.assertNotEqual(said_of(text % base), "fixed")

    def test_what_nothing_else_reaches_is_fixed(self):
        for given in ("pass", "print(job.host)", "sorted(['b', 'a'], key=mylib.look)", "sorted([job], key=str)", "sorted([job], key=lambda j: j.host)",
                      "mylib.fill('x', 5)"):
            for use in ("job.host", "Job.host"):
                with self.subTest(given=given, use=use):
                    text = self.JOB % "object" + "def f():\n    job = Job()\n    %s\n    os.system('nc ' + %s)\n" % (given, use)
                    self.assertEqual(said_of(text), "fixed")
        self.assertEqual(said_of(self.JOB % "mylib.Settings" + "def f():\n    os.system('nc ' + Job.host)\n"), "fixed")


class WhatAClassIsMadeOf(unittest.TestCase):
    """The base of a class, or what decorates it or a function, may be bound anew by a function that runs before it is made.
    It was judged at the first reading of the file, which does not know that yet, and never again."""
    AGAIN = {"a call": "def change():\n    global %s\n    %s = mylib.load()\n\n\nchange()\n\n\n",
             "a method": "class Change(object):\n    def go(self):\n        global %s\n        %s = mylib.load()\n\n\nChange().go()\n\n\n",
             "a def": "def change():\n    global %s\n\n    def %s(*a):\n        return mylib.load()\n\n\nchange()\n\n\n"}
    MADE = {"Base": ("class Base(object):\n    host = 'a'\n\n    def name(self):\n        return 'b'\n\n\n",
                     "class Job(Base):\n    def both(self):\n        return self.name()\n\n\n", ("Job.host", "Job().host", "Job().both()")),
            "NamedTuple": ("from typing import NamedTuple\n\n\n", "class Job(NamedTuple):\n    host: str = 'a'\n\n\n", ("Job().host", "Job('b').host")),
            "dataclass": ("", "@dataclass\nclass Job(object):\n    host: str = 'a'\n\n\n", ("Job().host", "Job('b').host")),
            "cache": ("from functools import cache\n\n\n", "@cache\ndef name():\n    return 'b'\n\n\n", ("name()",))}

    def test_bound_anew_before(self):
        for name, (first, made, uses) in self.MADE.items():
            for what, again in self.AGAIN.items():
                for use in uses:
                    with self.subTest(name=name, what=what, use=use):
                        text = first + again % (name, name) + made + "def f():\n    os.system('nc ' + %s)\n" % use
                        self.assertNotEqual(said_of(text), "fixed")

    def test_not_bound_anew(self):
        for name, (first, made, uses) in self.MADE.items():
            for use in uses[:2]:
                with self.subTest(name=name, use=use):
                    self.assertEqual(said_of(first + made + "def f():\n    os.system('nc ' + %s)\n" % use), "fixed")


class NamesBoundFromInside(unittest.TestCase):
    """A name a function inside binds as well holds one of all it was ever given. An object or a match it was given first was
    read as if nothing else could be there."""
    INNER = "\n    def change():\n        nonlocal %s\n        %s = %s\n    change()\n"

    def test_an_object_or_a_match(self):
        for first, name, use in (("Job()", "job", "job.text"), ("Job()", "job", "job.name()"), ("re.fullmatch('(a|b)', request.path)", "m", "m[1]"),
                                 ("re.fullmatch('(a|b)', request.path)", "m", "m.group(1)")):
            for given in ("mylib.load()", "request.args"):
                with self.subTest(first=first, use=use, given=given):
                    text = ("class Job(object):\n    text = 'ls'\n\n    def name(self):\n        return 'ls'\n\n\n@app.route('/f')\ndef f():\n"
                            "    %s = %s\n" % (name, first) + self.INNER % (name, name, given) + "    if %s:\n        os.system('ls ' + %s)\n" % (name, use))
                    self.assertNotEqual(said_of(text), "fixed")

    def test_another_object_of_the_class(self):
        text = "class Job(object):\n    text = 'ls'\n\n\ndef f():\n    job = Job()\n" + self.INNER % ("job", "job", "Job()") + "    os.system(job.text)\n"
        self.assertEqual(said_of(text), "fixed")


class NamesAClassBodyBinds(unittest.TestCase):
    """Until a class body binds a name, that is the module's: `NAMES += more` adds to the module's list as it stands, and
    `Base = lib.wrap(Base)` hands the module's class on. It was read as a name of the class alone."""

    def test_the_modules_class_is_handed_on(self):
        for body in ("Base = mylib.look(Base)", "Base, other = mylib.look(Base), 1", "for Base in [Base]:\n        mylib.look(Base)",
                     "if mylib.more():\n        Base = 1\n    mylib.look(Base)", "def Base(self, a=mylib.look(Base)):\n        return a"):
            for use in ("Base.host", "Base().host"):
                with self.subTest(body=body, use=use):
                    text = "class Base(object):\n    host = 'a'\n\n\nclass Job(object):\n    " + body + "\n\n\n"
                    self.assertNotEqual(said_of(text + "def f():\n    os.system('nc ' + %s)\n" % use), "fixed")

    def test_a_name_bound_on_some_paths_only(self):
        for some in ("if mylib.more():\n        name = 'ls'", "for name in mylib.load() and ['ls']:\n        pass"):
            text = "name = mylib.load()\n\n\nclass Job(object):\n    " + some + "\n    text = name\n\n\ndef f():\n    os.system(Job.text)\n"
            self.assertNotEqual(said_of(text), "fixed")

    def test_what_a_class_body_makes_of_the_modules_names(self):
        for body, use in (("text = NAME", "text"), ("NAME = NAME + 'b'", "NAME"), ("NAME = 'b'\n    text = NAME", "text"), ("a = 'x'\n    b = a", "b")):
            with self.subTest(body=body):
                text = "NAME = 'a'\n\n\nclass Job(object):\n    " + body + "\n\n\ndef f():\n    os.system('nc ' + Job.%s)\n" % use
                self.assertEqual(said_of(text), "fixed")

    def test_the_modules_list_is_changed(self):
        for made, use, more, op in (("['ls']", "' '.join(NAMES)", "mylib.load()", "+="), ("{'a': 'ls'}", "NAMES['a']", "mylib.load()", "|="),
                                    ("{'ls'}", "' '.join(NAMES)", "mylib.load()", "|=")):
            for body in ("    NAMES %s %s\n", "    if mylib.more():\n        NAMES %s %s\n"):
                with self.subTest(made=made, body=body):
                    text = "NAMES = " + made + "\n\n\nclass Job(object):\n" + body % (op, more) + "\n\ndef f():\n    os.system(%s)\n" % use
                    self.assertNotEqual(said_of(text), "fixed")

    def test_a_text_and_a_name_of_the_class_are_their_own(self):
        for text in ("NAMES = 'ls'\n\n\nclass Job(object):\n    NAMES += mylib.load()\n\n\ndef f():\n    os.system(NAMES)\n",
                     "NAMES = ['ls']\n\n\nclass Job(object):\n    OTHERS = []\n    OTHERS += mylib.load()\n\n\ndef f():\n    os.system(NAMES[0])\n"):
            self.assertEqual(said_of(text), "fixed")


class OneListUnderManyNames(unittest.TestCase):
    """tests/flow_families.py holds every way I know of reaching a list times every way of changing it. These are the ones that
    were read wrongly: a call that hands back the very list it was given, a view of a dict gone through after the dict has
    changed, and a list that grows while a loop goes through it."""
    MADE = "NAMES = ['a', 'b']\nTABLE = {'a': 'ls', 'b': 'df'}\nROWS = [('a', 'ls'), ('b', 'df')]\n\n\n"

    def test_the_very_list_is_handed_back(self):
        for again in ("max(xs, [''])", "min(['zz'], xs)", "max([], default=xs)", "sum([], xs)", "dict(a=xs)['a']", "eval('xs')", "locals()['xs']",
                      "vars()['xs']"):
            for change in ("ys.append(mylib.load())", "ys.insert(0, mylib.load())"):
                with self.subTest(again=again, change=change):
                    self.assertNotEqual(said_of("def f():\n    xs = ['ls']\n    ys = %s\n    %s\n    os.system('nc ' + xs[0])\n" % (
                        again, change)), "fixed")

    def test_a_view_shows_what_the_dict_holds_then(self):
        for view in ("d.values()", "d.items()", "d.keys()", "iter(d.values())", "map(str, d.values())"):
            for change in ("d['b'] = mylib.load()", "d.update(b=mylib.load())", "d[mylib.load()] = 'x'"):
                with self.subTest(view=view, change=change):
                    self.assertNotEqual(said_of("def f():\n    d = {'a': 'ls'}\n    late = %s\n    %s\n    os.system('nc %%s' %% list(late))\n" % (
                        view, change)), "fixed")

    def test_a_list_that_grows_while_it_is_gone_through(self):
        for over, item in (("xs", "x"), ("iter(xs)", "x"), ("enumerate(xs)", "x[1]"), ("zip(xs, xs)", "x[0]"), ("map(str, xs)", "x")):
            for change in ("xs.append(mylib.load())", "xs.extend(mylib.load())", "xs += [mylib.load()]"):
                with self.subTest(over=over, change=change):
                    self.assertNotEqual(said_of("def f():\n    xs = ['ls']\n    for x in %s:\n        os.system('nc ' + %s)\n        %s\n" % (
                        over, item, change)), "fixed")

    def test_loops_that_change_nothing(self):
        for head, use in (
                ("x in NAMES", "x"), ("i, x in enumerate(NAMES)", "x"), ("x, y in zip(NAMES, NAMES)", "x + y"), ("x in reversed(NAMES)", "x"),
                ("x in iter(NAMES)", "x"), ("k, v in TABLE.items()", "k + v"), ("v in TABLE.values()", "v"), ("k in TABLE.keys()", "k"),
                ("k in TABLE", "TABLE[k]"), ("k, v in sorted(TABLE.items())", "v"), ("a, b in ROWS", "b"), ("i, (a, b) in enumerate(ROWS)", "b"),
                ("x in NAMES[1:]", "x"), ("x in list(NAMES)", "x")):
            loop = "    for %s:\n        os.system('nc ' + %s)\n" % (head, use)
            with self.subTest(head=head):
                self.assertEqual(said_of(self.MADE + "def f():\n" + loop), "fixed")
                own = "".join("    " + line + "\n" for line in self.MADE.strip().split("\n"))
                self.assertEqual(said_of("def f():\n" + own + loop), "fixed")


class ATestOfANameBoundAgain(unittest.TestCase):
    """`ok = cmd in ALLOWED` says nothing of `cmd` once that is bound again. Bound in a loop to a text that looks the same to the
    engine, it still counted as tested: the call was said to run checked text, and the path from the request went unsaid."""
    START = "ALLOWED = ('ls', 'df')\n\n\n@app.route('/f')\ndef f():\n    cmd = request.args['a']\n    other = request.args['b']\n    ok = cmd in ALLOWED\n"

    def test_bound_again(self):
        for way in ("for cmd in [other]:\n        pass", "[cmd := x for x in [other]]", "for n in 'ab':\n        cmd = other",
                    "for n, cmd in [(1, other)]:\n        pass", "[n for n in 'a' if (cmd := other)]", "cmd = other"):
            with self.subTest(way=way):
                self.assertEqual(said_of(self.START + "    %s\n    if ok:\n        os.system(cmd)\n" % way), "request")

    def test_not_bound_again(self):
        for way in ("pass", "for n in 'ab':\n        print(n)", "other = 'x'"):
            with self.subTest(way=way):
                self.assertEqual(said_of(self.START + "    %s\n    if ok:\n        os.system(cmd)\n" % way), "sanitised")
        self.assertEqual(said_of("ALLOWED = ('ls', 'df')\n\n\n@app.route('/f')\ndef f():\n    for cmd in request.args.getlist('a'):\n"
                                 "        ok = cmd in ALLOWED\n        if ok:\n            os.system(cmd)\n"), "sanitised")


class NamesInTheEngine(unittest.TestCase):
    def test_no_attribute_hides_a_method(self):
        """`self.x = ...` in the engine, where it has a method `x` too, breaks what calls that in silence."""
        path = os.path.join(os.path.dirname(jh_flow.__file__), "jh_flowcore.py")
        with open(path, encoding="utf-8") as handle:
            tree = ast.parse(handle.read())
        for cls in (n for n in tree.body if isinstance(n, ast.ClassDef)):
            methods = set(n.name for n in cls.body if isinstance(n, ast.FunctionDef))
            stored = set(n.attr for n in ast.walk(cls) if isinstance(n, ast.Attribute) and isinstance(n.ctx, ast.Store)
                         and isinstance(n.value, ast.Name) and n.value.id == "self")
            # (`lookup` is one of two on purpose: which it is depends on the file's star imports)
            self.assertEqual(sorted(methods & stored - {"lookup"}), [], cls.name)


class BuiltinsAfterAStarImport(unittest.TestCase):
    """`from mylib import *` may bring a `list` that changes what it is given: such a read is no longer harmless."""

    def test_a_list_read_by_one(self):
        names = ", ".join("'c%d'" % i for i in range(70))
        text = "\n\ndef f():\n    names = [%s]\n    print(%s(names))\n    os.system(' '.join(names))\n"
        for reader in ("list", "len", "sorted"):
            with self.subTest(reader=reader):
                self.assertNotEqual(said_of("from mylib import *" + text % (names, reader)), "fixed")
                self.assertEqual(said_of("import mylib" + text % (names, reader)), "fixed")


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
