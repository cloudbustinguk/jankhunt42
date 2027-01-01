"""The value-flow reading put to use by the scan (scripts/jh_flowwire.py), for JH102, JH103 and JH104 in Python,
JavaScript and TypeScript:

  - request input provably reaches the text: the finding keeps its rating and gains one sentence and a trace;
  - a call the reading proves request input reaches, which no pattern finding stands for, becomes a finding;
  - the text is provably fixed: in the languages PROOF_VERDICTS lists it for, the finding stays listed at its rating
    and says so (jh_flowwire.FIXED_NOTE); --set-aside-fixed-text leaves it out and counts it. Most tests here scan with
    the switch, so that a proof is seen by what is gone;
  - anything else (bound, sanitised, unknown, medium confidence, a file not read or not analysed) is reported
    exactly as it is without the reading.

"As today" below is the scan with the reading switched off (jh_rules._flow_findings handing the findings back)."""
import dataclasses
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from _util import first_reading_only, SCRIPTS, run_cli

import jh_core       # noqa: E402
import jh_flow       # noqa: E402
import jh_flowcore   # noqa: E402
import jh_flowwire   # noqa: E402
import jh_render     # noqa: E402
import jh_review     # noqa: E402
import jh_rules      # noqa: E402

RULES = ("JH102", "JH103", "JH104")


# The scan asks the reading about Python only for now (jh_rules.FLOW_LANGS). The JavaScript and TypeScript wiring is
# kept and tested here with the gate opened, so it is ready when those readings pass a judged sample.
_SHIPPED_LANGS = jh_rules.FLOW_LANGS
_SHIPPED_NEW = jh_flowwire.NEW_FINDINGS
# Path traversal (JH113) is not shipped: its rule is in no rule table (jh_rules.PATH_TRAVERSAL says why). It is
# added here so the rule and its wiring stay tested, and taken out again after.
_SHIPPED_IDS = tuple(r.id for r in jh_rules.RULES)


def setUpModule():
    jh_rules.FLOW_LANGS = frozenset(("python", "js", "ts"))
    jh_flowwire.NEW_FINDINGS = True
    jh_rules.RULES.append(jh_rules.PATH_TRAVERSAL)


def tearDownModule():
    jh_rules.FLOW_LANGS = _SHIPPED_LANGS
    jh_flowwire.NEW_FINDINGS = _SHIPPED_NEW
    jh_rules.RULES.remove(jh_rules.PATH_TRAVERSAL)


class ShippedGate(unittest.TestCase):
    def test_only_python_is_read_by_the_scan(self):
        self.assertEqual(_SHIPPED_LANGS, frozenset(("python",)))

    def test_a_file_with_too_many_pairs_keeps_every_finding(self):
        text = "import os\nfrom flask import request\n\n\ndef f():\n    os.system(request.args['a'])\n    os.system('ls')\n"
        sf = jh_core.source_from_text("a.py", "a.py", text)
        found = {}
        for most in (jh_flowwire.MOST_PAIRS, 0):
            with mock.patch.object(jh_flowwire, "MOST_PAIRS", most), mock.patch.object(jh_flowwire, "NEW_FINDINGS", False):
                got = jh_rules.scan_sources([sf], jh_rules.ScanOptions(rule_ids={"JH103"}, min_severity="info")).findings
            found[most] = [(f.line, f.severity) for f in got]
            self.assertEqual(any((f.extra or {}).get("flow") for f in got), most > 0)
        self.assertEqual(found[0], found[jh_flowwire.MOST_PAIRS])
        self.assertIn(6, [line for line, _ in found[0]])

    def test_path_traversal_is_not_shipped(self):
        # in no rule table, so no scan runs it: not in process, and not from the command line
        self.assertNotIn("JH113", _SHIPPED_IDS)
        self.assertEqual(jh_rules.PATH_TRAVERSAL.id, "JH113")
        self.assertEqual(len(set(_SHIPPED_IDS)), len(_SHIPPED_IDS))
        text = ("import os\nfrom flask import Flask, request\napp = Flask(__name__)\nBASE = '/srv/files'\n\n"
                "@app.route('/f')\ndef f():\n    return open(os.path.join(BASE, request.args['name'])).read()\n")
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "app.py").write_text(text, encoding="utf-8")
            sources = [jh_core.load_source(p, root) for p in sorted(root.rglob("*")) if p.is_file()]
            on = jh_rules.scan_sources(sources, jh_rules.ScanOptions(min_severity="info"))
            self.assertEqual([(f.rule, f.line) for f in on.findings if f.rule == "JH113"], [("JH113", 8)])
            jh_rules.RULES.remove(jh_rules.PATH_TRAVERSAL)
            try:
                shipped = jh_rules.scan_sources(sources, jh_rules.ScanOptions(min_severity="info"))
            finally:
                jh_rules.RULES.append(jh_rules.PATH_TRAVERSAL)
            self.assertEqual([f.rule for f in shipped.findings if f.rule == "JH113"], [])
            self.assertEqual([dataclasses.asdict(f) for f in shipped.findings],
                             [dataclasses.asdict(f) for f in on.findings if f.rule != "JH113"])
            proc = run_cli("scan", str(root), "--no-config", "--min-severity", "info", "--json")
            self.assertNotIn("JH113", proc.stdout)
            self.assertEqual(sorted(f["rule"] for f in json.loads(proc.stdout)["findings"]),
                             sorted(f.rule for f in shipped.findings))
            named = run_cli("scan", str(root), "--no-config", "--rule", "JH113", "--json")
            self.assertNotIn('"rule": "JH113"', named.stdout)
        listed = run_cli("rules", "--json")
        self.assertEqual(listed.returncode, 0, listed.stderr)
        self.assertNotIn("JH113", listed.stdout)

    def test_a_call_the_patterns_miss_is_not_reported_as_shipped(self):
        first_reading_only(self)                # (the second reading follows some of these calls to their name, and reports them)
        self.assertIs(_SHIPPED_NEW, False)
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            name, text, lines = CASES["python"]
            (root / name).write_text(text, encoding="utf-8")
            sources = [jh_core.load_source(p, root) for p in sorted(root.rglob("*")) if p.is_file()]
            options = dict(min_severity="info", rule_ids=set(RULES))
            try:
                jh_flowwire.NEW_FINDINGS = _SHIPPED_NEW
                shipped = jh_rules.scan_sources(sources, jh_rules.ScanOptions(**options))
            finally:
                jh_flowwire.NEW_FINDINGS = True
            on = jh_rules.scan_sources(sources, jh_rules.ScanOptions(**options))
        new = {(rule, line_of(text, lines[(rule, "new")])) for rule in RULES}
        self.assertEqual(new & {(f.rule, f.line) for f in shipped.findings}, set())
        self.assertEqual(new - {(f.rule, f.line) for f in on.findings}, set())
        # nothing else differs: the findings that stand are the same, marks and all
        self.assertEqual([dataclasses.asdict(f) for f in shipped.findings],
                         [dataclasses.asdict(f) for f in on.findings if (f.rule, f.line) not in new])

    def test_as_shipped_a_file_with_no_pattern_finding_is_not_read(self):
        # the words of a sink and no finding of the rule: the reading could only add a finding, and that is off
        text = ("import sqlite3\nfrom flask import Flask, request\napp = Flask(__name__)\n"
                "db = sqlite3.connect('x.db')\n\n@app.route('/a')\ndef a():\n"
                "    return str(db.execute(request.args['q']).fetchall())\n")
        calls = []
        real = jh_flow.analyse_python

        def python(source, path="", **kw):          # (in a scan of more than one file it is told the project's names)
            calls.append(path)
            return real(source, path, **kw)
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "only_new.py").write_text(text, encoding="utf-8")
            (root / "found.py").write_text("import os\nos.system('ls ' + os.environ['D'])\n", encoding="utf-8")
            sources = [jh_core.load_source(p, root) for p in sorted(root.rglob("*")) if p.is_file()]
            self.assertTrue(all(jh_flowwire.may_hold_sink(sf) for sf in sources))
            jh_flow.analyse_python, jh_flowwire.NEW_FINDINGS = python, _SHIPPED_NEW
            try:
                found = jh_rules.scan_sources(sources, jh_rules.ScanOptions(min_severity="info", rule_ids=set(RULES)))
            finally:
                jh_flow.analyse_python, jh_flowwire.NEW_FINDINGS = real, True
        self.assertEqual(calls, ["found.py"])           # the file with a finding is still read, once
        self.assertEqual([f.path for f in found.findings], ["found.py"])

    def test_a_javascript_file_is_reported_as_today(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            name, text, lines = CASES["js"]
            (root / name).write_text(text, encoding="utf-8")
            sources = [jh_core.load_source(p, root) for p in sorted(root.rglob("*")) if p.is_file()]
            options = dict(min_severity="info", rule_ids=set(RULES))
            saved = jh_rules.FLOW_LANGS
            try:
                jh_rules.FLOW_LANGS = _SHIPPED_LANGS
                shipped = jh_rules.scan_sources(sources, jh_rules.ScanOptions(**options))
                real = jh_rules._flow_findings
                jh_rules._flow_findings = lambda sf, rule, found: found
                try:
                    today = jh_rules.scan_sources(sources, jh_rules.ScanOptions(**options))
                finally:
                    jh_rules._flow_findings = real
            finally:
                jh_rules.FLOW_LANGS = saved
            self.assertTrue(today.findings)
            self.assertEqual([dataclasses.asdict(f) for f in shipped.findings], [dataclasses.asdict(f) for f in today.findings])
SAID = " Input from the request reaches this text: "

PY = '''import os, shlex, sqlite3, subprocess
from flask import Flask, request
app = Flask(__name__)
db = sqlite3.connect("x.db")

@app.route("/a")
def a():
    x = request.args.get("x")
    eval(x)
    run_it = [eval][0]
    run_it(x)
    eval("1 + %s" % "2")
    eval(str(int(x)))
    os.system("ls " + x)
    launch = [os.system][0]
    launch(x)
    os.system("ls -l " + "/srv")
    os.system("ls " + shlex.quote(x))
    db.execute("SELECT a FROM t WHERE a = '" + x + "'")
    db.execute(x)
    db.execute("SELECT b FROM t WHERE a = " + "1")
    db.execute("SELECT c FROM t WHERE a = ?" + "", (x,))
    db.execute("SELECT d FROM t WHERE a = %d" % int(x))
    return ""

def b(y):
    eval(y)
    os.system("cat " + y)
    db.execute("SELECT e FROM t WHERE a = '" + y + "'")
'''
# the line of each case, by a piece of text only that line holds: (rule, what the reading says, text)
PY_LINES = {
    ("JH102", "request"): "    eval(x)", ("JH102", "new"): "run_it(x)", ("JH102", "fixed"): 'eval("1 + %s"',
    ("JH102", "sanitised"): "eval(str(int(x)))", ("JH102", "unknown"): "eval(y)",
    ("JH103", "request"): 'os.system("ls " + x)', ("JH103", "new"): "launch(x)",
    ("JH103", "fixed"): 'os.system("ls -l " + "/srv")', ("JH103", "sanitised"): "shlex.quote(x)",
    ("JH103", "unknown"): 'os.system("cat " + y)',
    ("JH104", "request"): "SELECT a FROM", ("JH104", "new"): "db.execute(x)", ("JH104", "fixed"): "SELECT b FROM",
    ("JH104", "bound"): "SELECT c FROM", ("JH104", "sanitised"): "SELECT d FROM", ("JH104", "unknown"): "SELECT e FROM",
}
JS = '''const express = require("express");
const mysql = require("mysql2");
const vm = require("vm");
const cp = require("child_process");
const app = express();
const db = mysql.createConnection({});

app.get("/a", (req, res) => {
  const x = req.query.x;
  eval(x);
  vm.runInNewContext(x);
  eval("1 + " + "2");
  eval(String(Number(x)));
  cp.exec("ls " + x);
  const launch = [cp.execSync][0];
  launch(x);
  cp.exec("ls -l /srv");
  db.query("SELECT a FROM t WHERE a = '" + x + "'");
  db.query(x);
  db.query("SELECT b FROM t WHERE a = " + "1");
  db.query("SELECT c FROM t WHERE a = ?" + "", [String(x)]);
  db.query("SELECT d FROM t WHERE a = " + Number(x));
  // last: the trace of x after a check names the check's line too
  const mode = ["a", "b"].includes(x) ? x : "a";
  cp.exec("ls " + mode);
  res.end();
});

function b(y) {
  eval(y);
  cp.exec("cat " + y);
  db.query("SELECT e FROM t WHERE a = '" + y + "'");
}
'''
JS_LINES = {
    ("JH102", "request"): "  eval(x);", ("JH102", "new"): "vm.runInNewContext(x)", ("JH102", "fixed"): 'eval("1 + "',
    ("JH102", "sanitised"): "eval(String(Number(x)))", ("JH102", "unknown"): "eval(y)",
    ("JH103", "request"): 'cp.exec("ls " + x)', ("JH103", "new"): "launch(x)",
    ("JH103", "fixed"): 'cp.exec("ls -l /srv")', ("JH103", "sanitised"): 'cp.exec("ls " + mode)',
    ("JH103", "unknown"): 'cp.exec("cat " + y)',
    ("JH104", "request"): "SELECT a FROM", ("JH104", "new"): "db.query(x)", ("JH104", "fixed"): "SELECT b FROM",
    ("JH104", "bound"): "SELECT c FROM", ("JH104", "sanitised"): "SELECT d FROM", ("JH104", "unknown"): "SELECT e FROM",
}
def typescript(js):
    return js.replace('const express = require("express");', 'import express, { Request, Response } from "express";') \
       .replace('const mysql = require("mysql2");', 'import mysql from "mysql2";') \
       .replace('const vm = require("vm");', 'import * as vm from "vm";') \
       .replace('const cp = require("child_process");', 'import * as cp from "child_process";') \
       .replace("(req, res) =>", "(req: Request, res: Response): void =>") \
       .replace("const x = req.query.x;", "const x: string = req.query.x as string;") \
       .replace("function b(y) {", "function b(y: string): void {")


TS = typescript(JS)
CASES = {"python": ("app.py", PY, PY_LINES), "js": ("app.js", JS, JS_LINES), "ts": ("app.ts", TS, JS_LINES)}
SOURCE_LINE = {"python": "x = request.args.get", "js": "= req.query.x", "ts": "= req.query.x"}
# Each file above evaluates request text (eval(x)), which could rebind the very checks and receivers a proof rests
# on (int, shlex.quote, Number, db.execute): the reading withdraws its sanitised and bound proofs there. The same
# files without any eval of request or unknown text, where the reading proves each case as named:
_EVALS = {"python": ("    eval(x)\n    run_it = [eval][0]\n    run_it(x)\n", "    eval(y)\n"),
          "js": ("  eval(x);\n  vm.runInNewContext(x);\n", "  eval(y);\n")}
PY_CLEAN = PY.replace(_EVALS["python"][0], "").replace(_EVALS["python"][1], "")
JS_CLEAN = JS.replace(_EVALS["js"][0], "").replace(_EVALS["js"][1], "")
_CODE = {("JH102", "request"), ("JH102", "new"), ("JH102", "unknown")}
CLEAN_CASES = {"python": ("app.py", PY_CLEAN, {k: v for k, v in PY_LINES.items() if k not in _CODE}),
               "js": ("app.js", JS_CLEAN, {k: v for k, v in JS_LINES.items() if k not in _CODE}),
               "ts": ("app.ts", typescript(JS_CLEAN), {k: v for k, v in JS_LINES.items() if k not in _CODE})}

# a receiver known by its name alone, and a star import: the reading says "medium", and nothing changes
PY_MEDIUM = '''from os import *
from flask import Flask, request
app = Flask(__name__)

@app.route("/a")
def a(cursor):
    x = request.args.get("x")
    eval(x)
    eval("1 + %s" % "2")
    system("ls -l /srv")
    popen(x)
    cursor.execute("SELECT a FROM t WHERE a = '" + x + "'")
    cursor.execute("SELECT b FROM t WHERE a = " + "1")
    cursor.execute(x)
    return ""
'''
JS_MEDIUM = '''const express = require("express");
const helper = require("./helper");
const app = express();

app.get("/a", (req, res) => {
  const x = req.query.x;
  const conn = helper.open();
  conn.query("SELECT a FROM t WHERE a = '" + x + "'");
  conn.query("SELECT b FROM t WHERE a = " + "1");
  conn.query(x);
  res.end();
});
'''


def line_of(text, piece):
    found = [n for n, line in enumerate(text.split("\n"), 1) if piece in line]
    assert len(found) == 1, (piece, found)
    return found[0]


def as_dicts(findings):
    return [dataclasses.asdict(f) for f in findings]


def flow_of(finding):
    return (finding.extra or {}).get("flow")


class Folder(unittest.TestCase):
    """A temporary folder of invented sources, scanned in this process."""

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def write(self, name, text, newline="\n"):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "w", encoding="utf-8", newline=newline) as fh:
            fh.write(text)
        return path

    def sources(self):
        found = [jh_core.load_source(p, self.root) for p in sorted(self.root.rglob("*")) if p.is_file()]
        return [sf for sf in found if sf is not None]

    def scan(self, **options):
        options.setdefault("min_severity", "info")
        options.setdefault("rule_ids", set(RULES))
        options.setdefault("set_aside_fixed_text", True)
        return jh_rules.scan_sources(self.sources(), jh_rules.ScanOptions(**options))

    def today(self, **options):
        """The same scan with the reading switched off."""
        real = jh_rules._flow_findings
        jh_rules._flow_findings = lambda sf, rule, found: found
        try:
            return self.scan(**options)
        finally:
            jh_rules._flow_findings = real

    def both(self, name, text, **options):
        self.write(name, text)
        return self.today(**options), self.scan(**options)

    def count_readings(self):
        """Count the calls of the reading from here on."""
        calls = []
        real = jh_flow.analyse_python, jh_flow.analyse_js

        def python(source, path="", **kw):
            calls.append(path)
            return real[0](source, path, **kw)

        def js(source, path="", **kw):
            calls.append(path)
            return real[1](source, path, **kw)
        jh_flow.analyse_python, jh_flow.analyse_js = python, js
        self.addCleanup(lambda: setattr(jh_flow, "analyse_python", real[0]))
        self.addCleanup(lambda: setattr(jh_flow, "analyse_js", real[1]))
        return calls


def at(result, rule, line):
    return [f for f in result.findings if f.rule == rule and f.line == line]


class EachCase(Folder):
    """One file per language holding every case of every rule."""

    def cases(self):
        for lang, (name, text, lines) in CASES.items():
            for path in self.root.iterdir():
                path.unlink()
            today, now = self.both(name, text)
            yield lang, text, lines, today, now

    def test_the_reading_says_what_each_case_is_named_for(self):
        # the cases stand for what the reading says of them: were it to say otherwise, the tests below would pass
        # for the wrong reason. In the files that evaluate request text a sanitised or bound case reads unknown (the
        # eval could rebind its check); in the same files without the evals it reads as named.
        for table, withdrawn in ((CASES, ("sanitised", "bound")), (CLEAN_CASES, ())):
            for lang, (name, text, lines) in table.items():
                got = (jh_flow.analyse_python if lang == "python" else jh_flow.analyse_js)(text, name)
                self.assertTrue(got.analysed, got.reason)
                for (rule, what), piece in lines.items():
                    with self.subTest(lang=lang, rule=rule, what=what, evals=bool(withdrawn)):
                        line = line_of(text, piece)
                        sinks = [s for s in got.sinks if s.line == line and s.kind == jh_flowwire.RULE_KIND[rule]]
                        said = "unknown" if what in withdrawn else "request" if what == "new" else what
                        self.assertEqual([(s.verdict, s.confidence) for s in sinks], [(said, "high")])

    def test_request_input_keeps_the_finding_and_names_the_lines(self):
        for lang, text, lines, today, now in self.cases():
            source = line_of(text, SOURCE_LINE[lang])
            for rule in RULES:
                with self.subTest(lang=lang, rule=rule):
                    line = line_of(text, lines[(rule, "request")])
                    (before,), (after,) = at(today, rule, line), at(now, rule, line)
                    said = "Input from the request reaches this text: line %d, line %d." % (source, line)
                    self.assertEqual(after.message, before.message + " " + said)
                    flow = flow_of(after)
                    self.assertEqual(flow["verdict"], "request")
                    self.assertEqual([step[0] for step in flow["trace"]], [source, line])
                    self.assertEqual(flow["trace"][1][1], text.split("\n")[line - 1].strip())
                    self.assertEqual(sorted(flow), ["trace", "verdict"])
                    # nothing else about it changes: its rating least of all
                    expected = dict(dataclasses.asdict(before), message=after.message,
                                    extra=dict(before.extra or {}, flow=flow))
                    self.assertEqual(dataclasses.asdict(after), expected)
                    self.assertEqual((after.severity, after.confidence), ("major", "medium"))

    def test_a_call_the_patterns_miss_becomes_a_finding_of_the_rule(self):
        first_reading_only(self)                # (the second reading follows some of these calls to their name, and reports them)
        by_id = {r.id: r for r in jh_rules.RULES}
        for lang, text, lines, today, now in self.cases():
            source = line_of(text, SOURCE_LINE[lang])
            for rule in RULES:
                with self.subTest(lang=lang, rule=rule):
                    line = line_of(text, lines[(rule, "new")])
                    self.assertEqual(at(today, rule, line), [])
                    (new,) = at(now, rule, line)
                    said = "Input from the request reaches this text: line %d, line %d." % (source, line)
                    self.assertEqual(new.message, by_id[rule].message + " " + said)
                    self.assertEqual((new.title, new.severity, new.fix, new.category),
                                     (by_id[rule].title, by_id[rule].severity, by_id[rule].fix, by_id[rule].category))
                    self.assertEqual(new.extra, {"flow": {"verdict": "request", "trace": flow_of(new)["trace"]}})
                    self.assertEqual([step[0] for step in flow_of(new)["trace"]], [source, line])
                    self.assertEqual(new.evidence, text.split("\n")[line - 1].strip())
                    self.assertEqual(new.column, len(text.split("\n")[line - 1]) - len(new.evidence) + 1)
            # nothing else is new
            new_lines = {(f.rule, f.line) for f in now.findings} - {(f.rule, f.line) for f in today.findings}
            self.assertEqual(new_lines, {(rule, line_of(text, lines[(rule, "new")])) for rule in RULES})

    def test_fixed_text_says_so_and_the_switch_leaves_it_out_where_the_table_says_so(self):
        self.assertEqual(jh_flowwire.PROOF_VERDICTS, {"python": ("fixed",), "js": (), "ts": ()})
        for lang, text, lines, today, now in self.cases():
            with self.subTest(lang=lang):
                fixed = {rule: line_of(text, lines[(rule, "fixed")]) for rule in RULES}
                for rule in RULES:
                    self.assertEqual(len(at(today, rule, fixed[rule])), 1, rule)
                listed = self.scan(set_aside_fixed_text=False)
                if lang == "python":
                    for rule in RULES:
                        self.assertEqual(at(now, rule, fixed[rule]), [], rule)
                    self.assertEqual(now.set_aside.get("flow_fixed"), {"JH102": 1, "JH103": 1, "JH104": 1})
                    # without the switch they are listed: as today, and saying what the reading saw
                    self.assertNotIn("flow_fixed", listed.set_aside)
                    for rule in RULES:
                        (before,), (after,) = at(today, rule, fixed[rule]), at(listed, rule, fixed[rule])
                        self.assertEqual(dataclasses.asdict(after),
                                         dict(dataclasses.asdict(before),
                                              message=before.message + " " + jh_flowwire.FIXED_NOTE,
                                              extra=dict(before.extra or {}, flow={"verdict": "fixed"})))
                    self.assertEqual(len(listed.findings), len(now.findings) + 3)
                else:
                    # JavaScript and TypeScript: a "fixed" answer takes nothing off the list and marks nothing
                    self.assertNotIn("flow_fixed", now.set_aside)
                    for rule in RULES:
                        self.assertEqual(as_dicts(at(now, rule, fixed[rule])), as_dicts(at(today, rule, fixed[rule])))
                    self.assertEqual(as_dicts(listed.findings), as_dicts(now.findings))

    def test_bound_sanitised_and_unknown_are_reported_as_today(self):
        for lang, text, lines, today, now in self.cases():
            for (rule, what), piece in sorted(lines.items()):
                if what not in ("bound", "sanitised", "unknown"):
                    continue
                with self.subTest(lang=lang, rule=rule, what=what):
                    line = line_of(text, piece)
                    self.assertEqual(len(at(today, rule, line)), 1)
                    self.assertEqual(as_dicts(at(now, rule, line)), as_dicts(at(today, rule, line)))
                    self.assertEqual(as_dicts(at(self.scan(set_aside_fixed_text=False), rule, line)),
                                     as_dicts(at(today, rule, line)))

    def test_bound_is_no_proof_in_any_language(self):
        for lang, verdicts in jh_flowwire.PROOF_VERDICTS.items():
            self.assertNotIn("bound", verdicts, lang)
        self.assertEqual(sorted(jh_flowwire.PROOF_VERDICTS), sorted(jh_flowwire.LANGS))

    def test_one_reading_for_a_file_however_many_rules_ask(self):
        calls = self.count_readings()
        for lang, (name, text, lines) in CASES.items():
            del calls[:]
            for path in self.root.iterdir():
                path.unlink()
            self.write(name, text)
            self.scan(rule_ids=None)
            self.assertEqual(calls, [name], lang)


class FixedLiteralNote(Folder):
    """A finding the pattern rates as a fixed literal stays listed: a fixed-text proof confirms its claim."""

    def test_a_fixed_literal_note_stays_listed(self):
        text = ("import os, subprocess\n"
                "os.system('make clean')\n"
                "subprocess.run('make check 2>&1 | tail -3', shell=True)\n")
        before, after = self.both("tool.py", text)
        lines = sorted(f.line for f in before.findings if f.rule == "JH103")
        self.assertTrue(lines)
        self.assertTrue(all(jh_flowwire.LITERAL_NOTE in f.message for f in before.findings if f.rule == "JH103"))
        self.assertEqual(sorted(f.line for f in after.findings if f.rule == "JH103"), lines)
        self.assertFalse((after.set_aside or {}).get("flow_fixed"))


class ShellKeywordOnALaterLine(Folder):
    """JH103 found by `shell=True` on a later line of a call that runs over several: the call's own keyword one
    parenthesis deep (strings and comments blanked) ties the finding to that call, and the call's fixed text sets
    it aside. A keyword of another call, a call that runs request text, or any doubt keeps it."""

    HEAD = "import os, subprocess\nfrom flask import request\nCMD = 'make check'\n"
    CASES = [
        ("own keyword", "def f():\n    subprocess.run(\n        CMD,\n        cwd='.',\n        shell=True)\n", "gone"),
        ("on the text's line", "def f():\n    subprocess.run(\n        CMD, shell=True)\n", "gone"),
        ("comment with brackets", "def f():\n    subprocess.run(  # ) (\n        CMD,  # )\n        shell=True)\n",
         "gone"),
        ("a call before it on the line", "def f():\n    x = 'é'; subprocess.run(\n        CMD,\n        shell=True)\n",
         "gone"),
        ("a callback before it", "def f(c):\n    subprocess.run(\n        CMD,\n        preexec_fn=lambda: None,\n"
         "        shell=True)\n", "gone"),
        ("another call's keyword", "def f(c):\n    subprocess.run(\n        CMD,\n        env=helper(c,\n"
         "            shell=True))\n", "kept"),
        ("a bracket in a string", "def f(c):\n    subprocess.run(\n        CMD,\n        env=helper(')', c,\n"
         "            shell=True))\n", "kept"),
        ("request text", "def f():\n    subprocess.run(\n        request.args['c'],\n        shell=True)\n", "kept"),
        ("another call starts between", "def f(c):\n    x = subprocess.run(\n        CMD) or subprocess.run(\n"
         "        c,\n        shell=True)\n", "kept"),
        ("a space before the parenthesis", "def f():\n    subprocess.run (\n        CMD,\n        shell=True)\n", "kept"),
        ("closed before it", "def f(c):\n    subprocess.run(\n        CMD)\n    helper(c,\n        shell=True)\n", "kept"),
        # found by another of the rule's patterns, a call the reading does not know, inside the call
        ("another pattern inside it", "import commands\ndef f(c):\n    subprocess.run(\n        CMD,\n"
         "        env=commands.getoutput(c),\n        shell=True)\n", "kept:commands.getoutput"),
        ("a pattern the reading does not know", "def f(c):\n    subprocess.run(\n        CMD,\n"
         "        env=execSync(c),\n        shell=True)\n", "kept:execSync"),
        # what it hands back, joined to other text, is not the text it runs
        ("text built around it", "def f():\n    out = 'x' + subprocess.check_output(\n        CMD,\n        shell=True)\n",
         "gone"),
    ]

    def test_each(self):
        for name, body, want in self.CASES:
            with self.subTest(case=name):
                for path in self.root.iterdir():
                    path.unlink()
                text = self.HEAD + body
                want, _, piece = want.partition(":")
                line = line_of(text, piece or "shell=True")
                before, after = self.both("tool.py", text)
                self.assertTrue(at(before, "JH103", line), name)
                self.assertEqual("gone" if not at(after, "JH103", line) else "kept", want)

    def test_a_line_with_other_letters_before_the_call(self):
        # the reading counts UTF-8 bytes, the scan characters: the same call either way
        for text, want in (("import subprocess\nCMD = 'ls'\nprint('éééé'); subprocess.run(CMD, shell=True)\n", "gone"),
                           ("import subprocess\nfrom flask import request\nprint('éééé'); "
                            "subprocess.run(request.args['c'], shell=True)\n", "kept"),
                           # counted in bytes, the call would start 25 places on: inside `wrap`, whose keyword
                           # it is, and the outer call's fixed text would set aside the wrapper's finding
                           ("import subprocess\nfrom wrappers import wrap\nCMD = 'ls'\ndef f(c):\n    print('"
                            + "é" * 25 + "'); subprocess.run(CMD, env=wrap(c, shell=True))\n", "kept")):
            with self.subTest(want=want):
                for path in self.root.iterdir():
                    path.unlink()
                line = line_of(text, "shell=True")
                before, after = self.both("tool.py", text)
                self.assertTrue(at(before, "JH103", line))
                self.assertEqual("gone" if not at(after, "JH103", line) else "kept", want)


class Medium(Folder):
    def test_medium_confidence_changes_nothing(self):
        for lang, name, text in (("python", "app.py", PY_MEDIUM), ("js", "app.js", JS_MEDIUM), ("ts", "app.ts", JS_MEDIUM)):
            with self.subTest(lang=lang):
                got = (jh_flow.analyse_python if lang == "python" else jh_flow.analyse_js)(text, name)
                said = {(s.verdict, s.confidence) for s in got.sinks}
                self.assertTrue({("request", "medium"), ("fixed", "medium")} <= said, said)
                self.assertNotIn("high", {s.confidence for s in got.sinks})
                for path in self.root.iterdir():
                    path.unlink()
                today, now = self.both(name, text)
                self.assertTrue(today.findings)
                self.assertEqual(as_dicts(now.findings), as_dicts(today.findings))
                self.assertEqual(now.set_aside, today.set_aside)
                self.assertEqual(as_dicts(self.scan(set_aside_fixed_text=False).findings), as_dicts(today.findings))

    def test_a_method_known_by_name_alone_is_never_high(self):
        # the tables left out of the word check (jh_flowwire.sink_requirements) give "medium" and no more
        for lang in ("python", "js"):
            tables = jh_flowcore.LANGS[lang]
            names = sorted(set(getattr(tables, "MEDIUM_SQL_METHODS", ())) | {
                k for k, v in (getattr(tables, "NAMED_SINK_METHODS", None) or {}).items() if v[0] is not None})
            self.assertTrue(names, lang)
            for name in names:
                if lang == "python":
                    text = ("from flask import Flask, request\napp = Flask(__name__)\n@app.route('/a')\n"
                            "def a(db):\n    db.%s('SELECT a FROM t WHERE a = ' + request.args['x'])\n" % name)
                    got = jh_flow.analyse_python(text, "a.py")
                else:
                    text = ("const app = require('express')();\nconst db = require('./db');\n"
                            "app.get('/a', (req, res) => {\n  db.%s('SELECT a FROM t WHERE a = ' + req.query.x);\n});\n"
                            % name)
                    got = jh_flow.analyse_js(text, "a.js")
                self.assertTrue(got.analysed)
                self.assertEqual({s.confidence for s in got.sinks}, {"medium"}, (lang, name))


class NotRead(Folder):
    """Files the reading is not asked about, or cannot analyse: everything as today."""

    def unchanged(self, expect_findings=True):
        today, now = self.today(), self.scan()
        if expect_findings:
            self.assertTrue(today.findings)
        self.assertEqual(as_dicts(now.findings), as_dicts(today.findings))
        self.assertEqual(now.set_aside, today.set_aside)
        return now

    def test_a_file_over_the_size_limit(self):
        calls = self.count_readings()
        for lang, (name, text, lines) in CASES.items():
            with self.subTest(lang=lang):
                for path in self.root.iterdir():
                    path.unlink()
                mark = "#" if lang == "python" else "//"
                pad = (mark + " " + "padding " * 12 + "\n") * (jh_flowwire.MAX_BYTES // 99 + 1)
                self.write(name, text + pad)
                self.assertGreater(os.path.getsize(str(self.root / name)), jh_flowwire.MAX_BYTES)
                self.unchanged()
                self.assertEqual(calls, [])
                # one byte counts as one: a file of few characters and many bytes is over the limit too
                self.write(name, text + mark + " " + "é" * (jh_flowwire.MAX_BYTES // 2 + 1) + "\n")
                self.unchanged()
                self.assertEqual(calls, [])
        self.assertEqual(jh_flowwire.MAX_BYTES, 1000000)

    def test_a_file_just_under_the_size_limit_is_read(self):
        calls = self.count_readings()
        name, text, lines = CASES["python"]
        pad = "# " + "p" * 97 + "\n"
        self.write(name, text + pad * ((jh_flowwire.MAX_BYTES - len(text)) // len(pad)))
        self.assertLessEqual(os.path.getsize(str(self.root / name)), jh_flowwire.MAX_BYTES)
        now = self.scan()
        self.assertEqual(calls, [name])
        self.assertEqual(now.set_aside.get("flow_fixed"), {"JH102": 1, "JH103": 1, "JH104": 1})

    def test_a_minified_file(self):
        calls = self.count_readings()
        text = JS + "var a=1;" * 2000 + "\n"
        self.write("dist/app.min.js", text)
        (sf,) = self.sources()
        self.assertIn("minified", sf.kinds)
        self.assertFalse(jh_flowwire.wanted(sf))
        self.assertIsNone(jh_flowwire.reading(sf))
        for rule in jh_rules.RULES:
            if rule.id in RULES:
                self.assertEqual(jh_flowwire.apply(sf, rule, []), [])
        self.unchanged(expect_findings=False)
        self.assertEqual(calls, [])
        # the same text under a name that is no build output is read
        self.write("src/app.js", text)
        self.assertTrue(jh_flowwire.wanted(self.sources()[1]))

    def test_a_file_the_reading_cannot_analyse(self):
        calls = self.count_readings()
        broken = PY + "\ndef broken(:\n    pass\n"
        self.assertFalse(jh_flow.analyse_python(broken, "app.py").analysed)
        self.write("app.py", broken)
        self.unchanged()
        self.assertEqual(calls[1:], ["app.py"])

    def test_a_reading_that_says_it_did_not_analyse_or_raises(self):
        refused = jh_flowcore.Result(False, "over a limit: for the test")
        # a result that names proofs and says it was not analysed is not used either
        real = jh_flow.analyse_python(PY, "app.py"), jh_flow.analyse_js(JS, "app.js")
        half = [jh_flowcore.Result(False, "half done", r.sinks, r.builds) for r in real]

        def boom(source, path="", **kw):
            raise RuntimeError("the reading broke")
        for lang, (name, text, lines) in CASES.items():
            for label, stand_in in (("refused", lambda s, p="", **kw: refused),
                                    ("half", lambda s, p="", lang=lang, **kw: half[0 if lang == "python" else 1]),
                                    ("raises", boom)):
                with self.subTest(lang=lang, how=label):
                    for path in self.root.iterdir():
                        path.unlink()
                    self.write(name, text)
                    saved = jh_flow.analyse_python, jh_flow.analyse_js
                    jh_flow.analyse_python = jh_flow.analyse_js = stand_in
                    try:
                        self.unchanged()
                    finally:
                        jh_flow.analyse_python, jh_flow.analyse_js = saved

    def test_a_file_whose_lines_the_two_would_count_differently(self):
        # JavaScript also ends a line at U+2028 and U+2029, where the scan counts none: line numbers would not agree, so
        # such a file is not read
        calls = self.count_readings()
        for lang, (name, text, lines) in CASES.items():
            marks = ([] if lang == "python" else [" ", " "])
            for mark in marks:
                with self.subTest(lang=lang, mark=repr(mark)):
                    for path in self.root.iterdir():
                        path.unlink()
                    first, rest = text.split("\n", 1)
                    self.write(name, first + "\n" + ("# a" if lang == "python" else "// a") + mark + "b\n" + rest,
                               newline="")
                    (sf,) = self.sources()
                    self.assertFalse(jh_flowwire.wanted(sf))
                    self.unchanged()
                    self.assertEqual(calls, [])
        # Windows line ends are lines to both
        self.write("app.py", PY.replace("\n", "\r\n"), newline="")
        for path in self.root.iterdir():
            if path.name != "app.py":
                path.unlink()
        (sf,) = self.sources()
        self.assertTrue(jh_flowwire.wanted(sf))

    def test_other_languages_and_other_rules_are_never_read(self):
        calls = self.count_readings()
        self.write("app.rb", 'system("ls " + params[:x])\nActiveRecord::Base.connection.execute("SELECT a FROM t WHERE a = " + params[:x])\n')
        self.write("App.java", 'class App { void a(String x) throws Exception { Runtime.getRuntime().exec("ls " + x); } }\n')
        today, now = self.today(rule_ids=None), self.scan(rule_ids=None)
        self.assertEqual(as_dicts(now.findings), as_dicts(today.findings))
        self.assertEqual(calls, [])
        # a Python file scanned for other rules only
        self.write("app.py", PY)
        self.scan(rule_ids={"JH101", "JH105", "JH201"})
        self.assertEqual(calls, [])


class WordCheck(Folder):
    """Which files with no pattern finding are read: only those that hold the words of a sink."""

    def test_every_entry_of_the_sink_tables_gives_a_word(self):
        for lang in ("python", "js", "ts"):
            tables = jh_flowcore.LANGS[lang]
            entries = jh_flowwire.sink_requirements(lang)
            for entry, word, groups in entries:
                self.assertTrue(word and re.match(r"[A-Za-z_$][\w$]*$", word), (lang, entry, word))
                for group in groups or ():
                    self.assertTrue(group, (lang, entry))
                    for piece in group:
                        self.assertTrue(re.match(r"[A-Za-z_$][\w$]*$", piece), (lang, entry, piece))
                self.assertIn(word, jh_flowwire.REQUIREMENTS[lang], (lang, entry))
            named = {entry for entry, _, _ in entries}
            read = set(jh_flowwire.RULE_KIND.values())
            for ref, spec in tables.SINK_FUNCS.items():
                if spec["kind"] not in read:
                    # a kind no rule reports: no word of it makes a file worth reading
                    self.assertNotIn("SINK_FUNCS %s" % ref, named, lang)
                    continue
                self.assertIn("SINK_FUNCS %s" % ref, named, lang)
            for typ, method in tables.SINK_METHODS:
                self.assertIn("SINK_METHODS %s.%s" % (typ, method), named, lang)
            for key, how in (getattr(tables, "TAG_TYPES", None) or {}).items():
                if how[2]:
                    self.assertTrue(any(e.startswith("TAG_TYPES %s" % (key if isinstance(key, str) else "%s.%s" % key))
                                        for e in named), (lang, key))
            for method in getattr(tables, "TEXT_CLAUSE_METHODS", ()):
                self.assertIn("TEXT_CLAUSE_METHODS %s" % method, named, lang)
            for method in getattr(tables, "DJANGO_MANAGER_SINKS", ()):
                self.assertIn("DJANGO_MANAGER_SINKS %s" % method, named, lang)
            # a table of sinks this module does not know would be a sink no file is read for
            sink_tables = {n for n in jh_flowcore.TABLE_DEFAULTS if "SINK" in n or n in ("TAGS", "TAG_TYPES")}
            self.assertEqual(sink_tables - {"SINK_FUNCS", "SINK_METHODS", "TAG_TYPES", "TAGS", "DJANGO_MANAGER_SINKS",
                                            "NAMED_SINK_METHODS", "MEDIUM_SQL_METHODS", "NAMED_TAGS"}, set(), lang)

    def test_a_type_given_in_the_readings_code_is_known_here(self):
        # a sink's receiver type that no table makes is asked for by the method's name alone, unless the reading's
        # code makes it: those are listed in CODE_TYPES with the module that brings them in
        receivers = set()
        for lang in ("python", "js"):
            tables = jh_flowcore.LANGS[lang]
            receivers |= {typ for typ, _ in tables.SINK_METHODS}
            receivers |= {k if isinstance(k, str) else k[0] for k in (getattr(tables, "TAG_TYPES", None) or {})}
        receivers.add(jh_flowwire.TEXT_CLAUSE_TYPE)
        in_code = set()
        for name in ("jh_flowcore.py", "jh_flow.py", "jh_pylower.py", "jh_jslower.py"):
            with open(os.path.join(SCRIPTS, name), encoding="utf-8") as fh:
                in_code |= set(re.findall(r"""\btyp\s*=\s*["']([\w.$]+)["']""", fh.read()))
        self.assertIn(jh_flowwire.TEXT_CLAUSE_TYPE, in_code)
        self.assertEqual((in_code & receivers) - set(jh_flowwire.CODE_TYPES), set())

    def test_every_case_with_a_sink_passes(self):
        for lang, (name, text, lines) in CASES.items():
            self.write(name, text)
        self.write("medium.py", PY_MEDIUM)
        for sf in self.sources():
            self.assertTrue(jh_flowwire.may_hold_sink(sf), sf.rel)

    def test_a_file_with_no_word_of_a_sink_is_not_read(self):
        calls = self.count_readings()
        self.write("plain.py", "import json\n\ndef total(rows):\n    return sum(r['n'] for r in rows)\n")
        self.write("plain.js", "export function total(rows) {\n  return rows.reduce((a, r) => a + r.n, 0);\n}\n")
        self.write("plain.ts", "export function total(rows: number[]): number {\n  return rows.length;\n}\n")
        # the words in prose do not count: a comment or a sentence in a string names nothing
        self.write("prose.py", '"""Never call eval or os.system on a request, nor subprocess.run."""\n'
                               "# db.execute(query) would be wrong here\nNOTE = 'use sqlite3 and cursor.execute with care'\n")
        self.scan(rule_ids=None)
        self.assertEqual(calls, [])
        for sf in self.sources():
            self.assertFalse(jh_flowwire.may_hold_sink(sf), sf.rel)

    def test_a_file_with_the_words_and_no_pattern_finding_is_read(self):
        calls = self.count_readings()
        self.write("only_new.py", "import sqlite3\nfrom flask import Flask, request\napp = Flask(__name__)\n"
                                  "db = sqlite3.connect('x.db')\n\n@app.route('/a')\ndef a():\n"
                                  "    return str(db.execute(request.args['q']).fetchall())\n")
        today, now = self.today(), self.scan()
        self.assertEqual(today.findings, [])
        self.assertEqual([(f.rule, f.line, flow_of(f)["verdict"]) for f in now.findings], [("JH104", 8, "request")])
        self.assertEqual(calls, ["only_new.py"])

    def test_a_name_written_as_a_string_counts(self):
        # a module asked for by a string, and an attribute fetched by name, are how a sink can be written
        self.write("a.js", "const run = require('child_process')['exec'];\n")
        self.write("b.py", "import importlib\nrun = getattr(importlib.import_module('os'), 'system')\n")
        self.write("c.ts", "import('node:vm').then((m) => m.runInNewContext);\n")
        for sf in self.sources():
            self.assertTrue(jh_flowwire.may_hold_sink(sf), sf.rel)

    def test_a_file_with_a_pattern_finding_is_read_whatever_its_words(self):
        calls = self.count_readings()
        real = jh_flowwire.may_hold_sink
        jh_flowwire.may_hold_sink = lambda sf: False
        self.addCleanup(lambda: setattr(jh_flowwire, "may_hold_sink", real))
        name, text, lines = CASES["python"]
        self.write(name, text)
        now = self.scan()
        self.assertEqual(calls, [name])
        self.assertEqual(now.set_aside.get("flow_fixed"), {"JH102": 1, "JH103": 1, "JH104": 1})


class Stub(object):
    """A sink or a build as the reading gives it, for the matching rules the reading's own answers cannot show."""

    def __init__(self, line, col=0, end_line=None, verdict="fixed", confidence="high", kind=None, trace=None, **more):
        self.line, self.col, self.end_line = line, col, end_line or line
        self.verdict, self.confidence, self.kind = verdict, confidence, kind
        self.trace = trace if trace is not None else [(line, "")]
        self.callee = "stub"
        for key, value in more.items():
            setattr(self, key, value)


class Matching(Folder):
    """Which finding a proof belongs to."""

    def stubbed(self, name, text, sinks, builds, **options):
        """The scan of one file with the reading's answer given here."""
        self.write(name, text)
        answer = jh_flowcore.Result(True, "", sinks, builds)
        saved = jh_flow.analyse_python, jh_flow.analyse_js
        jh_flow.analyse_python = jh_flow.analyse_js = lambda source, path="", **kw: answer
        try:
            return self.today(**options), self.scan(**options)
        finally:
            jh_flow.analyse_python, jh_flow.analyse_js = saved

    SQL = ("import sqlite3\ndb = sqlite3.connect('x.db')\n"
           "db.execute(\n"                                              # 3
           "    'SELECT a FROM t WHERE a = %s' % one,\n"                # 4
           "    done=lambda rows: db.execute('SELECT b FROM t WHERE a = ' + str(rows)))\n"   # 5
           "q = 'SELECT c FROM t WHERE a = ' + '1'\n"                   # 6
           "db.execute(q)\n")                                           # 7

    def lines(self, result, rule="JH104"):
        return [f.line for f in result.findings if f.rule == rule]

    def test_a_call_over_several_lines_stands_only_for_its_own_lines(self):
        sink = Stub(3, 0, 5, kind="sql")
        today, now = self.stubbed("app.py", self.SQL, [sink], [Stub(4, 4)])
        self.assertEqual(self.lines(today), [4, 5, 6])
        # line 4 is not the line the call starts on, and the reading has not said where the text is: kept
        self.assertEqual(self.lines(now), [4, 5, 6])
        # with the lines of the text given, the finding on them goes, and the one in the callback stays
        sink = Stub(3, 0, 5, kind="sql", text_line=4, text_end_line=4)
        today, now = self.stubbed("app.py", self.SQL, [sink], [Stub(4, 4)])
        self.assertEqual(self.lines(now), [5, 6])
        self.assertEqual(now.set_aside.get("flow_fixed"), {"JH104": 1})

    def test_one_doubt_on_the_line_keeps_the_finding(self):
        text = "import sqlite3\ndb = sqlite3.connect('x.db')\ndb.execute('SELECT a FROM t WHERE a = ' + '1')\n"
        col = text.split("\n")[2].index("'SELECT")
        for label, sinks, builds, gone in (
                ("all fixed", [Stub(3, kind="sql")], [Stub(3, col)], True),
                ("a medium sink", [Stub(3, kind="sql", confidence="medium")], [Stub(3, col)], False),
                ("a medium build", [Stub(3, kind="sql")], [Stub(3, col, confidence="medium")], False),
                ("an unknown build", [Stub(3, kind="sql")], [Stub(3, col), Stub(3, col + 4, verdict="unknown")], False),
                ("a second sink, unknown", [Stub(3, kind="sql"), Stub(3, 3, kind="sql", verdict="unknown")],
                 [Stub(3, col)], False),
                ("a sanitised sink", [Stub(3, kind="sql", verdict="sanitised")], [Stub(3, col)], False),
                ("a bound sink", [Stub(3, kind="sql", verdict="bound")], [Stub(3, col)], False),
                ("a request build", [Stub(3, kind="sql")], [Stub(3, col, verdict="request")], False),
                ("a sink around it, unknown", [Stub(3, kind="sql"), Stub(1, 0, 3, kind="sql", verdict="unknown")],
                 [Stub(3, col)], False),
                ("a call that starts after the finding", [Stub(3, 30, kind="sql")], [Stub(3, col)], False),
                ("a sink of another kind only", [Stub(3, kind="command")], [], False),
                ("a sink of another kind, unknown, beside it", [Stub(3, kind="sql"), Stub(3, kind="command",
                                                                                         verdict="unknown")],
                 [Stub(3, col)], True)):
            with self.subTest(case=label):
                today, now = self.stubbed("app.py", text, sinks, builds)
                self.assertEqual(self.lines(today), [3])
                self.assertEqual(self.lines(now), [] if gone else [3])
                if not gone:
                    self.assertEqual(as_dicts(now.findings), as_dicts(today.findings))

    def test_the_finding_must_be_in_the_call(self):
        # two statements on a line: the fixed call is the second, the finding stands for the first
        text = ("import sqlite3\ndb = sqlite3.connect('x.db')\n"
                "note('SELECT a FROM t WHERE a = %s' % who); db.execute('SELECT 1')\n")
        col = text.split("\n")[2].index("db.execute")
        today, now = self.stubbed("app.py", text, [Stub(3, col, kind="sql")], [])
        self.assertEqual(self.lines(today), [3])
        self.assertEqual(self.lines(now), [3])
        # and the other way round: the call ends before the finding
        text = ("import sqlite3\ndb = sqlite3.connect('x.db')\n"
                "db.execute('SELECT 1'); note('SELECT a FROM t WHERE a = %s' % who)\n")
        today, now = self.stubbed("app.py", text, [Stub(3, 0, kind="sql")], [])
        self.assertEqual(self.lines(today), [3])
        self.assertEqual(self.lines(now), [3])
        # another expression after the call, with no statement's end between them
        text = ("import sqlite3\ndb = sqlite3.connect('x.db')\n"
                "db.execute('SELECT 1') if quiet else note('SELECT a FROM t WHERE a = %s' % who)\n")
        today, now = self.stubbed("app.py", text, [Stub(3, 0, kind="sql")], [])
        self.assertEqual(self.lines(today), [3])
        self.assertEqual(self.lines(now), [3])
        # a call made on what another call returns is one call's name
        text = ("import sqlite3\n\nopen_db().cursor().execute('SELECT a FROM t WHERE a = ' + '1')\n")
        today, now = self.stubbed("app.py", text, [Stub(3, 0, kind="sql")], [])
        self.assertEqual(self.lines(today), [3])
        self.assertEqual(self.lines(now), [])

    def test_a_command_or_code_finding_must_name_the_call(self):
        text = "import os, subprocess\nos.system(pick(subprocess.call('ls -l ' + '/x', shell=True)))\n"
        # the reading knows the outer call and says it is fixed; the finding is on the inner one
        today, now = self.stubbed("app.py", text, [Stub(2, 0, kind="command")], [])
        inner = [f for f in today.findings if f.rule == "JH103"]
        self.assertTrue(inner)
        self.assertEqual(as_dicts(now.findings), as_dicts(today.findings))
        # on the call itself it goes
        text = "import os, subprocess\nsubprocess.call('ls -l ' + '/x', shell=True)\n"
        today, now = self.stubbed("app.py", text, [Stub(2, 0, kind="command")], [])
        self.assertEqual(self.lines(today, "JH103"), [2])
        self.assertEqual(self.lines(now, "JH103"), [])

    def test_text_built_around_a_command_or_code_call_is_not_its_text(self):
        text = "import subprocess\ncmd = 'ls'\nout = 'r: ' + subprocess.check_output(cmd, shell=True)\n"
        line = text.split("\n")[2]
        call, outer = line.index("subprocess"), line.index("'r: '")
        sink = Stub(3, call, kind="command", end_col=len(line))
        for label, builds, gone in (
                ("built around the call, unknown", [Stub(3, outer, verdict="unknown", end_col=len(line))], True),
                ("built around the call, request", [Stub(3, outer, verdict="request", end_col=len(line))], True),
                ("begins at the call, unknown", [Stub(3, call, verdict="unknown", end_col=len(line))], False),
                ("inside the call, unknown", [Stub(3, call + 24, verdict="unknown", end_col=call + 27)], False),
                ("before the call, ends inside it", [Stub(3, outer, verdict="unknown", end_col=len(line) - 2)],
                 False),
                ("its end not known", [Stub(3, outer, verdict="unknown")], False)):
            with self.subTest(case=label):
                today, now = self.stubbed("app.py", text, [sink], builds)
                self.assertEqual(self.lines(today, "JH103"), [3])
                self.assertEqual(self.lines(now, "JH103"), [] if gone else [3])
        # the call's own end not known: kept
        today, now = self.stubbed("app.py", text, [Stub(3, call, kind="command")],
                                  [Stub(3, outer, verdict="unknown", end_col=len(line))])
        self.assertEqual(self.lines(now, "JH103"), [3])
        # a second sink of the kind on the line that is not fixed still keeps it
        today, now = self.stubbed("app.py", text, [sink, Stub(3, 0, kind="command", verdict="unknown",
                                                              end_col=len(line))],
                                  [Stub(3, outer, verdict="unknown", end_col=len(line))])
        self.assertEqual(self.lines(now, "JH103"), [3])
        # JH104 names text anywhere in the call: a build around its call still counts
        text = "import sqlite3\ndb = sqlite3.connect('x.db')\nn = 1 + db.execute('SELECT a FROM t WHERE a = ' + '1')\n"
        line = text.split("\n")[2]
        call = line.index("db.execute")
        today, now = self.stubbed("app.py", text, [Stub(3, call, kind="sql", end_col=len(line))],
                                  [Stub(3, line.index("'SELECT")), Stub(3, 4, verdict="unknown", end_col=len(line))])
        self.assertEqual(self.lines(today), [3])
        self.assertEqual(self.lines(now), [3])

    def test_code_run_inside_text_built_around_it(self):
        text = ("def page():\n"
                "    out = ''\n"
                "    src = '1 + 2'\n"
                "    out += (\n"
                "        eval(src)\n"                                  # 5
                "    )\n"
                "    return out\n")
        today, now = self.both("app.py", text)
        self.assertEqual(self.lines(today, "JH102"), [5])
        self.assertEqual(self.lines(now, "JH102"), [])
        self.assertEqual(now.set_aside.get("flow_fixed"), {"JH102": 1})
        # the reading has the text built around the call, and it is not fixed
        res = jh_flow.analyse_python(text, "app.py")
        self.assertTrue(any(b.line == 4 and b.end_line == 6 and b.verdict != "fixed" for b in res.builds))
        # with what it runs taken from the caller, it stays
        text = text.replace("def page():", "def page(src):").replace("    src = '1 + 2'\n", "")
        (self.root / "app.py").unlink()
        today, now = self.both("app.py", text)
        self.assertEqual(self.lines(now, "JH102"), self.lines(today, "JH102"))
        self.assertTrue(self.lines(now, "JH102"))

    def test_text_built_apart_from_its_call_needs_the_call_tied_to_it(self):
        text = ("import sqlite3\ndb = sqlite3.connect('x.db')\n"
                "q = 'SELECT c FROM t WHERE a = ' + '1'\ndb.execute(q)\n")
        build = Stub(3, 4)
        for label, sinks, gone in (
                ("no sink names the build's line", [Stub(4, kind="sql")], False),
                ("the sink names it and is fixed", [Stub(4, kind="sql", trace=[(3, ""), (4, "")])], True),
                ("the sink names it and is unknown", [Stub(4, kind="sql", verdict="unknown", trace=[(3, ""), (4, "")])],
                 False),
                ("one of two sinks that name it is medium",
                 [Stub(4, kind="sql", trace=[(3, ""), (4, "")]),
                  Stub(9, kind="sql", confidence="medium", trace=[(3, ""), (9, "")])], False),
                ("no sink at all", [], False)):
            with self.subTest(case=label):
                today, now = self.stubbed("app.py", text, sinks, [build])
                self.assertEqual(self.lines(today), [3])
                self.assertEqual(self.lines(now), [] if gone else [3])

    def test_text_built_on_the_lines_above_its_call_carries_the_proof_once(self):
        # the shape of the recall case ts-JH104-03: the pattern reports the text, the reading the call below it
        text = ('import type { Request, Response } from "express";\nimport mysql from "mysql2/promise";\n'
                'const pool = mysql.createPool("");\n'
                "export async function report(req: Request, res: Response): Promise<void> {\n"
                "  const from = req.query.from as string;\n"
                "  const sql =\n"
                "    'SELECT day, SUM(total) FROM sales ' +\n"
                "    \"WHERE created_at > '\" + from + \"' \" +\n"
                "    'GROUP BY day';\n"
                "  const [rows] = await pool.query(sql);\n"
                "  res.json(rows);\n}\n")
        today, now = self.both("report.ts", text)
        self.assertEqual(len(today.findings), 1)
        self.assertEqual(len(now.findings), 1)
        (f,) = now.findings
        self.assertEqual((f.rule, f.line, f.severity), (today.findings[0].rule, today.findings[0].line, "major"))
        self.assertEqual(flow_of(f)["verdict"], "request")
        self.assertEqual([step[0] for step in flow_of(f)["trace"]], [5, 6, 10])
        self.assertTrue(f.message.endswith(SAID + "line 5, line 6, line 10."))

    def test_a_neighbouring_line_does_not_borrow_a_proof(self):
        # the call the patterns miss is next to a finding about something else: each keeps its own
        text = JS.replace('  cp.exec("ls -l /srv");\n', "").replace("  launch(x);\n", '  launch(x);\n  cp.exec("ls -l /srv");\n')
        today, now = self.both("app.js", text)
        new, fixed = line_of(text, "launch(x)"), line_of(text, 'cp.exec("ls -l /srv")')
        self.assertEqual(fixed, new + 1)
        self.assertEqual(as_dicts(at(now, "JH103", fixed)), as_dicts(at(today, "JH103", fixed)))
        self.assertEqual([flow_of(f)["verdict"] for f in at(now, "JH103", new)], ["request"])
        # the same in Python, where the neighbour is taken off the list and not given the sentence
        text = PY.replace('    os.system("ls -l " + "/srv")\n', "").replace("    launch(x)\n",
                                                                         '    launch(x)\n    os.system("ls -l " + "/srv")\n')
        for path in self.root.iterdir():
            path.unlink()
        today, now = self.both("app.py", text)
        self.assertEqual(at(now, "JH103", line_of(text, 'os.system("ls -l " + "/srv")')), [])
        self.assertEqual([flow_of(f)["verdict"] for f in at(now, "JH103", line_of(text, "launch(x)"))], ["request"])

    def test_the_body_of_a_callback_is_not_the_calls_text(self):
        first_reading_only(self)                # (the second reading follows some of these calls to their name, and reports them)
        text = ('const express = require("express");\nconst mysql = require("mysql2");\n'
                'const cp = require("child_process");\nconst utils = require("./utils");\n'
                "const app = express();\nconst db = mysql.createConnection({});\n"
                'app.get("/a", (req, res) => {\n'
                "  const x = req.query.x;\n"
                "  const launch = [cp.exec][0];\n"
                "  launch(x, (err, out) => {\n"                         # 10: the patterns miss it
                '    utils.execSync("ls -l");\n'                         # 11: a finding the reading knows nothing of
                "    res.end(out);\n  });\n"
                '  db.query("SELECT a FROM t WHERE id = ?", [x], (err, rows) => {\n'        # 14: bound
                '    legacy.run("SELECT b FROM t WHERE n = \'" + rows[0].n + "\'");\n'       # 15
                "  });\n"
                "  cp.spawn(x, {\n    shell: true,\n  });\n"            # 17-19: the option is on a later line
                "});\n")
        today, now = self.both("app.js", text)
        self.assertEqual(as_dicts(at(now, "JH103", 11)), as_dicts(at(today, "JH103", 11)))
        self.assertEqual(len(at(today, "JH103", 11)), 1)
        self.assertEqual([flow_of(f)["verdict"] for f in at(now, "JH103", 10)], ["request"])
        self.assertEqual(at(today, "JH103", 10), [])
        self.assertEqual(as_dicts(at(now, "JH104", 15)), as_dicts(at(today, "JH104", 15)))
        self.assertEqual(len(at(today, "JH104", 15)), 1)
        # the finding on a later line of the same call does carry the call's proof, and no second one is added
        spawn = [f for f in now.findings if f.rule == "JH103" and 17 <= f.line <= 19]
        self.assertEqual(len(spawn), 1)
        self.assertEqual(flow_of(spawn[0])["verdict"], "request")
        self.assertEqual(len([f for f in today.findings if f.rule == "JH103" and 17 <= f.line <= 19]), 1)

    def test_a_python_call_over_several_lines(self):
        text = ("import subprocess\nfrom flask import Flask, request\napp = Flask(__name__)\n\n"
                "@app.route('/a')\ndef a():\n    x = request.args.get('x')\n"
                "    subprocess.run(\n        'ls ' + x,\n        shell=True,\n    )\n"     # 8-11
                "    subprocess.run(\n        'ls -l',\n        shell=True,\n    )\n"       # 12-15
                "    return ''\n")
        today, now = self.both("app.py", text)
        self.assertEqual([f.line for f in today.findings], [10, 14])
        # `shell=True` one parenthesis deep in its own call ties line 14 to the call, whose text is fixed
        self.assertEqual([(f.line, (flow_of(f) or {}).get("verdict")) for f in now.findings], [(10, "request")])
        self.assertEqual(now.set_aside.get("flow_fixed"), {"JH103": 1})

    def test_a_proof_on_a_build_alone(self):
        # no sink the reading is sure of, and the text itself is proven to hold request input
        text = PY_MEDIUM.replace("    cursor.execute(x)\n",
                                 "    q = \"SELECT c FROM t WHERE a = '\" + x + \"'\"\n    cursor.execute(q)\n")
        today, now = self.both("app.py", text)
        line = line_of(text, "SELECT c FROM")
        (f,) = at(now, "JH104", line)
        self.assertEqual(flow_of(f)["verdict"], "request")
        self.assertEqual(f.severity, at(today, "JH104", line)[0].severity)
        self.assertEqual(len(now.findings), len(today.findings))

    def test_the_line_beside_text_no_finding_stands_for(self):
        text = "import sqlite3\ndb = sqlite3.connect('x.db')\nrun_sql('SELECT a FROM t WHERE a = %s' % who)\nlater = 1\n"
        col = 8
        # the reading puts the text one line below where the pattern found it: the finding carries its proof
        today, now = self.stubbed("app.py", text, [], [Stub(4, col, verdict="request", trace=[(1, "a"), (4, "b")])])
        self.assertEqual(self.lines(today), [3])
        self.assertEqual([flow_of(f) for f in now.findings], [{"verdict": "request", "trace": [[1, "a"], [4, "b"]]}])
        # two lines away it does not
        today, now = self.stubbed("app.py", text, [], [Stub(5, col, verdict="request")])
        self.assertEqual(as_dicts(now.findings), as_dicts(today.findings))
        # nor when the text beside it has a finding of its own: each line keeps what is its own
        two = ("import sqlite3\ndb = sqlite3.connect('x.db')\nrun_sql('SELECT a FROM t WHERE a = %s' % who)\n"
               "run_sql('SELECT b FROM t WHERE b = %s' % who)\nrun_sql('SELECT c FROM t WHERE c = %s' % who)\n")
        today, now = self.stubbed("app.py", two, [], [Stub(4, col, verdict="request")])
        self.assertEqual(self.lines(today), [3, 4, 5])
        self.assertEqual([(f.line, (flow_of(f) or {}).get("verdict")) for f in now.findings],
                         [(3, None), (4, "request"), (5, None)])
        # and text between two findings lends its proof to one of them only
        gap = two.replace("run_sql('SELECT b FROM t WHERE b = %s' % who)", "pass")
        today, now = self.stubbed("app.py", gap, [], [Stub(4, 0, verdict="request")])
        self.assertEqual([(f.line, (flow_of(f) or {}).get("verdict")) for f in now.findings],
                         [(3, "request"), (5, None)])
        # nor from a sink beside it: a sink no finding stands for becomes a finding of its own
        today, now = self.stubbed("app.py", text, [Stub(4, 0, kind="sql", verdict="request")], [])
        self.assertEqual([(f.line, (flow_of(f) or {}).get("verdict")) for f in now.findings],
                         [(3, None), (4, "request")])


class Sentence(Folder):
    def test_lines_ascending_once_each_and_twelve_at_most(self):
        steps = [(n, "step %d" % n) for n in (30, 4, 4, 17, 9)]
        self.assertEqual(jh_flowwire.sentence(Stub(30, trace=steps)),
                         "Input from the request reaches this text: line 4, line 9, line 17, line 30.")
        many = [(n, "s") for n in range(40, 26, -1)]              # fourteen lines
        self.assertEqual(jh_flowwire.sentence(Stub(40, trace=many)),
                         "Input from the request reaches this text: " + ", ".join("line %d" % n for n in range(27, 39))
                         + " and 2 more.")
        twelve = [(n, "s") for n in range(1, 13)]
        self.assertNotIn("more", jh_flowwire.sentence(Stub(12, trace=twelve)))
        self.assertEqual(jh_flowwire.sentence(Stub(7, trace=[])), "Input from the request reaches this text: line 7.")

    def test_the_trace_is_cut_to_twelve_steps_of_120_characters(self):
        text = "import os\nos.system(cmd)\n"
        long_trace = [(n, "x" * 300) for n in range(1, 21)]
        sink = Stub(2, 0, kind="command", verdict="request", trace=long_trace)
        self.write("app.py", text)
        answer = jh_flowcore.Result(True, "", [sink], [])
        saved = jh_flow.analyse_python
        jh_flow.analyse_python = lambda source, path="", **kw: answer
        try:
            now = self.scan()
        finally:
            jh_flow.analyse_python = saved
        (f,) = now.findings
        trace = flow_of(f)["trace"]
        self.assertEqual(len(trace), 12)
        self.assertEqual([step[0] for step in trace], [1, 2, 3, 4, 5, 14, 15, 16, 17, 18, 19, 20])
        self.assertTrue(all(len(step[1]) <= 120 for step in trace))
        self.assertTrue(f.message.endswith("line 12 and 8 more."))

    def test_a_secret_in_a_traced_line_is_not_repeated(self):
        token = "ghp_" + "A1b2C3d4E5f6G7h8I9j0" + "K1l2M3n4O5p6Q7r8"
        text = ("import os\nfrom flask import Flask, request\napp = Flask(__name__)\n\n@app.route('/a')\ndef a():\n"
                "    x = request.args.get('x') or '%s'\n    os.system('ls ' + x)\n" % token)
        self.write("app.py", text)
        (f,) = [f for f in self.scan().findings if f.rule == "JH103"]
        self.assertEqual(flow_of(f)["verdict"], "request")
        self.assertNotIn(token, json.dumps(dataclasses.asdict(f)))


class DashOnly(Folder):
    """JH103 claims a shell: no finding is made where the reading finds request input only as an element that a
    program, run with no shell, may read as one of its options."""

    APP = ("import subprocess\nfrom flask import Flask, request\napp = Flask(__name__)\n\n"
           "@app.route('/a')\ndef a():\n    x = request.args.get('x')\n%s    return ''\n")

    def jh103(self, body):
        self.write("app.py", self.APP % body)
        return [f.line for f in self.scan().findings if f.rule == "JH103"]

    def stubbed(self, text, sink):
        self.write("app.py", text)
        answer = jh_flowcore.Result(True, "", [sink], [])
        saved = jh_flow.analyse_python
        jh_flow.analyse_python = lambda source, path="", **kw: answer
        try:
            return self.today(), self.scan()
        finally:
            jh_flow.analyse_python = saved

    def test_an_option_is_not_a_shell(self):
        for body in ("    subprocess.run(['git', 'log', x])\n",
                     "    subprocess.check_output(['git', 'log', '--format=%H', x, '--'])\n",
                     "    subprocess.run(['sh', '-c', 'git log \"$1\"', 'sh', x])\n"):
            with self.subTest(body=body):
                self.assertEqual(self.jh103(body), [])

    def test_what_a_shell_or_a_command_option_reads_is_reported(self):
        for body in ("    subprocess.run(['sh', '-c', 'ls ' + x])\n",
                     "    subprocess.run(['git', '-c', x, 'log'])\n",
                     "    subprocess.run(['git', 'clone', '--upload-pack=' + x, 'r'])\n",
                     "    subprocess.run([x, '-l'])\n",
                     "    subprocess.run('git log ' + x, shell=True)\n"):
            with self.subTest(body=body):
                self.assertEqual(self.jh103(body), [8])

    def test_the_recall_file(self):
        with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "recall", "python.json"),
                  encoding="utf-8") as fh:
            cases = json.load(fh)
        (case,) = [c for c in (cases if isinstance(cases, list) else cases["cases"]) if c["id"] == "python-JH103-q2"]
        self.assertEqual((case["rule"], case["expect"]), ("JH103", "quiet"))
        self.write("history.py", "\n".join(case["code"]))
        result = self.scan()
        self.assertEqual([f for f in result.findings if f.rule == "JH103"], [])
        (sink,) = jh_flow.analyse_python("\n".join(case["code"]), "history.py").sinks
        self.assertEqual((sink.verdict, sink.dash), ("request", True))

    def test_only_a_dash_holds_a_new_finding_back(self):
        text = "import subprocess\nsubprocess.run(args)\n"
        for dash, made in ((True, False), (False, True)):
            with self.subTest(dash=dash):
                today, now = self.stubbed(text, Stub(2, 0, kind="command", verdict="request", trace=[(1, ""), (2, "")],
                                                     dash=dash))
                self.assertEqual(today.findings, [])
                self.assertEqual([f.line for f in now.findings if f.rule == "JH103"], [2] if made else [])
        # a reading that gives no such answer at all is read as no
        today, now = self.stubbed(text, Stub(2, 0, kind="command", verdict="request", trace=[(1, ""), (2, "")]))
        self.assertEqual([f.line for f in now.findings if f.rule == "JH103"], [2])

    def test_a_finding_the_patterns_made_there_is_left_and_marked(self):
        text = "import os\nos.system(cmd)\n"
        today, now = self.stubbed(text, Stub(2, 0, kind="command", verdict="request", trace=[(1, ""), (2, "")],
                                             dash=True))
        (before,) = [f for f in today.findings if f.rule == "JH103"]
        (after,) = [f for f in now.findings if f.rule == "JH103"]
        self.assertEqual((after.line, after.title, after.fix), (before.line, before.title, before.fix))
        self.assertEqual(flow_of(after)["verdict"], "request")


class ThroughTheScan(Folder):
    """A finding the reading adds or marks is handled like any other."""

    NEW = ("import sqlite3\nfrom flask import Flask, request\napp = Flask(__name__)\ndb = sqlite3.connect('x.db')\n\n"
           "@app.route('/a')\ndef a():\n    x = request.args.get('x')\n    db.execute(x)%s\n    return ''\n")

    def test_an_ignore_comment_on_a_new_finding(self):
        self.write("app.py", self.NEW % "")
        self.assertEqual([(f.rule, f.line) for f in self.scan().findings], [("JH104", 9)])
        self.write("app.py", self.NEW % "  # jankhunt42: ignore JH104")
        held = self.scan()
        self.assertEqual(held.findings, [])
        self.assertEqual(held.set_aside.get("inline_ignore"), 1)
        self.assertEqual([(f.rule, f.line) for f in self.scan(honor_suppressions=False).findings], [("JH104", 9)])
        self.write("app.py", self.NEW % "  # jankhunt42: ignore JH103")
        self.assertEqual([(f.rule, f.line) for f in self.scan().findings], [("JH104", 9)])

    def test_selection_floor_and_ignored_rules(self):
        self.write("app.py", self.NEW % "")
        self.assertEqual(self.scan(rule_ids={"JH103"}).findings, [])
        self.assertEqual(self.scan(rule_ids=None, categories={"quality"}).findings, [])
        held = self.scan(min_severity="critical")
        self.assertEqual(held.findings, [])
        self.assertEqual(held.set_aside.get("below_floor"), {"major": 1})
        held = self.scan(ignore_rule_ids={"JH104"})
        self.assertEqual(held.findings, [])

    def test_caps_count_new_findings(self):
        self.write("app.py", self.NEW % "\n    db.execute(x + '')\n    db.execute(x * 2)")
        every = self.scan()
        self.assertEqual([f.line for f in every.findings], [9, 10, 11])
        capped = self.scan(max_per_file_rule=1)
        self.assertEqual([f.line for f in capped.findings], [9])
        self.assertEqual(capped.set_aside.get("capped"), 2)

    def test_test_code_and_examples_as_the_patterns_rate_them(self):
        # in test code the patterns report JH102 and JH104 as minor at low confidence, and JH103 as it is anywhere
        text = PY
        today, now = self.both("tests/test_app.py", text)
        for rule in RULES:
            with self.subTest(rule=rule):
                (old,) = at(today, rule, line_of(text, PY_LINES[(rule, "request")]))
                (new,) = at(now, rule, line_of(text, PY_LINES[(rule, "new")]))
                self.assertEqual((new.severity, new.confidence), (old.severity, old.confidence))
                self.assertEqual(new.message.split(SAID)[0], old.message)
        self.assertEqual(at(now, "JH104", line_of(text, "db.execute(x)"))[0].severity, "minor")
        self.assertEqual(at(now, "JH103", line_of(text, "launch(x)"))[0].severity, "major")
        # and in a deliberately vulnerable example, minor with the note every finding there gets
        for path in sorted(self.root.rglob("*.py")):
            path.unlink()
        today, now = self.both("examples/vulnerable-app/app.py", text)
        (old,) = at(today, "JH103", line_of(text, PY_LINES[("JH103", "unknown")]))
        (new,) = at(now, "JH103", line_of(text, "launch(x)"))
        self.assertEqual(old.severity, "minor")
        self.assertEqual((new.severity, new.confidence), (old.severity, old.confidence))
        self.assertTrue(new.message.endswith(" It is in a deliberately vulnerable example."))

    def test_a_fixed_finding_is_counted_only_when_it_would_be_listed(self):
        name, text, lines = CASES["python"]
        self.write(name, text)
        # at the major floor all three fixed findings would be listed, so all three are counted
        held = self.scan(min_severity="major")
        self.assertEqual(held.set_aside.get("flow_fixed"), {"JH102": 1, "JH103": 1, "JH104": 1})
        # under the floor a finding is below the floor, as today, and not counted here
        held = self.scan(min_severity="critical")
        self.assertFalse(held.set_aside.get("flow_fixed"))
        # the floor comes first: it holds back every major finding, the three fixed ones among them
        listed = self.scan(min_severity="major").findings
        self.assertEqual(held.set_aside.get("below_floor"), {"major": len(listed) + 3})
        # a rule set aside is set aside, not counted here
        held = self.scan(ignore_rule_ids={"JH104"})
        self.assertEqual(held.set_aside.get("flow_fixed"), {"JH102": 1, "JH103": 1})
        # an ignore comment comes first, and counts what it counts today
        self.write(name, text.replace('os.system("ls -l " + "/srv")', 'os.system("ls -l " + "/srv")  # jankhunt42: ignore JH103'))
        held = self.scan()
        self.assertEqual(held.set_aside.get("flow_fixed"), {"JH102": 1, "JH104": 1})
        self.assertEqual(held.set_aside.get("inline_ignore"), self.today().set_aside.get("inline_ignore"))
        self.assertTrue(held.set_aside.get("inline_ignore"))

    def test_fixed_findings_past_a_checks_bound_are_counted_the_same(self):
        import jh_checks
        saved = jh_checks.DEBUG_BOUND
        jh_checks.DEBUG_BOUND = 2
        self.addCleanup(lambda: setattr(jh_checks, "DEBUG_BOUND", saved))
        self.write("app.py", "eval('1 + %s' % '2')\n" * 5)
        self.assertEqual(self.today().set_aside.get("capped"), 3)
        held = self.scan()
        self.assertEqual((held.findings, held.set_aside), ([], {"flow_fixed": {"JH102": 5}}))
        listed = self.scan(set_aside_fixed_text=False)
        self.assertEqual(([f.line for f in listed.findings], listed.set_aside), ([1, 2], {"capped": 3}))

    def test_a_mark_someone_else_wrote_is_not_a_proof(self):
        # only JH102, JH103 and JH104 are ever held back, and only by the mark the reading writes
        rule = [r for r in jh_rules.RULES if r.id == "JH101"][0]
        self.write("app.py", "x = 1\n")
        (sf,) = self.sources()
        other = jh_core.make_finding(rule, sf, 1, extra={"flow": {"verdict": "fixed"}})
        self.assertFalse(jh_rules._flow_fixed(other))
        mine = jh_core.make_finding([r for r in jh_rules.RULES if r.id == "JH103"][0], sf, 1,
                                    extra={"flow": {"verdict": "fixed"}})
        self.assertTrue(jh_rules._flow_fixed(mine))
        for verdict in ("request", "bound", "sanitised", "unknown"):
            mine.extra = {"flow": {"verdict": verdict}}
            self.assertFalse(jh_rules._flow_fixed(mine), verdict)


class PathTraversal(Folder):
    """JH113: what the request chose reaches a call that opens, writes, lists or removes files. The reading alone
    reports it (there is no pattern of it to mark), with the reading's other new findings off as shipped. The rule
    itself is not shipped: this module adds it to the rule table (see setUpModule)."""

    HEAD = ("import os, shutil\nfrom pathlib import Path\nfrom flask import Flask, request, abort, send_file\n"
            "from werkzeug.security import safe_join\napp = Flask(__name__)\nBASE = '/srv/files'\n\n"
            "@app.route('/f')\ndef f():\n    name = request.args['name']\n")

    def shipped(self, **options):
        saved = jh_flowwire.NEW_FINDINGS
        jh_flowwire.NEW_FINDINGS = _SHIPPED_NEW
        try:
            options.setdefault("rule_ids", {"JH113"})
            return self.scan(**options)
        finally:
            jh_flowwire.NEW_FINDINGS = saved

    def found(self, body, **options):
        self.write("app.py", self.HEAD + body)
        return [(f.rule, f.line) for f in self.shipped(**options).findings]

    def test_a_request_path_opened_is_reported_with_its_path(self):
        self.write("app.py", self.HEAD + "    return open(os.path.join(BASE, name)).read()\n")
        found = self.shipped().findings
        self.assertEqual([(f.rule, f.line, f.severity) for f in found], [("JH113", 11, "major")])
        self.assertTrue(flow_of(found[0]))

    def test_past_a_test_not_proved_it_is_listed_lower_and_says_so(self):
        head = self.HEAD.replace("app = Flask(__name__)\n", "from .shelf import known, label_fits\napp = Flask(__name__)\n")
        self.write("app.py", head + "    if not label_fits(name):\n        abort(400)\n"
                   "    return open(os.path.join(BASE, name)).read()\n")
        found = self.shipped().findings
        self.assertEqual([(f.rule, f.line, f.severity, f.confidence) for f in found], [("JH113", 14, "minor", "low")])
        self.assertIn("cannot prove", found[0].message)
        self.assertIn("not proved to work", found[0].message)
        self.assertIs(flow_of(found[0]).get("unproved"), True)
        # a gate on the rule's own rating does not count it; one that asks for minor findings does
        # (the gate's own test, jh_core.sev_at_least on each finding's rating: the rule is in no shipped table for
        # a command line to run)
        self.assertFalse(jh_core.sev_at_least(found[0].severity, "major"))
        self.assertTrue(jh_core.sev_at_least(found[0].severity, "minor"))
        # with no test, or a test known to prove nothing, the finding is as before
        for body in ("    return open(os.path.join(BASE, name)).read()\n",
                     "    if not name.endswith('.txt'):\n        abort(400)\n"
                     "    return open(os.path.join(BASE, name)).read()\n"):
            with self.subTest(body=body):
                self.write("app.py", head + body)
                found = self.shipped().findings
                self.assertEqual([(f.rule, f.severity, f.confidence) for f in found], [("JH113", "major", "high")])
                self.assertNotIn("unproved", flow_of(found[0]))
                self.assertNotIn("cannot prove", found[0].message)

    def test_each_kind_of_call(self):
        for body in ("    shutil.rmtree(os.path.join(BASE, name))\n", "    os.remove(BASE + '/' + name)\n",
                     "    (Path(BASE) / name).write_text('x')\n", "    return send_file(os.path.join(BASE, name))\n",
                     "    return os.listdir(os.path.join(BASE, name))\n"):
            with self.subTest(body=body):
                self.assertEqual(self.found(body), [("JH113", 11)])

    def test_a_probe_or_a_change_of_mode_is_not_reported(self):
        # it asks of a path, or changes its mode: none of these reads, writes or removes what is in a file
        for body in ("    return str(os.path.exists(os.path.join(BASE, name)))\n",
                     "    return str(os.path.getsize(os.path.join(BASE, name)))\n",
                     "    os.chmod(os.path.join(BASE, name), 0o644)\n"):
            with self.subTest(body=body):
                self.assertEqual(self.found(body), [])

    def test_kept_in_its_folder_or_not_known_is_not_reported(self):
        for body in ("    p = safe_join(BASE, name)\n    if p is None:\n        abort(404)\n    return open(p).read()\n",
                     "    p = os.path.realpath(os.path.join(BASE, name))\n    if not p.startswith(BASE + os.sep):\n"
                     "        abort(403)\n    return open(p).read()\n",
                     "    return open(os.path.join(os.environ['ROOT'], helper(name))).read()\n"):
            with self.subTest(body=body[:40]):
                self.assertEqual(self.found(body), [])

    def test_only_where_the_request_is_read_in_the_calling_function(self):
        # the request handed to a helper that opens the path, or kept between requests and opened by another
        # handler, or read in an inner function: none is reported; read and opened in one function, it is
        helper = (self.HEAD + "    return show(name)\n\ndef show(n):\n    return open(os.path.join(BASE, n)).read()\n")
        self.write("app.py", helper)
        self.assertEqual([(f.rule, f.line) for f in self.shipped().findings], [])
        kept = (self.HEAD + "    STATE['p'] = os.path.join(BASE, name)\n    return ''\n\nSTATE = {}\n\n"
                "@app.route('/g')\ndef g():\n    return open(STATE['p']).read()\n")
        self.write("app.py", kept)
        self.assertEqual([(f.rule, f.line) for f in self.shipped().findings], [])
        inner = (self.HEAD + "    def go():\n        return open(os.path.join(BASE, name)).read()\n    return go()\n")
        self.write("app.py", inner)
        self.assertEqual([(f.rule, f.line) for f in self.shipped().findings], [])
        self.write("app.py", self.HEAD + "    p = os.path.join(BASE, name)\n    q = p + '.txt'\n"
                                         "    return open(q).read()\n")
        self.assertEqual([(f.rule, f.line) for f in self.shipped().findings], [("JH113", 13)])

    def test_selected_like_any_rule(self):
        body = "    return open(os.path.join(BASE, name)).read()\n"
        self.assertEqual(self.found(body, rule_ids={"JH104"}), [])
        self.assertEqual(self.found(body, ignore_rule_ids={"JH113"}), [])
        self.write("app.py", self.HEAD + body.rstrip("\n") + "  # jankhunt42: ignore JH113\n")
        self.assertEqual(self.shipped().set_aside.get("inline_ignore"), 1)

    def test_javascript_is_not_read_for_it(self):
        self.write("app.js", "const fs = require('fs');\nconst express = require('express');\n"
                             "const app = express();\napp.get('/f', (req, res) => {\n"
                             "  res.send(fs.readFileSync('/srv/' + req.query.name));\n});\n")
        saved = jh_rules.FLOW_LANGS
        jh_rules.FLOW_LANGS = frozenset(("python", "javascript", "typescript"))
        try:
            self.assertEqual(self.shipped().findings, [])
        finally:
            jh_rules.FLOW_LANGS = saved


class Ledger(unittest.TestCase):
    LINE = ("3 finding(s) left out by `--set-aside-fixed-text`, their text read as fixed: JH103 ×2, JH104 ×1; "
            "drop the switch to list them")

    def test_the_line(self):
        lines = jh_render.set_aside_lines({"set_aside": {"flow_fixed": {"JH104": 1, "JH103": 2}}})
        self.assertEqual(lines, [("NOT LISTED", self.LINE)])
        self.assertEqual(jh_render.set_aside_lines({"set_aside": {"flow_fixed": {}}}), [])

    def test_no_new_text_calls_a_finding_safe(self):
        with open(os.path.join(SCRIPTS, "jh_flowwire.py"), encoding="utf-8") as fh:
            module = fh.read()
        strings = " ".join(re.findall(r'"([^"\n]*)"', module.split('"""', 2)[2]))
        for word in ("safe", "verified", "low-risk", "low risk", "harmless", "no risk", "secure"):
            self.assertNotIn(word, strings.lower())
            self.assertNotIn(word, self.LINE.lower())
            self.assertNotIn(word, jh_flowwire.SENTENCE.lower())
            self.assertNotIn(word, jh_flowwire.FIXED_NOTE.lower())
        # it says what the reading can miss, and what is left to do
        self.assertIn("can miss a way in", jh_flowwire.FIXED_NOTE)
        self.assertIn("stays listed: check", jh_flowwire.FIXED_NOTE)


@unittest.skipUnless(shutil.which("git"), "git unavailable")
class CommandLine(unittest.TestCase):
    """The same through the command line: scan, review and passport."""

    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.root = Path(cls.temp.name) / "repo"
        cls.root.mkdir()
        (cls.root / "app.py").write_text(PY, encoding="utf-8")
        subprocess.run(["git", "-C", str(cls.root), "init", "-q"], check=True, capture_output=True)
        cls.fixed = ("3 finding(s) left out by `--set-aside-fixed-text`, their text read as fixed: JH102 ×1, JH103 ×1, "
                     "JH104 ×1")

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def scan(self, *more):
        return run_cli("scan", str(self.root), "--no-config", "--min-severity", "info", "--rule", "JH102", "--rule",
                       "JH103", "--rule", "JH104", *more)

    def test_json(self):
        doc = json.loads(self.scan("--json").stdout)
        self.assertNotIn("flow_fixed", doc["set_aside"])
        source = line_of(PY, SOURCE_LINE["python"])
        by_line = {(f["rule"], f["line"]): f for f in doc["findings"]}
        for rule in RULES:
            line = line_of(PY, PY_LINES[(rule, "request")])
            f = by_line[(rule, line)]
            self.assertEqual(f["extra"]["flow"], {"verdict": "request", "trace": [
                [source, PY.split("\n")[source - 1].strip()], [line, PY.split("\n")[line - 1].strip()]]})
            self.assertTrue(f["message"].endswith(SAID + "line %d, line %d." % (source, line)))
            self.assertEqual(f["severity"], "major")
            # a call the patterns miss is not reported from this reading alone (jh_flowwire.NEW_FINDINGS): the second reading
            # follows two of them to their name, and what it reports claims nothing about where the value comes from
            new = by_line.get((rule, line_of(PY, PY_LINES[(rule, "new")])))
            self.assertEqual(new is None, rule == "JH104")
            self.assertNotIn("flow", (new or {}).get("extra") or {})
            # text proven fixed: listed as the patterns rate it, saying what the reading saw
            f = by_line[(rule, line_of(PY, PY_LINES[(rule, "fixed")]))]
            self.assertEqual((f["extra"]["flow"], f["severity"]), ({"verdict": "fixed"}, "major"))
            self.assertTrue(f["message"].endswith(" " + jh_flowwire.FIXED_NOTE))
            for what in ("sanitised", "unknown"):
                self.assertNotIn("flow", by_line[(rule, line_of(PY, PY_LINES[(rule, what)]))].get("extra") or {})
        # with the switch they are left out and counted, and nothing else is
        held = json.loads(self.scan("--json", "--set-aside-fixed-text").stdout)
        self.assertEqual(held["set_aside"].get("flow_fixed"), {"JH102": 1, "JH103": 1, "JH104": 1})
        self.assertEqual({(f["rule"], f["line"]) for f in doc["findings"]} - {(f["rule"], f["line"]) for f in held["findings"]},
                         {(rule, line_of(PY, PY_LINES[(rule, "fixed")])) for rule in RULES})
        self.assertEqual(len(held["findings"]), len(doc["findings"]) - 3)

    def test_the_ledger_line_in_each_report(self):
        for form in ((), ("--md",), ("--html",)):
            out = self.scan("--no-color", "--set-aside-fixed-text", *form).stdout
            # (the HTML page shows the switch's name without the backquotes)
            self.assertIn(self.fixed.replace("`", ""), out.replace("`", "").replace("&#215;", "×").replace("&times;", "×"), form)
            self.assertIn("drop the switch to list them", out, form)
        sarif = json.loads(self.scan("--sarif", "--set-aside-fixed-text").stdout)
        self.assertIn(self.fixed.replace("`", ""), json.dumps(sarif, ensure_ascii=False).replace("`", ""))
        self.assertNotIn("--set-aside-fixed-text", self.scan("--no-color").stdout)

    def test_each_report_says_what_the_reading_saw(self):
        for form in ((), ("--md",), ("--html",), ("--sarif",), ("--prompt",)):
            with self.subTest(form=form):
                out = " ".join(self.scan("--no-color", *form).stdout.split())
                said = out.count("saw nothing here but text written in the program itself. It can miss a way in, so the "
                                 "finding stays listed")
                # each of the three, once or more: a report that ends with a prompt to paste says it there too
                self.assertGreaterEqual(said, 3)
                self.assertEqual(said % 3, 0)

    def test_the_gate_counts_what_is_listed(self):
        only = Path(self.temp.name) / "only"
        only.mkdir(exist_ok=True)
        (only / "app.py").write_text("eval('1 + %s' % '2')\n", encoding="utf-8")
        args = ("scan", str(only), "--no-config", "--min-severity", "info", "--fail-on", "minor", "--json")
        held = run_cli(*args, "--set-aside-fixed-text")
        self.assertEqual((held.returncode, json.loads(held.stdout)["findings"]), (0, []))
        self.assertEqual(json.loads(held.stdout)["set_aside"]["flow_fixed"], {"JH102": 1})
        listed = run_cli(*args)
        self.assertEqual(listed.returncode, 1)
        self.assertEqual([f["rule"] for f in json.loads(listed.stdout)["findings"]], ["JH102"])

    def test_review_and_its_baseline(self):
        first = Path(self.temp.name) / "first.json"
        proc = run_cli("review", ".", "--min-severity", "info", "--json", cwd=str(self.root))
        first.write_text(proc.stdout, encoding="utf-8")
        doc = json.loads(proc.stdout)
        new = line_of(PY, PY_LINES[("JH104", "request")])
        mine = [f for f in doc["findings"] if (f["rule"], f["line"]) == ("JH104", new)]
        self.assertEqual([f["scope"] for f in mine], ["new"])
        self.assertNotIn("flow_fixed", doc["review"]["set_aside"])
        fixed = {(rule, line_of(PY, PY_LINES[(rule, "fixed")])) for rule in RULES}
        self.assertEqual(fixed - {(f["rule"], f["line"]) for f in doc["findings"]}, set())
        # a baseline that holds the new finding: it is no longer new
        again = json.loads(run_cli("review", ".", "--min-severity", "info", "--baseline", str(first), "--json",
                                   cwd=str(self.root)).stdout)
        self.assertEqual((again["review"]["baseline"]["new"], again["review"]["baseline"]["resolved"]), (0, 0))
        self.assertEqual([f["scope"] for f in again["findings"] if (f["rule"], f["line"]) == ("JH104", new)],
                         ["persisting"])
        # the switch, and the line in the review's own report
        held = json.loads(run_cli("review", ".", "--min-severity", "info", "--set-aside-fixed-text", "--json",
                                  cwd=str(self.root)).stdout)
        self.assertEqual(fixed & {(f["rule"], f["line"]) for f in held["findings"]}, set())
        self.assertEqual(held["review"]["set_aside"].get("flow_fixed"), {"JH102": 1, "JH103": 1, "JH104": 1})
        text = run_cli("review", ".", "--min-severity", "info", "--set-aside-fixed-text", "--md", "--no-color",
                       cwd=str(self.root)).stdout
        self.assertIn(self.fixed + "; drop the switch to list them", text)

    def code_flows(self, sarif):
        """(rule, line) -> the lines of each result's one code flow, or None where it has none."""
        out = {}
        for r in sarif["runs"][0]["results"]:
            line = r["locations"][0]["physicalLocation"]["region"]["startLine"]
            flows = r.get("codeFlows")
            if flows is None:
                out[(r["ruleId"], line)] = None
                continue
            (flow,) = flows
            (thread,) = flow["threadFlows"]
            locs = thread["locations"]
            for loc in locs:
                self.assertEqual(loc["location"]["physicalLocation"]["artifactLocation"]["uri"], "app.py")
            self.assertEqual([loc["location"]["message"]["text"] for loc in locs],
                             ["input from the request is read here"] + ["the input reaches this line"] * (len(locs) - 1))
            out[(r["ruleId"], line)] = [loc["location"]["physicalLocation"]["region"]["startLine"] for loc in locs]
        return out

    def test_request_input_is_a_code_flow_in_sarif(self):
        source = line_of(PY, SOURCE_LINE["python"])
        scan = self.code_flows(json.loads(self.scan("--sarif").stdout))
        review = self.code_flows(json.loads(run_cli("review", ".", "--min-severity", "info", "--sarif",
                                                    cwd=str(self.root)).stdout))
        listed = self.code_flows(json.loads(self.scan("--sarif").stdout))
        for rule in RULES:
            line = line_of(PY, PY_LINES[(rule, "request")])
            self.assertEqual(scan[(rule, line)], [source, line])
            self.assertEqual(review[(rule, line)], [source, line])
            self.assertIsNone(scan.get((rule, line_of(PY, PY_LINES[(rule, "new")]))))
            for what in ("sanitised", "unknown"):
                line = line_of(PY, PY_LINES[(rule, what)])
                self.assertIsNone(scan[(rule, line)])
                self.assertIsNone(review[(rule, line)])
            # text proven fixed: no path
            self.assertIsNone(listed[(rule, line_of(PY, PY_LINES[(rule, "fixed")]))])

    def test_a_code_flow_only_for_a_path_of_request_input(self):
        path = [[3, "x = request.args['x']"], [5, "y = x"], [9, "db.execute(y)"]]
        (flow,) = jh_review.sarif_code_flows("a%20b.py", {"verdict": "request", "trace": path})
        locs = flow["threadFlows"][0]["locations"]
        self.assertEqual([loc["location"]["physicalLocation"]["region"]["startLine"] for loc in locs], [3, 5, 9])
        self.assertEqual({loc["location"]["physicalLocation"]["artifactLocation"]["uri"] for loc in locs}, {"a%20b.py"})
        for flow in ({"verdict": "sanitised", "trace": path}, {"verdict": "unknown", "trace": path},
                     {"verdict": "fixed"}, {"verdict": "request", "trace": path[:1]}, {"verdict": "request"},
                     {"verdict": "request", "trace": "3,9"}, {"verdict": "request", "trace": [[0, "a"], ["9", "b"]]},
                     {"verdict": "request", "trace": [[True, "a"], [9, "b"]]}, None, "request", []):
            with self.subTest(flow=flow):
                self.assertEqual(jh_review.sarif_code_flows("app.py", flow), [])

    def test_the_review_record_carries_the_flow(self):
        source = line_of(PY, SOURCE_LINE["python"])
        doc = json.loads(run_cli("review", ".", "--min-severity", "info", "--json", cwd=str(self.root)).stdout)
        by_line = {(f["rule"], f["line"]): f for f in doc["findings"]}
        for rule in RULES:
            line = line_of(PY, PY_LINES[(rule, "request")])
            self.assertEqual(by_line[(rule, line)]["flow"], {"verdict": "request", "trace": [
                [source, PY.split("\n")[source - 1].strip()], [line, PY.split("\n")[line - 1].strip()]]})
            self.assertNotIn("flow", by_line[(rule, line_of(PY, PY_LINES[(rule, "unknown")]))])
            self.assertEqual(by_line[(rule, line_of(PY, PY_LINES[(rule, "fixed")]))]["flow"], {"verdict": "fixed"})

    def test_passport_counts_them(self):
        # a passport has no such switch: it counts what a scan lists, the findings of fixed text among them
        listed = json.loads(run_cli("scan", str(self.root), "--json").stdout)["findings"]
        passport = json.loads(run_cli("passport", str(self.root), "--json").stdout)
        self.assertEqual(passport["assessment"]["findings"]["major"], sum(f["severity"] == "major" for f in listed))
        self.assertNotIn("--set-aside-fixed-text", run_cli("passport", str(self.root)).stdout)


if __name__ == "__main__":
    unittest.main()
