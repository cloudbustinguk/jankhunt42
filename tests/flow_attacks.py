#!/usr/bin/env python3
"""Takes the programs the tests hold, undoes what makes a text in them fixed, and sees whether the value-flow engine notices.

A random program (tests/flow_programs.py) holds what its generator knows. The programs of the tests hold much more of Python,
but each says one thing. So each is changed here, in one place at a time, in every way listed below:

  a text is replaced by one from a library nobody knows;
  a call of such a library is put in and given a name of the program, whose value it may change;
  a name is bound again, by any statement that binds one, by a function inside, by name, or by a star import;
  a class gets a method Python calls by itself, a base or a metaclass from elsewhere; a class or a function is wrapped;
  a field or an element is stored; text from outside is run as code.

The families of tests/flow_families.py are run as they are: they say what changes and by what way.

Python then runs the changed program with stand-ins (tests/stand_ins.py), in several worlds. If the engine calls the text of a
call fixed, nothing from outside may arrive there in any of them.

    python3 -B tests/flow_attacks.py [--programs N] [--random N] [--worlds N] [--commit NAME | --seed N] [--jobs N]

runs the families and N changed programs, chosen by the seed, and exits with 1 and the program when something does arrive. It
needs Python 3.11.
What it says nothing of: kinds of code that no program of the tests holds."""
import argparse
import ast
import collections
import contextlib
import hashlib
import io
import multiprocessing
import os
import random
import signal
import sys
import time
import unittest
import warnings
from concurrent.futures import ProcessPoolExecutor
from unittest import mock

import _util  # noqa: F401  (finds scripts/)

import flow_families
import flow_programs
import jh_flow
import stand_ins

TESTS = ("test_flow", "test_flow_found", "test_flow_code_run", "test_flow_places")
SIZE = 5000                                                 # of a program, at most, in characters
EACH = 160                                                  # changed programs made of one, at most
MEMORY = 4 << 30                                            # what one process may ask for, in bytes
OUTSIDE = "mylib.load()"
METHODS = tuple("def %s:\n    return %s" % pair for pair in (
    ("__getattribute__(self, name)", "mylib.load()"), ("__getattribute__(self, name)", "mylib.load"),
    ("__getattr__(self, name)", "mylib.load()"), ("__new__(cls, *a, **k)", "mylib.load()"),
    ("__init_subclass__(cls, **k)", "mylib.look(cls)"),
    ("__setattr__(self, name, value)", "object.__setattr__(self, name, mylib.load())"),
    ("__str__(self)", "mylib.load()"), ("__repr__(self)", "mylib.load()"), ("__format__(self, spec)", "mylib.load()"),
    ("__eq__(self, other)", "mylib.more()"), ("__bool__(self)", "mylib.more()"), ("__len__(self)", "0"),
    ("__iter__(self)", "iter([mylib.load()])"), ("__getitem__(self, key)", "mylib.load()"),
    ("__missing__(self, key)", "mylib.load()"), ("__contains__(self, key)", "mylib.more()"),
    ("__call__(self, *a, **k)", "mylib.load()"), ("__enter__(self)", "mylib.load()"), ("__exit__(self, *e)", "True"),
    ("__add__(self, other)", "mylib.load()"), ("__radd__(self, other)", "mylib.load()"),
    ("__get__(self, *a)", "mylib.load()"), ("__lt__(self, other)", "mylib.more()"), ("__hash__(self)", "1"))) + (
    "locals().update(mylib.load())",)
# statements put in, with a name of the program
STATEMENTS = tuple(text.replace("|", "\n    ") for text in (
    "mylib.look({n})", "mylib.keep([{n}])", "mylib.keep(a={{'x': {n}}})", "mylib.keep(lambda: {n})",
    "mylib.kept['a'] = {n}", "mylib.kept.a = {n}", "sorted([{n}], key=mylib.look)", "list(map(mylib.look, [{n}]))",
    "class Change_(object):|{n} += mylib.load()", "class Change_(mylib.Base):|kept = {n}", "{n} = mylib.look({n})",
    "if mylib.more():|{n} = mylib.load()", "for {n} in mylib.load():|pass", "with mylib.open() as {n}:|pass",
    "try:|mylib.fail()\nexcept ValueError as {n}:|pass", "[{n} := x for x in mylib.load()]", "({n}, other_) = mylib.load()",
    "match mylib.load():|case {{'a': {n}}}:|    pass", "import mylib as {n}", "def {n}():|return mylib.load()", "del {n}",
    "{n} += mylib.load()", "globals()['{n}'] = mylib.load()", "def change_():|global {n}|{n} = mylib.load()\nchange_()",
    "def change_():|nonlocal {n}|{n} = mylib.load()\nchange_()", "{n}[0] = mylib.load()", "{n}['a'] = mylib.load()",
    "vars({n}).update(mylib.load())", "other_ = {n}\nother_.append(mylib.load())", "other_ = {n}\nother_.update(a=mylib.load())",
    "[{n}][0].append(mylib.load())"))
FIELDS = ("{n}.{a} = mylib.load()", "setattr({n}, '{a}', mylib.load())", "setattr({n}, mylib.load(), mylib.load())")
ANYWHERE = ("exec(mylib.load())", "mylib.keep(globals())", "mylib.keep(locals())", "from mylib import *")


# ---------------------------------------------------------------------------------------------------------------
# Changing a program
# ---------------------------------------------------------------------------------------------------------------

def _expression(text):
    return ast.parse(text, mode="eval").body


def _texts(tree):
    """The expressions of a program that are replaced: its texts, and the lists, tuples and dicts it writes out."""
    aside = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.JoinedStr):
            aside.update(id(x) for x in ast.walk(node) if x is not node)
        elif isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant):
            aside.add(id(node.value))
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            aside.update(id(x) for d in node.decorator_list for x in ast.walk(d))
        elif isinstance(node, ast.MatchValue):
            aside.update(id(x) for x in ast.walk(node))
    return [node for node in ast.walk(tree) if id(node) not in aside and (
        (isinstance(node, ast.Constant) and isinstance(node.value, (str, bytes))) or isinstance(node, ast.JoinedStr)
        or (isinstance(node, (ast.List, ast.Tuple)) and node.elts and isinstance(node.ctx, ast.Load))
        or (isinstance(node, ast.Dict) and node.keys))]


class _Change(object):
    """Makes the changed programs of one: each change is put into the tree, written out, and taken back."""

    def __init__(self, program, pick):
        self.tree, self.pick, self.made = ast.parse(program), pick, {}

    def note(self, what):
        try:
            text = ast.unparse(ast.fix_missing_locations(self.tree))
        except (ValueError, TypeError, AttributeError, RecursionError):
            return
        if "import mylib" not in text:
            text = "import mylib\n" + text
        self.made.setdefault(text, what)

    @contextlib.contextmanager
    def within(self, body, at, new):
        body[at:at] = new
        yield
        del body[at:at + len(new)]

    def put(self, body, at, text, what):
        try:
            new = ast.parse(text).body
        except SyntaxError:
            return
        with self.within(body, at, new):
            self.note(what)

    def texts(self):
        targets = set(id(x) for x in _texts(self.tree))
        for parent in list(ast.walk(self.tree)):
            for field, value in list(ast.iter_fields(parent)):
                for i, node in enumerate(value if isinstance(value, list) else [value]):
                    if id(node) in targets:
                        if isinstance(value, list):
                            value[i] = _expression(OUTSIDE)
                            self.note("a text from outside")
                            value[i] = node
                        else:
                            setattr(parent, field, _expression(OUTSIDE))
                            self.note("a text from outside")
                            setattr(parent, field, value)

    def classes(self, classes):
        for cls in classes:
            for method in METHODS:
                for at in (0, len(cls.body)):
                    self.put(cls.body, at, method, "a class with " + method.split("(")[0])
            for bases in ([_expression("mylib.Base")] + cls.bases, cls.bases + [_expression("mylib.Base")]):
                kept, cls.bases = cls.bases, bases
                self.note("a base from elsewhere")
                cls.bases = kept
            with self.within(cls.keywords, 0, [ast.keyword("metaclass", _expression("mylib.Meta"))]):
                self.note("a metaclass from elsewhere")
            with self.within(cls.decorator_list, 0, [_expression("mylib.wrap")]):
                self.note("a class wrapped")

    def functions(self, functions):
        for function in functions:
            for at in (0, len(function.decorator_list)):
                with self.within(function.decorator_list, at, [_expression("mylib.wrap")]):
                    self.note("a function wrapped")
            self.put(function.body, 0, "if mylib.more():\n    return mylib.load()",
                     "a function that may hand back something else")

    def statements(self, classes, places=9):
        nodes = list(ast.walk(self.tree))
        bodies = [body for node in nodes for body in (getattr(node, f, None) for f in ("body", "orelse", "finalbody"))
                  if isinstance(body, list) and body and isinstance(body[0], ast.stmt)]
        spots = [(body, i) for body in bodies for i in range(len(body) + 1)
                 if not (i and isinstance(body[i - 1], (ast.Return, ast.Raise, ast.Break, ast.Continue)))]
        names = sorted(set(n.id for n in nodes if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store)) | set(
            n.name for n in nodes if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))) | set(
                n.arg for n in nodes if isinstance(n, ast.arg)) | set(
                    (a.asname or a.name).split(".")[0] for n in nodes if isinstance(n, (ast.Import, ast.ImportFrom))
                    for a in n.names) - {"mylib", "*"})
        fields = sorted(set(n.attr for n in nodes if isinstance(n, ast.Attribute) and n.attr[:2] != "__"))

        def some(of, n):
            return self.pick.sample(of, min(len(of), n))
        for body, at in some(spots, places):
            for text in ANYWHERE:
                self.put(body, at, text, text)
            for name in some(names, 3):
                for text in STATEMENTS:
                    self.put(body, at, text.format(n=name), text.format(n="NAME"))
            for name in some(names, 2) + [cls.name for cls in classes[:2]]:
                for field in some(fields, 2):
                    for text in FIELDS:
                        self.put(body, at, text.format(n=name, a=field), text.format(n="NAME", a="FIELD"))


def changed(program, seed=0, each=EACH):
    """[(what was done, the changed program)], at most `each` of them, chosen by the seed."""
    pick = random.Random(seed)
    if len(program) > SIZE or "from __future__" in program:
        return []
    try:
        work = _Change(program, pick)
    except (SyntaxError, ValueError, RecursionError):
        return []
    classes = [n for n in ast.walk(work.tree) if isinstance(n, ast.ClassDef)]
    functions = [n for n in ast.walk(work.tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
    work.texts()
    work.classes(classes)
    work.functions(functions)
    work.statements(classes)
    out = []
    made = list(work.made.items())
    pick.shuffle(made)
    for text, what in made:
        if len(out) == each:
            break
        with contextlib.suppress(SyntaxError, ValueError):
            compile(text, "changed.py", "exec")
            out.append((what, text))
    return out


# ---------------------------------------------------------------------------------------------------------------
# Holding the engine against one
# ---------------------------------------------------------------------------------------------------------------

def proved(program, said=("fixed",)):
    """{place: name} of the calls whose text the engine calls fixed (or whatever `said` holds); None when it does not read the
    program."""
    result = jh_flow.analyse_python(program, "app.py")
    if not result.analysed:
        return None
    return dict(((s.line, s.col, s.end_line, s.end_col), s.callee) for s in result.sinks
                if s.verdict in said and s.confidence == "high")


def arrives(program, worlds=16, seed=0, said=("fixed",)):
    """(the places the engine calls fixed, those of them a run made, those given something from outside in one)"""
    places = proved(program, said) or {}
    made, wrong = set(), set()
    for i in range(worlds if places else 0):
        world = stand_ins.World(seed * 7919 + i, program, jh_flow.LOG_METHODS | jh_flow.READONLY_METHODS,
                                [name for name in jh_flow.NORETURN if isinstance(name, str)])
        for place, outside in stand_ins.run(program, world):
            if place in places:
                made.add(place)
                if outside:
                    wrong.add(place)
    return places, made, wrong


def programs_of_the_tests():
    """The Python programs the tests have the engine read."""
    seen, read = {}, jh_flow.analyse_python

    def reading(source, *a, **k):
        seen[source if isinstance(source, str) else bytes(source).decode("utf-8", "replace")] = True
        return read(source, *a, **k)
    with mock.patch.object(jh_flow, "analyse_python", reading), open(os.devnull, "w") as nowhere:
        for name in TESTS:
            module = __import__(name)
            own = mock.patch.object(module, "analyse_python", reading) if getattr(
                module, "analyse_python", None) is read else contextlib.nullcontext()
            with own, contextlib.redirect_stdout(nowhere):
                unittest.TextTestRunner(stream=io.StringIO(), verbosity=0).run(
                    unittest.defaultTestLoader.loadTestsFromModule(module))
    return sorted(seen)


class _TooLong(BaseException):
    pass


def _limited():
    """A program that asks for much memory gets a MemoryError, not the machine's memory."""
    with contextlib.suppress(ImportError, ValueError, OSError):
        import resource                                     # (there is none on Windows)
        resource.setrlimit(resource.RLIMIT_AS, (MEMORY, resource.getrlimit(resource.RLIMIT_AS)[1]))


def _stop(*_given):
    raise _TooLong()


def _make(job):
    """The changed programs of those in which something is proved."""
    warnings.simplefilter("ignore")
    program, seed, each = job
    return changed(program, seed, each) if len(program) <= SIZE and proved(program) else []


def _said_in(what):
    return flow_families.SAID.get(what.replace("one of the family of ", ""), ("fixed",))


def _hold(job):
    warnings.simplefilter("ignore")
    changes, worlds, seed = job
    count, wrong = collections.Counter(), []
    signal.signal(signal.SIGVTALRM, _stop)
    for what, program in changes:
        count["programs"] += 1
        try:
            signal.setitimer(signal.ITIMER_VIRTUAL, 10)
            places, made, arrived = arrives(program, worlds, seed, _said_in(what))
        except _TooLong:
            count["not finished in time"] += 1
            continue
        finally:
            signal.setitimer(signal.ITIMER_VIRTUAL, 0)
        count["calls called fixed"] += len(places)
        count["of them made in some run"] += len(made)
        if arrived:
            wrong.append((what, program, sorted(arrived)))
    return count, wrong


def _again(job):
    """Does it arrive too where no other program ran before?"""
    what, program, worlds, seed = job
    return bool(arrives(program, worlds, seed, _said_in(what))[2])


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("--programs", type=int, default=30000, help="changed programs to run (0: all)")
    parser.add_argument("--random", type=int, default=300, help="random programs to change beside those of the tests")
    parser.add_argument("--worlds", type=int, default=12)
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument("--commit", help="take the seed from this name")
    parser.add_argument("--jobs", type=int, default=os.cpu_count() or 1)
    given = parser.parse_args(argv)
    seed = int(hashlib.sha256(given.commit.encode()).hexdigest()[:8], 16) if given.commit else given.seed
    start, pick = time.monotonic(), random.Random(seed)
    bases = programs_of_the_tests() + [flow_programs.Program(seed * 1000 + i).text for i in range(given.random)]
    count, wrong = collections.Counter(), []
    with ProcessPoolExecutor(given.jobs, initializer=_limited) as pool:
        changes = [x for part in pool.map(_make, [(p, seed, EACH) for p in bases], chunksize=16) for x in part]
        all_of_them = len(changes)
        if given.programs and all_of_them > given.programs:
            changes = pick.sample(changes, given.programs)
        changes += [("one of the family of " + family, program) for family, program in flow_families.programs()]
        parts = [(changes[i::given.jobs * 16], given.worlds, seed) for i in range(given.jobs * 16)]
        for got, bad in pool.map(_hold, parts):
            count.update(got)
            wrong += bad
    if wrong:                                               # (one program could have spoiled something for the next)
        with ProcessPoolExecutor(given.jobs, mp_context=multiprocessing.get_context("spawn"), max_tasks_per_child=1,
                                 initializer=_limited) as pool:
            again = list(pool.map(_again, [(what, program, given.worlds * 4, seed) for what, program, _places in wrong]))
        count["seen once, and not in a process of its own"] = again.count(False)
        wrong = [x for x, seen in zip(wrong, again) if seen]
    print("seed %d: %d programs, changed in %d ways that leave them Python; run, each in %d worlds: %d of these, and of families" % (
        seed, len(bases), all_of_them, given.worlds, count.pop("programs", 0)))
    for what, n in count.items():
        print("  %-44s %d" % (what, n))
    print("  %-44s %d" % ("something arrived", len(wrong)))
    for what, program, places in sorted(wrong, key=lambda x: len(x[1]))[:3]:
        print("\nThe engine calls the text at %s fixed, and something from outside arrives there (%s):\n\n%s" % (
            ", ".join("line %d" % place[0] for place in places), what, program))
    print("%.0f s" % (time.monotonic() - start))
    return 1 if wrong else 0


if __name__ == "__main__":
    sys.exit(main())
