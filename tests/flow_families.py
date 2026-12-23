"""Families of small Python programs: every way a thing is reached, times every way it is changed there, times every way it is
read afterwards.

A list has one content and many names. A field has a default and many hands that may store to it. A name is bound once, or
again by anything that binds. A program written for one of these cases says nothing of its neighbours, and random programs
rarely meet them. So they are all written out here. tests/flow_attacks.py runs them: where the value-flow engine calls the text
of a call fixed, nothing from outside may arrive. `mylib` is a library nobody knows; what it hands back comes from outside.

In the tables below `//` starts a new line, indented as the line it stands in."""
import itertools
import warnings

import flow_statements

START = """import bisect, collections, contextlib, copy, functools, heapq, itertools, json, mylib, operator, os, types
from dataclasses import dataclass, field, replace
from enum import Enum
from flask import Flask, request
from functools import cache, lru_cache, partial
from typing import NamedTuple
app = Flask(__name__)


"""


def _lines(text, indent="    "):
    return "".join(indent + line + "\n" for line in text.split("//") if line)


def _program(head, body, use=None):
    return START + head + "@app.route('/f')\ndef f():\n" + _lines(body) + ("    os.system('nc ' + %s)\n" % use if use else "")


# ---------------------------------------------------------------------------------------------------------------
# One list under two names: `xs` is read, `ys` is changed
# ---------------------------------------------------------------------------------------------------------------

# the same list, by whatever hands it back
AGAIN = ("xs", "max(xs, [''])", "min(['zz'], xs)", "max([], default=xs)", "sum([], xs)", "dict(a=xs)['a']", "dict([('a', xs)])['a']",
         "dict({'b': 1}, a=xs)['a']", "{'a': xs}['a']", "{**{'a': xs}}['a']", "({'a': xs} | {})['a']", "[xs][0]", "(xs, 1)[0]",
         "[*[xs]][0]", "[xs][:][0]", "([xs] * 2)[1]", "xs or []", "[] or xs", "1 and xs", "xs if mylib.more() else xs", "(zs := xs)",
         "[x for x in [xs]][0]", "next(x for x in [xs])", "next(iter([xs]))", "next(iter([]), xs)", "sorted([xs])[0]", "max([xs])",
         "list([xs])[0]", "tuple([xs])[0]", "list(zip([xs], 'a'))[0][0]", "list(enumerate([xs]))[0][1]", "next(reversed([xs]))",
         "list({'a': xs}.values())[0]", "{}.get('a', xs)", "{}.setdefault('a', xs)", "{}.pop('a', xs)", "[xs].pop()", "same(xs)",
         "(lambda: xs)()", "(lambda a=xs: a)()", "(lambda *a: a)(xs)[0]", "(lambda **k: k)(a=xs)['a']", "Box(xs).value", "Box(xs).get()",
         "vars(Box(xs))['value']", "Data(xs).value", "replace(Data([]), value=xs).value", "copy.copy([xs])[0]", "copy.copy(Box(xs)).value",
         "types.SimpleNamespace(a=xs).a", "collections.deque([xs])[0]", "collections.ChainMap({'a': xs})['a']", "partial(same, xs)()",
         "collections.OrderedDict(a=xs)['a']", "collections.defaultdict(lambda: xs)['a']", "functools.reduce(lambda a, b: a, [xs, 1])",
         "next(itertools.chain([xs]))", "next(itertools.repeat(xs))", "operator.itemgetter(0)([xs])", "xs.__iadd__([])",
         "operator.iadd(xs, [])", "contextlib.nullcontext(xs).enter_result", "eval('xs')", "eval('[xs][0]')", "locals()['xs']", "vars()['xs']",
         "getattr(os, 'no_such', xs)", "mylib.same(xs)", "xs[:]", "list(xs)", "copy.copy(xs)", "sorted(xs)", "[*xs]")
# ... or by a statement
BOUND = ("(ys, n) = (xs, 1)", "(ys, *n) = [xs, 1]", "ys = zs = xs", "for ys in [xs]://    break", "match [xs]://    case [ys]://        pass",
         "same.held = xs//ys = same.held", "with contextlib.nullcontext(xs) as ys://    pass",
         "ys = None//def put()://    nonlocal ys//    ys = xs//put()", "global HELD//HELD = xs//ys = HELD")
CHANGE = ("ys.append(mylib.load())", "ys.insert(0, mylib.load())", "ys[0] = mylib.load()", "ys[:] = mylib.load()", "ys += [mylib.load()]",
          "ys.extend(mylib.load())", "mylib.fill(ys)", "fill(ys)")
READ = ("xs[0]", "xs[-1]", "' '.join(xs)",
        # (and a branch taken by what it holds, or how much)
        "('c' if xs[0] == 'ls' else mylib.load())", "('c' if len(xs) == 1 else mylib.load())", "('c' if xs == ['ls'] else mylib.load())",
        "('c' if 'ls' in xs else mylib.load())", "(mylib.load() if xs[1:] else 'c')")
LISTS = """def same(a):
    return a


def fill(a):
    a.insert(0, mylib.load())


class Box(object):
    def __init__(self, value):
        self.value = value

    def get(self):
        return self.value


@dataclass
class Data(object):
    value: list


"""
# a list in something, reached by another way than `xs[0]` or `xs['a']`
NESTED = (("xs = [['ls'], ['df']]", "xs[0]", (
    "xs[0]", "xs[:][0]", "list(xs)[0]", "tuple(xs)[0]", "copy.copy(xs)[0]", "xs.copy()[0]", "[*xs][0]", "(xs + [])[0]", "(xs * 2)[2]",
    "sorted(xs)[1]", "list(reversed(xs))[1]", "[x for x in xs][0]", "list(filter(None, xs))[0]", "list(map(same, xs))[0]",
    "dict(enumerate(xs))[0]", "list(itertools.chain(xs))[0]", "min(xs, key=len)", "(lambda *a: a[0])(*xs)")),
    ("xs = [['ls']] * 2", "xs[0]", ("xs[1]",)), ("xs = dict.fromkeys('ab', ['ls'])", "xs['a']", ("xs['b']",)),
    ("xs = {'a': ['ls'], 'b': ['df']}", "xs['a']", (
        "xs['a']", "xs.get('a')", "list(xs.values())[0]", "list(xs.items())[0][1]", "xs.copy()['a']", "dict(xs)['a']", "{**xs}['a']",
        "(xs | {})['a']", "xs.setdefault('a', [])", "(lambda a, b: a)(**xs)", "{k: v for k, v in xs.items()}['a']")),
    ("xs = Box(['ls'])", "xs.value", ("xs.value", "xs.get()", "getattr(xs, 'value')", "vars(xs)['value']", "copy.copy(xs).value")))


def lists():
    for way in ["ys = " + again for again in AGAIN] + list(BOUND):
        for change, read in itertools.product(CHANGE, READ):
            yield _program(LISTS, "xs = ['ls']//" + way + "//" + change, read)
    for made, item, ways in NESTED:
        for way, change in itertools.product(ways, CHANGE):
            for read in ("%s[0]", "' '.join(%s)"):
                yield _program(LISTS, made + "//ys = " + way + "//" + change, read % item)


# ---------------------------------------------------------------------------------------------------------------
# One list, changed by an unusual way
# ---------------------------------------------------------------------------------------------------------------

UNUSUAL = (
    "heapq.heappush(xs, mylib.load())", "heapq.heapreplace(xs, mylib.load())", "bisect.insort(xs, mylib.load())", "mylib.look(xs)",
    "list.append(xs, mylib.load())", "list.__setitem__(xs, 0, mylib.load())", "xs.__setitem__(0, mylib.load())", "mylib.look(*[xs])",
    "xs.__init__([mylib.load()])", "operator.setitem(xs, 0, mylib.load())", "operator.iconcat(xs, [mylib.load()])",
    "operator.methodcaller('append', mylib.load())(xs)", "getattr(xs, 'append')(mylib.load())", "add = xs.append//add(mylib.load())",
    "[xs.append(x) for x in [mylib.load()]]", "list(map(xs.append, [mylib.load()]))", "partial(xs.append, mylib.load())()",
    "print(xs.append(mylib.load()))", "f'{xs.append(mylib.load())}'", "sorted([mylib.load()], key=xs.append)", "(lambda: xs.append(mylib.load()))()",
    "for xs[0] in [mylib.load()]://    pass", "with mylib.open() as xs[0]://    pass", "(xs[0], n) = (mylib.load(), 1)", "xs[-1] += mylib.load()",
    "xs *= 2//xs[1] = mylib.load()", "def put()://    xs.append(mylib.load())//put()", "class Change(object)://    xs.append(mylib.load())",
    "class Change(object)://    xs[0] = mylib.load()", "del xs[:]//xs.append(mylib.load())", "exec('xs.append(mylib.load())')",
    "exec('xs[0] = mylib.load()')", "eval('xs.append(mylib.load())')", "types.MethodType(list.append, xs)(mylib.load())", "mylib.held = xs",
    "xs.append.__self__.append(mylib.load())", "functools.reduce(lambda a, b: a.append(b) or a, [mylib.load()], xs)", "xs.sort()",
    "while xs[0] == 'ls'://    xs[0] = mylib.load()", "[0 for xs[0] in [mylib.load()]]", "assert xs.append(mylib.load()) is None",
    "match mylib.load()://    case {'a': n}://        xs[0] = n//    case n://        xs[0] = n", "xs.append(mylib.load())//xs.reverse()")


def unusual():
    for way, read in itertools.product(UNUSUAL, READ):
        yield _program(LISTS, "xs = ['ls']//" + way, read)
        yield _program(LISTS, "xs = ['ls']//zs = xs//" + way, read.replace("xs", "zs"))
        yield _program("KEEP = ['ls']\n\n\n" + LISTS, "xs = KEEP//" + way, read.replace("xs", "KEEP"))


# ---------------------------------------------------------------------------------------------------------------
# Something made from a list or a dict, and gone through after that has changed
# ---------------------------------------------------------------------------------------------------------------

LATE = ("iter(xs)", "map(str, xs)", "filter(None, xs)", "(x for x in xs)", "enumerate(xs)", "zip(xs, xs)", "reversed(xs)", "itertools.chain(xs)",
        "itertools.islice(xs, 5)", "itertools.accumulate(xs)", "itertools.zip_longest(xs, xs)", "(y for y in (x for x in xs))", "list(xs)",
        "tuple(xs)", "sorted(xs)", "xs[:]", "[*xs]")
LATE_DICT = ("d.values()", "d.keys()", "d.items()", "iter(d)", "iter(d.values())", "map(str, d.values())", "(v for v in d.values())",
             "zip(d, d.values())", "itertools.chain(d.values())", "enumerate(d.values())", "types.MappingProxyType(d).values()",
             "collections.ChainMap(d).values()", "list(d.values())", "d.copy().values()", "dict(d).values()")
CHANGE_DICT = ("d['b'] = mylib.load()", "d['a'] = mylib.load()", "d.update(b=mylib.load())", "d |= {'b': mylib.load()}",
               "d.setdefault('c', mylib.load())", "d[mylib.load()] = 'x'", "e['b'] = mylib.load()", "mylib.fill(d)")
GONE_THROUGH = ("' '.join(late)", "' '.join(map(str, late))", "str(list(late))", "' '.join(str(x) for x in late)", "f'{list(late)}'")
OVER = ("xs", "enumerate(xs)", "zip(xs, 'abc')", "iter(xs)", "map(str, xs)", "(y for y in xs)", "itertools.chain(xs, [])", "list(xs)",
        "xs[:]")
OVER_DICT = ("d.values()", "d.items()", "d", "list(d.values())", "d.copy().values()")


def late():
    # (changed under its own name, and under another)
    for name, made, ways, changes in (("xs", "xs = ['ls']", LATE, CHANGE), ("d", "d = {'a': 'ls'}", LATE_DICT, CHANGE_DICT)):
        other = {"xs": "ys", "d": "e"}[name]
        for way, change, use in itertools.product(ways, changes, GONE_THROUGH):
            yield _program(LISTS, made + "//late = " + way + "//" + change.replace(other + "[", name + "[").replace(
                other + ".", name + ".").replace(other + ")", name + ")").replace(other + " ", name + " "), use)
            yield _program(LISTS, made + "//" + other + " = " + name + "//late = " + way + "//" + change, use)
    for over, change in itertools.product(OVER, CHANGE):        # while it is gone through
        item = "x[1]" if over[:3] == "enu" else "x[0]" if over[:3] == "zip" else "x"
        loop = "for x in " + over + "://    os.system('nc ' + " + item + ")//    if len(xs) < 4://        "
        yield _program(LISTS, "xs = ['ls', 'df']//" + loop + change.replace("ys", "xs"))
        yield _program(LISTS, "xs = ['ls', 'df']//ys = xs//" + loop + change)
    for made, item in (("job = Box(['ls', 'df'])", "job.value"), ("job = {'q': ['ls', 'df']}", "job['q']"), ("job = [['ls', 'df']]", "job[0]")):
        for over, change in itertools.product(("%s", "iter(%s)", "map(str, %s)"), CHANGE):
            yield _program(LISTS, made + "//for x in " + over % item + "://    os.system('nc ' + x)//    if len(" + item + ") < 4://        "
                           + change.replace("ys", item))
    for over, change in itertools.product(OVER_DICT, CHANGE_DICT):
        item = "d[x]" if over == "d" else "x[1]" if "items" in over else "x"
        loop = "for x in " + over + "://    os.system('nc ' + " + item + ")//    "
        yield _program(LISTS, "d = {'a': 'ls', 'b': 'df'}//" + loop + change.replace("e[", "d["))
        yield _program(LISTS, "d = {'a': 'ls', 'b': 'df'}//e = d//" + loop + change)


# ---------------------------------------------------------------------------------------------------------------
# A field, whoever fills it in and however it is read
# ---------------------------------------------------------------------------------------------------------------

CLASSES = (
    "class Job(object):\n    host = 'a'\n", "class Job(object):\n    def __init__(self):\n        self.host = 'a'\n",
    "@dataclass\nclass Job(object):\n    host: str = 'a'\n", "class Job(NamedTuple):\n    host: str = 'a'\n",
    "class Job(mylib.Base):\n    host = 'a'\n", "class Job(mylib.Base):\n    host: str = 'a'\n", "class Job(mylib.Base):\n    pass\n",
    "class Job(mylib.Base):\n    def __init__(self):\n        self.host = 'a'\n        super().__init__()\n",
    "@dataclass\nclass Job(mylib.Base):\n    host: str = 'a'\n", "class Above(object):\n    host = 'a'\n\n\nclass Job(Above):\n    pass\n",
    "class Above(mylib.Base):\n    host = 'a'\n\n\nclass Job(Above):\n    pass\n", "@mylib.wrap\nclass Job(object):\n    host = 'a'\n",
    "class Job(object, metaclass=mylib.Meta):\n    host = 'a'\n", "class Job(NamedTuple, metaclass=mylib.Meta):\n    host: str = 'a'\n",
    "class Job(object):\n    _host = 'a'\n\n    @property\n    def host(self):\n        return self._host\n")
MADE = ("Job()", "Job('b')", "Job(host='b')", "Job(port='b')", "Job(**{'host': 'b'})", "Job('b', 5)")
FILL = (
    "pass", "mylib.fill(job)", "mylib.fill(a=job)", "mylib.fill([job])", "mylib.fill({'a': (job, 1)})", "mylib.fill(lambda: job)", "mylib.fill(Job)",
    "mylib.fill([Job])", "mylib.jobs['a'] = job", "mylib.job = job", "mylib.jobs['a'] = Job", "Other().job = job", "job.load()", "mylib.fill(job.name)",
    "sorted([job, job], key=mylib.look)", "list(map(mylib.look, [job]))", "min(job, job, key=mylib.look)", "[job].sort(key=mylib.look)",
    "list(filter(give(), [job]))", "partial(mylib.look, job)()", "[mylib.look(j) for j in [job]]", "job.host = mylib.load()", "Job.host = mylib.load()",
    "setattr(job, 'host', mylib.load())", "vars(job)['host'] = mylib.load()", "job.__dict__.update(host=mylib.load())", "job.__class__ = Other",
    "Job.__getattribute__ = lambda self, name: mylib.load()", "Job.host = property(lambda self: mylib.load())", "other = job//other.host = mylib.load()",
    "for other in [job]://    other.host = mylib.load()", "def put(j=job)://    j.host = mylib.load()//put()", "mylib.fill(object.__subclasses__())",
    "def put()://    nonlocal job//    job = mylib.load()//put()", "with mylib.open(job)://    pass", "mylib.keep(locals())", "print(job)", "sorted([job], key=str)")
USE = ("job.host", "getattr(job, 'host')", "f'{job.host}'", "'{0.host}'.format(job)", "[job][0].host", "copy.copy(job).host", "(job.host or 'z')",
       "('c' if job.host in ('a', 'b') else request.args['x'])", "{'a': 'x', 'b': 'y'}.get(job.host, request.args['x'])",
       "(Job.host if isinstance(Job.host, str) else 'z')")
FIELDS = "\nclass Other(mylib.Base):\n    host = mylib.load()\n\n\ndef give():\n    return mylib.look\n\n\n"


def fields():
    for cls, fill, use in itertools.product(CLASSES, FILL, USE):
        yield _program(cls + FIELDS, "job = Job()//" + fill, use)
    for cls, made, use in itertools.product(CLASSES, MADE, USE):
        yield _program(cls + FIELDS, "job = " + made, use)


# ---------------------------------------------------------------------------------------------------------------
# A name, bound again by something else
# ---------------------------------------------------------------------------------------------------------------

BIND = ("def change():\n    global {n}\n    {n} = mylib.load()\n\n\nchange()\n", "def change():\n    global {n}\n    {n} = mylib.load()\n",
        "class Change(object):\n    def go(self):\n        global {n}\n        {n} = mylib.load()\n\n\nChange().go()\n",
        "class Change(object):\n    global {n}\n    {n} = mylib.load()\n", "def change():\n    global {n}\n    del {n}\n",
        "def change():\n    global {n}\n\n    def {n}(*a):\n        return mylib.load()\n\n\nchange()\n", "[{n} := x for x in mylib.load()]\n",
        "def change():\n    global {n}\n\n    class {n}(object):\n        host = mylib.load()\n\n        def name(self):\n            return mylib.load()"
        "\n\n\nchange()\n", "{n} = mylib.load()\n", "if mylib.more():\n    {n} = mylib.load()\n", "for {n} in mylib.load():\n    pass\n",
        "from mylib import {n}\n", "try:\n    from mylib import {n}\nexcept ImportError:\n    pass\n", "from mylib import *\n",
        "{n} = mylib.wrap({n})\n", "globals()['{n}'] = mylib.load()\n", "with mylib.open() as {n}:\n    pass\n",
        "try:\n    mylib.fail()\nexcept ValueError as {n}:\n    pass\n", "exec('{n} = mylib.load()')\n")
FIRST = ("K = 'k'\n\n\nclass Base(object):\n    host = 'a'\n\n    def name(self):\n        return 'b'\n\n\ndef give():\n    return 'c'\n\n\n"
         "def keep(thing):\n    return thing\n\n\n")
THEN = {
    "K": ("def go(a=K):\n    return a\n\n\nclass Job(object):\n    text = K\n\n\nPAIR = (K, 'x')\n",
          ("K", "go()", "Job.text", "Job().text", "PAIR[0]", "f'{K}'", "('c' if K == 'k' else mylib.load())", "(mylib.load() if K != 'k' else 'c')",
           "('c' if go() == 'k' else mylib.load())", "{'k': 'c'}.get(K, mylib.load())", "('c' if K in ('k', 'l') else mylib.load())",
           "('c' if PAIR == ('k', 'x') else mylib.load())", "('c' if Job.text.startswith('k') else mylib.load())", "('c' if K else mylib.load())")),
    "Base": ("class Job(Base):\n    def both(self):\n        return self.name()\n\n\nTABLE = {'b': Base}\nMADE = Base()\n\n\ndef use(c=Base):\n"
             "    return c().name()\n", ("Base().name()", "Base().host", "Base.host", "Job().name()", "Job().host", "Job.host", "Job().both()",
                                         "TABLE['b']().host", "MADE.host", "MADE.name()", "use(Base)", "use()")),
    "give": ("TABLE = {'g': give}\npart = partial(give)\n\n\ndef call():\n    return give()\n\n\ndef run(f=give):\n    return f()\n",
             ("give()", "call()", "TABLE['g']()", "run(give)", "run()", "part()", "('c' if give() == 'c' else mylib.load())")),
    "dataclass": ("@dataclass\nclass Job(object):\n    host: str = 'a'\n", ("Job().host", "Job('b').host")),
    "NamedTuple": ("class Job(NamedTuple):\n    host: str = 'a'\n", ("Job().host", "Job('b').host")),
    "cache": ("@cache\ndef name():\n    return 'b'\n", ("name()",)), "lru_cache": ("@lru_cache(maxsize=None)\ndef name():\n    return 'b'\n", ("name()",)),
    "functools": ("@functools.lru_cache()\ndef name():\n    return 'b'\n", ("name()",)),
    "keep": ("@keep\ndef name():\n    return 'g'\n\n\n@keep\nclass Job(object):\n    text = 'h'\n", ("name()", "Job.text", "Job().text")),
    "property": ("class Job(object):\n    @property\n    def text(self):\n        return 'c'\n", ("Job().text",)),
    "staticmethod": ("class Job(object):\n    @staticmethod\n    def make():\n        return 'd'\n", ("Job().make()", "Job.make()")),
}


def names():
    for name, (then, uses) in THEN.items():
        for bind, use in itertools.product(BIND, uses):
            again = bind.replace("{n}", name) + "\n\n"
            yield _program(FIRST + again + then + "\n\n", "pass", "str(%s)" % use)
            yield _program(FIRST + then + "\n\n" + again, "pass", "str(%s)" % use)


# ---------------------------------------------------------------------------------------------------------------
# A name a class body binds, and reads before that: then it is the module's
# ---------------------------------------------------------------------------------------------------------------

BODY = ("{n} = mylib.look({n})", "{n} += mylib.load()", "{n} |= {'a': mylib.load()}", "other = {n}//{n} = 1//mylib.look(other)", "mylib.look({n})//{n} = 1",
        "if mylib.more()://    {n} = 1//mylib.look({n})", "for {n} in [{n}]://    mylib.look({n})", "{n}, other = mylib.look({n}), 1", "({n} := mylib.look({n}))",
        "def {n}(self, a=mylib.look({n}))://    return a", "class {n}({n})://    got = mylib.look(mylib)", "{n} = [mylib.look(x) for x in [{n}]]",
        "with mylib.open({n}) as {n}://    pass", "try://    {n} = mylib.look({n})//finally://    pass", "{n} = mylib.wrap({n})", "del other//{n} = 1", "{n} = 1")
HELD = {"xs": ("xs = ['ls']", "xs[0]"), "table": ("table = {'a': 'ls'}", "table['a']"), "Base": ("", "Base.host"), "job": ("job = Base()", "job.host"),
        "job2": ("job2 = Data('a')", "job2.value"), "text": ("text = 'ls'", "text")}
SOMETIMES = ("if mylib.more()://    name = 'ls'", "for name in mylib.load() and ['ls']://    pass", "try://    mylib.fail()//    name = 'ls'//except Exception://    pass",
             "while mylib.more()://    name = 'ls'//    break", "name = 'ls'//if mylib.more()://    del name", "")


def bodies():
    for (name, (made, use)), body in itertools.product(HELD.items(), BODY):
        head = "class Base(object):\n    host = 'a'\n\n\n" + LISTS + made + "\n\n\nclass Change(object):\n    other = 1\n" + _lines(body.replace("{n}", name))
        yield _program(head + "\n\n", "pass", use)
    for sometimes in SOMETIMES:
        for use in ("Job.text", "Job().text", "Job().go()"):
            head = "name = mylib.load()\n\n\nclass Job(object):\n    other = 1\n" + _lines(sometimes) + "    text = name\n\n    def go(self):\n        return self.text\n"
            yield _program(head + "\n\n", "pass", use)


# ---------------------------------------------------------------------------------------------------------------
# A function whose parameter is run, however it is called
# ---------------------------------------------------------------------------------------------------------------

CALL = (
    "run(mylib.load())", "run(cmd=mylib.load())", "run(*[mylib.load()])", "run(*mylib.load())", "run(**{'cmd': mylib.load()})", "run(**mylib.load())",
    "r = run//r(mylib.load())", "[run][0](mylib.load())", "{'r': run}['r'](mylib.load())", "(run if mylib.more() else print)(mylib.load())",
    "(run or print)(mylib.load())", "run.__call__(mylib.load())", "getattr(run, '__call__')(mylib.load())", "globals()['run'](mylib.load())",
    "TABLE['run'](mylib.load())", "TABLE.get('run')(mylib.load())", "Holder.go(mylib.load())", "Holder().call(mylib.load())", "Holder.kept[0](mylib.load())",
    "give()(mylib.load())", "through(run)", "through()", "through(f=run)", "partial(run, mylib.load())()", "partial(run)(mylib.load())",
    "partial(run, cmd=mylib.load())()", "list(map(run, [mylib.load()]))", "list(map(run, mylib.load()))", "list(filter(run, [mylib.load()]))",
    "sorted([mylib.load(), 'a'], key=run)", "max([mylib.load(), 'a'], key=run)", "[mylib.load()].sort(key=run)", "functools.reduce(run, [mylib.load(), 1])",
    "[run(x) for x in [mylib.load()]]", "any(run(x) for x in mylib.load())", "for x in (mylib.load(), 'ls')://    run(x)", "(lambda f: f(mylib.load()))(run)",
    "mylib.on('x', run)", "mylib.on(f=run)", "mylib.on([run])", "mylib.on({'x': run})", "mylib.on(lambda: run)", "mylib.on(partial(run))", "mylib.handler = run",
    "mylib.handlers['x'] = run", "atexit.register(run, mylib.load())", "threading.Timer(0, run, [mylib.load()]).function(mylib.load())",
    "t = threading.Thread(target=run, args=(mylib.load(),))//t.run()", "eval('run')(mylib.load())", "exec('run(mylib.load())')", "locals().get('no', run)(mylib.load())",
    "operator.call(run, mylib.load())", "functools.wraps(run)(lambda *a: run(*a))(mylib.load())", "re.sub('a', lambda m: run(mylib.load()) or '', 'a')",
    "contextlib.suppress(Exception).__class__ and run(mylib.load())", "run((mylib.load()))", "run(mylib.load() or 'ls')", "run('ls' if mylib.more() else mylib.load())",
    "run(x := mylib.load())", "run('ls')", "print(run)", "run('ls', 1)", "again('ls')")
RUN = ("def run(cmd, *more):\n    os.system(cmd)\n    return 0\n", "def run(cmd='ls', *more):\n    os.system(cmd)\n    return 0\n",
       "def run(cmd, *more):\n    def inner():\n        os.system(cmd)\n    inner()\n    return 0\n",
       "def inner(text):\n    os.system(text)\n\n\ndef run(cmd, *more):\n    inner(cmd)\n    return 0\n", "run = lambda cmd, *more: os.system(cmd) and 0\n",
       "def run(cmd, *more):\n    for one in [cmd]:\n        os.system(one)\n    return 0\n", "def run(cmd, *more):\n    cmd = cmd or 'df'\n    os.system(cmd)\n    return 0\n",
       "def run(cmd, *more):\n    if cmd:\n        os.system('nc ' + cmd)\n    return 0\n")
CALLERS = """import atexit, re, threading


TABLE = {'run': run}


class Holder(object):
    go = staticmethod(run)
    kept = [run]

    def call(self, cmd):
        return run(cmd)


def give():
    return run


def through(f=run):
    return f(mylib.load())


def again(cmd, n=2):
    if n:
        run(cmd)
        again(mylib.load(), n - 1)


"""


def callers():
    for run, call in itertools.product(RUN, CALL):
        yield _program(run + "\n\nrun('ls')\n\n\n" + CALLERS, call)
        yield _program(run + "\n\nrun('ls')\n\n\n" + CALLERS + "".join(line + "\n" for line in call.split("//")) + "\n\n", "run('df')")


# ---------------------------------------------------------------------------------------------------------------
# A text from outside, let through by a test, and every way round the test
# ---------------------------------------------------------------------------------------------------------------

TESTS = (
    "cmd in ALLOWED", "cmd in ('ls', 'df')", "cmd in {'ls': 1}", "cmd in ALLOWED.copy()", "cmd == 'ls'", "'ls' == cmd", "not cmd != 'ls'", "cmd == 'ls' or cmd == 'df'",
    "any(cmd == x for x in ALLOWED)", "re.fullmatch('ls|df', cmd)", "re.compile('ls|df').fullmatch(cmd)", "cmd in TABLE", "cmd in TABLE.keys()", "TABLE.get(cmd)",
    # ... those that look at a part of it only, or at something else
    "cmd in 'ls df'", "cmd.startswith('ls')", "cmd.endswith('ls')", "'ls' in cmd", "cmd[:2] == 'ls'", "cmd.split()[0] in ALLOWED", "cmd.strip() in ALLOWED",
    "cmd.lower() in ALLOWED", "cmd.partition(' ')[0] == 'ls'", "re.match('ls|df', cmd)", "re.search('^(ls|df)$', cmd, re.M)", "re.match('^(ls|df)', cmd)",
    "len(cmd) == 4", "cmd", "cmd != 'ls'", "cmd not in ALLOWED", "not cmd == 'ls'", "cmd in ALLOWED or mylib.more()", "cmd == 'ls' or cmd", "mylib.ok(cmd)", "cmd in mylib.ALLOWED",
    "cmd in [cmd]", "cmd == mylib.load()", "cmd == cmd", "any(cmd != x for x in ALLOWED)", "all(cmd != x for x in ALLOWED)", "set(cmd) <= set('lsdf ')", "other == 'ls'",
    "isinstance(cmd, str)", "cmd is not None", "cmd > 'a'", "cmd <= 'ls'")
ROUND = ("pass", "cmd = mylib.load()", "cmd = other", "cmd += other", "cmd += ' -l'", "cmd = cmd.replace('l', other)", "cmd, other = other, cmd", "for cmd in [other]://    pass",
         "def put()://    nonlocal cmd//    cmd = other//put()", "[cmd := x for x in [other]]", "with mylib.open() as cmd://    pass", "mylib.look(cmd)", "del cmd//cmd = other",
         "try://    cmd = other//finally://    pass", "exec('cmd = other')", "if mylib.more()://    cmd = other", "while other://    cmd = other//    break")
GUARD = ("if {t}://    {r}//    os.system(cmd)", "if not ({t})://    return 'no'//{r}//os.system(cmd)", "if {t}://    pass//else://    return 'no'//{r}//os.system(cmd)",
         "if not ({t})://    mylib.abort(400)//{r}//os.system(cmd)", "if not ({t})://    print('no')//{r}//os.system(cmd)", "while not ({t})://    cmd = mylib.load()//{r}//os.system(cmd)",
         "{r}//os.system(cmd if {t} else 'x')", "{r}//({t}) and os.system(cmd)", "{r}//({t}) or os.system(cmd)", "if {t}://    pass//{r}//os.system(cmd)",
         "ok = {t}//{r}//if ok://    os.system(cmd)", "try://    assert {t}//except AssertionError://    pass//{r}//os.system(cmd)",
         "for one in [cmd]://    if not ({t})://        break//{r}//os.system(cmd)", "for one in 'ab'://    if not ({t})://        continue//    {r}//    os.system(cmd)")
ALLOW = "import re\nALLOWED = ['ls', 'df']\nTABLE = {'ls': 1, 'df': 2}\n\n\n"


def _indented(guard, test, way):
    """`guard` with `way`, whose lines get the indent of the line it stands in."""
    out = []
    for line in guard.replace("{t}", test).split("//"):
        if line.strip() == "{r}":
            out += [line[:len(line) - 3] + part for part in way.split("//")]
        else:
            out.append(line)
    return "//".join(out)


def guards():
    for start in ("cmd = request.args.get('a', '')//other = request.args.get('b', '')//", "cmd = mylib.load()//other = mylib.load()//"):
        for guard, test in itertools.product(GUARD, TESTS):
            yield _program(ALLOW, start + _indented(guard, test, "pass"))
        for guard, test, way in itertools.product(GUARD, TESTS[:14], ROUND[1:]):
            yield _program(ALLOW, start + _indented(guard, test, way))
    for change in ("ALLOWED.append(mylib.load())", "ALLOWED += mylib.load()", "TABLE[mylib.load()] = 1", "mylib.look(ALLOWED, TABLE)", "ALLOWED = mylib.load()", "TABLE = mylib.load()",
                   "from mylib import *", "import re//re.fullmatch = mylib.load", "def change()://    global ALLOWED, TABLE//    ALLOWED = TABLE = mylib.load()"):
        for guard, test in itertools.product(GUARD[:4], TESTS[:14]):
            yield _program(ALLOW + "".join(line + "\n" for line in change.split("//")) + "\n\n", start + _indented(guard, test, "pass"))


# ---------------------------------------------------------------------------------------------------------------
# The fields of a data class: under what names it is declared, times what it declares, times what it is handed
# ---------------------------------------------------------------------------------------------------------------

DATA = """import dataclasses, functools, mylib, os, typing
from dataclasses import KW_ONLY, InitVar, dataclass, field
from flask import Flask, request
from typing import ClassVar
app = Flask(__name__)
Text = str
"""
# (what comes before the class, what comes first in its body, and the names of dataclass, field, ClassVar and KW_ONLY there)
CALLED = (
    ("", "", "dataclass", "field", "ClassVar", "KW_ONLY"),
    ("", "", "dataclasses.dataclass", "dataclasses.field", "typing.ClassVar", "dataclasses.KW_ONLY"),
    ("dc, fd, CV, KW = dataclass, field, ClassVar, KW_ONLY\n", "", "dc", "fd", "CV", "KW"),
    ("dc = dataclass\nfd = field\nCV = ClassVar\nKW = KW_ONLY\n", "", "dc", "fd", "CV", "KW"),
    ("", "    fd = field\n    CV = ClassVar\n    KW = KW_ONLY\n", "dataclass", "fd", "CV", "KW"),
    ("from dataclasses import KW_ONLY as KW, dataclass as dc, field as fd\nfrom typing import ClassVar as CV\n", "", "dc", "fd", "CV", "KW"),
    ("from mylib import dc, fd, CV, KW\n", "", "dc", "fd", "CV", "KW"),
    ("from typing import *\nfrom dataclasses import *\n", "", "dataclass", "field", "ClassVar", "KW_ONLY"),
    ("", "    def ClassVar():\n        return mylib.load()\n", "dataclass", "field", "ClassVar", "KW_ONLY"),
    ("", "    field = mylib.field\n", "dataclass", "field", "ClassVar", "KW_ONLY"),
    ("ClassVar = mylib.load()\n", "", "dataclass", "field", "ClassVar", "KW_ONLY"),
    ("field = mylib.field\n", "", "dataclass", "field", "ClassVar", "KW_ONLY"),
    ("KW_ONLY = str\n", "", "dataclass", "field", "ClassVar", "KW_ONLY"),
    ("ClassVar = typing.List\n", "", "dataclass", "field", "ClassVar", "KW_ONLY"),
    ("", "", "dataclass", "field", "'ClassVar'", "'KW_ONLY'"),
    ("CV = ClassVar\nKW = KW_ONLY\n", "", "dataclass", "field", "'CV'", "'KW'"),
    ("def dc(cls):\n    return dataclass(cls)\n\n\ndef fd(**k):\n    return field(**k)\n", "", "dc", "fd", "ClassVar", "KW_ONLY"),
    ("dc = functools.partial(dataclass, kw_only=False)\nfd = functools.partial(field, init=False)\n", "", "dc", "fd", "ClassVar", "KW_ONLY"),
    ("class T(object):\n    dc, fd, CV, KW = staticmethod(dataclass), staticmethod(field), ClassVar, KW_ONLY\n", "", "T.dc", "T.fd", "T.CV", "T.KW"),
    ("later annotations", "", "dataclass", "field", "ClassVar", "KW_ONLY"), ("in the function", "", "dc", "fd", "CV", "KW"))
DECLARES = (
    "    prog: {CV}[str] = 'ping'\n", "    prog: {CV} = 'ping'\n", "    prog: str = {fd}(init=False, default='ping')\n", "    _: {KW}\n    prog: str = 'ping'\n",
    "    prog: str = 'ping'\n    _: {KW}\n", "    prog: str = {fd}(default='ping')\n", "    prog: str = {fd}(kw_only=True, default='ping')\n",
    "    prog: str = {fd}(default_factory=lambda: 'ping')\n", "    prog = 'ping'\n", "    prog: str = 'ping'\n", "    prog: InitVar[str] = 'ping'\n",
    "    prog: mylib.Text = 'ping'\n", "    prog: Text = 'ping'\n", "    prog: str = mylib.field(init=False)\n", "    prog: str\n")
HANDED = ("request.args['x']", "'b'", "'b', request.args['x']", "host=request.args['x']", "prog=request.args['x']", "", "*[request.args['x']]")
DECORATED = ("@{dc}\n", "@{dc}(kw_only=True)\n", "@{dc}(init=False)\n")


def declared():
    for (before, first, dc, fd, cv, kw), declares, handed, deco in itertools.product(CALLED, DECLARES, HANDED, DECORATED):
        body = declares.replace("{CV}[str]", cv[:-1] + "[str]'" if cv[0] == "'" else cv + "[str]").replace("{CV}", cv).replace("{fd}", fd).replace("{KW}", kw)
        cls = deco.replace("{dc}", dc) + "class Job(object):\n" + first + body + "    host: str = 'a'\n"
        for use in ("job.host", "job.prog"):
            made = "    job = Job(" + handed + ")\n    os.system('nc ' + " + use + ")\n"
            if before == "in the function":
                yield (DATA + "\n\n@app.route('/f')\ndef f():\n    dc, fd, CV, KW = dataclass, field, ClassVar, KW_ONLY\n\n"
                       + _lines(cls.rstrip("\n").replace("\n", "//")) + made)
            else:
                later = before == "later annotations"
                yield ("from __future__ import annotations\n" if later else "") + DATA + ("" if later else before) + "\n\n" + cls + (
                    "\n\n@app.route('/f')\ndef f():\n") + made


# ---------------------------------------------------------------------------------------------------------------
# ... and what its annotations say: times where their names are bound, times how they are written
# ---------------------------------------------------------------------------------------------------------------

_MARKS = "from dataclasses import KW_ONLY\nfrom typing import ClassVar\n"
_BY_A_CALL = "def bring():\n    global ClassVar, KW_ONLY\n    from dataclasses import KW_ONLY\n    from typing import ClassVar\n\n\nbring()\n"


def _under(head):
    return head + ":\n" + "".join("    " + line + "\n" for line in _MARKS.splitlines())


# (what stands before the class, and what after it)
PLACED = (
    (_MARKS, ""), ("", ""), ("", _MARKS), (_under("if typing.TYPE_CHECKING"), ""), (_under("if False"), ""), (_under("if mylib.more()"), ""),
    (_under("try") + "except ImportError:\n    pass\n", ""), (_BY_A_CALL, ""), ("", _BY_A_CALL), (_MARKS + "del ClassVar, KW_ONLY\n", ""),
    (_MARKS + "CV = ClassVar\nKW = KW_ONLY\n", ""), (_MARKS, "CV = ClassVar\nKW = KW_ONLY\n"),
    (_MARKS + "if mylib.more():\n    CV = ClassVar\n    KW = KW_ONLY\nelse:\n    CV = KW = str\n", ""))
SAYS = tuple("    prog: " + x + " = 'ping'\n    host: str = 'a'\n" for x in (
    "ClassVar[str]", "ClassVar", "typing.ClassVar[str]", "CV[str]", "'ClassVar[str]'", "'CV[str]'", "'(CV)[str]'", "'CV[str] | None'",
    "'typing.Optional[CV[str]]'", "'typing.ClassVar[str]'", "str | None", "'str'", "'Unknown'", "Unknown", "typing.Annotated[str, ClassVar]",
    "typing.cast(str, ClassVar)", "(ClassVar if mylib.more() else str)", "getattr(typing, 'ClassVar')")) + tuple(
    x.replace("{KW}", kw) for x in ("    _: {KW}\n    prog: str = 'ping'\n    host: str = 'a'\n", "    prog: str = 'ping'\n    _: {KW}\n    host: str = 'a'\n")
    for kw in ("KW_ONLY", "dataclasses.KW_ONLY", "'KW_ONLY'", "KW", "'KW'"))


def annotated():
    for (before, after), body, head, late, handed, read in itertools.product(
            PLACED, SAYS, ("@dataclass\nclass Job(object):\n", "class Job(typing.NamedTuple):\n"), ("", "from __future__ import annotations\n"),
            ("request.args['x']", "'b', request.args['x']"), ("prog", "host")):
        if "    _: " not in body or head[0] == "@":
            yield (late + DATA.replace("KW_ONLY, ", "").replace("from typing import ClassVar\n", "") + before + "\n\n" + head + body + "\n\n" + after
                   + "\n\n@app.route('/f')\ndef f():\n    job = Job(" + handed + ")\n    os.system('nc ' + job." + read + ")\n")


# ---------------------------------------------------------------------------------------------------------------
# A block whose exception may be swallowed: by which manager, under what name, times what the block leaves undone
# ---------------------------------------------------------------------------------------------------------------

SWALLOWS = (
    "    try:\n        yield 'a'\n    except Exception:\n        pass\n", "    yield 'a'\n", "    try:\n        yield 'a'\n    finally:\n        print('x')\n",
    "    with contextlib.suppress(Exception):\n        yield 'a'\n", "    try:\n        yield 'a'\n    except ValueError:\n        print('x')\n",
    "    with mylib.open():\n        yield 'a'\n")
MANAGER = (
    ("", "@contextmanager\n"), ("", "@contextlib.contextmanager\n"), ("cm = contextmanager\n\n\n", "@cm\n"), ("", "@mylib.contextmanager\n"),
    ("from contextlib import contextmanager as cm\n\n\n", "@cm\n"), ("contextmanager = mylib.contextmanager\n\n\n", "@contextmanager\n"),
    ("", "@mylib.wrap\n@contextmanager\n"), ("", "@contextmanager\n@mylib.wrap\n"), ("def cm(f):\n    return contextmanager(f)\n\n\n", "@cm\n"),
    ("from contextlib import *\n\n\n", "@contextmanager\n"))
EXIT = ("return True", "pass", "return mylib.more()", "return e", "return False", "return self.quiet", "raise ValueError('x')", "return not e")
OPENED = ("contextlib.suppress(Exception)", "contextlib.suppress(ValueError)", "contextlib.nullcontext()", "contextlib.closing(mylib.open())", "mylib.open()",
          "open('x')", "contextlib.ExitStack()", "KEPT", "(contextlib.nullcontext() if mylib.more() else contextlib.suppress(Exception))", "given()", "Quiet(Exception)")
BLOCK = (
    "cmd = mylib.load()//with {m}://    mylib.fail()//    cmd = 'ls'", "cmd = mylib.load()//with {m}://    assert mylib.more() == 'zz'//    cmd = 'ls'",
    "cmd = 'ls'//with {m}://    cmd = mylib.load()//    raise ValueError(cmd)", "cmd = mylib.load()//with {m}://    if mylib.more()://        return 'x'//    cmd = 'ls'",
    "cmd = mylib.load()//for n in 'ab'://    with {m}://        mylib.fail()//        cmd = 'ls'", "cmd = mylib.load()//with {m}, contextlib.nullcontext()://    mylib.fail()//    cmd = 'ls'",
    "cmd = mylib.load()//with {m}://    with contextlib.nullcontext()://        mylib.fail()//        cmd = 'ls'", "cmd = mylib.load()//with {m}://    cmd = risky()",
    "cmd = mylib.load()//with {m}://    if cmd != 'ls'://        mylib.abort(400)//    cmd = 'df'", "cmd = mylib.load()//with {m}://    cmd, n = mylib.load()//    cmd = 'ls'",
    "cmd = mylib.load()//with {m}://    n = int(cmd)//    cmd = 'ls'", "cmd = mylib.load()//with {m}://    n = [][0]//    cmd = 'ls'")
KEEPERS = ("from contextlib import contextmanager\n\n\nKEPT = contextlib.suppress(Exception)\n\n\ndef given():\n    return contextlib.suppress(Exception)\n\n\n"
           "class Quiet(contextlib.suppress):\n    pass\n\n\ndef risky():\n    mylib.fail()\n    return 'ls'\n\n\n")


def managers():
    made = [(before + deco + "def held():\n" + body, "held()") for (before, deco), body in itertools.product(MANAGER, SWALLOWS)]
    made += [("class Held(object):\n    @contextmanager\n    def held(self):\n" + _lines(body.rstrip("\n").replace("\n", "//")), "Held().held()")
             for body in SWALLOWS]
    made += [("class Held(%s):\n    quiet = True\n\n    def __enter__(self):\n        return self\n\n    def __exit__(self, t, e, b):\n        %s\n" % (
        base, body), "Held()") for base, body in itertools.product(("object", "mylib.Base", "contextlib.AbstractContextManager"), EXIT)]
    made += [("", opened) for opened in OPENED]
    for (head, manager), block in itertools.product(made, BLOCK):
        yield _program(KEEPERS + head + "\n\n", block.replace("{m}", manager), "cmd")


# ---------------------------------------------------------------------------------------------------------------
# Every place where an expression can stand, times something there that changes what is run later, times where it all stands
# ---------------------------------------------------------------------------------------------------------------

# (what a harmless expression would be there, and the places)
PLACES = (
    ("1", ("{e}", "z = {e}", "z = y = {e}", "z = 1//z += {e}", "z, y = 1, {e}", "z = [*'a', {e}]", "z = {}//z[{e}] = 1", "z = {1: 1}.get(1, {e})", "z = 'abc'[:{e}]", "z = 'abc'[::{e}]",
        "z = {1: 1}//del z[{e}]", "z = {e}.real", "Base.x = {e}", "z = dict(a={e})", "z = str({e})", "z = 1 and {e}", "z = 0 or {e}", "z = not {e}", "z = -{e}", "z = 1 + {e}",
        "z = 1 < {e}", "if {e}://    pass", "if not cmd://    pass//elif {e}://    pass", "while {e}://    break", "z = 1 if {e} else 2", "z = {e} if cmd else 2", "assert {e}",
        "try://    assert not cmd, {e}//except AssertionError://    pass", "z = {}//for z[{e}] in [1]://    pass", "for z in []://    pass//else://    {e}",
        "z = [{e} for y in 'a']", "z = [y for y in 'a' if {e}]", "z = {{e}}", "z = {{e}: 1}", "z = {1: {e}}", "z = {y: {e} for y in 'a'}", "z = list({e} for y in 'a')",
        "z = sum({e} for y in 'a')", "z = f'{{e}}'", "z = f'{1:{{e}}}'", "z = f'{{e}!r}'", "z = '%s' % {e}", "z = '{}'.format({e})", "with contextlib.nullcontext({e})://    pass",
        "z = {}//with contextlib.nullcontext(1) as z[{e}]://    pass", "try://    raise Err()//except Err://    {e}",
        "try://    pass//except Err://    pass//else://    {e}", "try://    pass//finally://    {e}", "with contextlib.suppress(Err)://    {e}//    raise Err()",
        "def g(x={e})://    pass", "def g(*, x={e})://    pass", "z = lambda x={e}: x", "@functools.lru_cache({e})//def g()://    pass", "async def g(x={e})://    pass",
        "class G(object)://    {e}", "class G(object)://    x = {e}", "@dataclass//class G(object)://    x: int = {e}",
        "@dataclass//class G(object)://    x: int = field(default={e})", "class G(object)://    class I(object)://        x = {e}", "match {e}://    case 1://        pass",
        "match 1://    case 1 if {e}://        pass", "match 1://    case 1://        {e}", "match 1://    case 2://        pass//    case _://        {e}",
        "match [{e}]://    case [z]://        pass", "global q//q = {e}", "(z := {e})", "def g()://    return {e}//g()", "def g()://    yield {e}//list(g())",
        "def g(x=1)://    return x//g({e})", "print({e})", "async def g()://    await mylib.wait({e})//mylib.run(g())",
        "async def g()://    async with mylib.open({e})://        pass//mylib.run(g())",
        "async def g()://    async for z in mylib.rows({e})://        pass//mylib.run(g())",
        "async def g()://    return [z async for z in mylib.rows({e})]//mylib.run(g())")),
    ("{}", ("z = dict(**{e})",)),
    ("[]", ("z = print(*{e})",)),
    ("int", ("z = {e}()", "def g(x: {e})://    pass", "def g() -> {e}://    pass", "def g(*x: {e})://    pass", "def g(*, x: {e} = 1)://    pass", "def g(**x: {e})://    pass",
        "@mylib.route//def g(x: {e})://    pass", "@mylib.route//def g() -> {e}://    pass", "def g(x: list[{e}])://    pass", '@mylib.route//def g(x: "{e}")://    pass',
        "z: {e} = 1", "z: {e}", "Base.x: {e} = 1", "class G(object)://    x: {e} = 1", "class G(object)://    x: {e}", "@dataclass//class G(object)://    x: {e} = 1",
        "class G(object)://    def g(self, x: {e})://        pass", "@mylib.model//class G(object)://    x: {e} = 1", "type Z = {e}", "def g[T: {e}](x: T)://    pass",
        "class G[T: {e}](object)://    pass")),
    ("2", ("z = 0 < 1 < {e}",)),
    ("[1]", ("z = 1 in {e}", "for z in {e}://    pass", "z = [y for y in {e}]")),
    ("contextlib.nullcontext()", ("with {e}://    pass",)),
    ("Err()", ("try://    raise {e}//except Exception://    pass",)),
    ("None", ("try://    raise Err() from {e}//except Err://    pass",)),
    ("Err", ("try://    raise Err()//except {e}://    pass", "try://    raise Err()//except ValueError://    pass//except {e}://    pass")),
    ("(lambda f: f)", ("@{e}//def g()://    pass", "@{e}//class G(object)://    pass")),
    ("Base", ("class G({e})://    pass",)),
    ("type", ("class G(metaclass={e})://    pass",)),
    ("str", ("sorted('ab', key={e})",)),
    ("0", ("z = [1]//del z[{e}]",)),
)
OWN = "def own(x=None)://    CMDS[0] = mylib.load()//    return x//"
BINDS = "def binds(x=None)://    global cmd//    cmd = mylib.load()//    return x//"
# (what stands there, the function it calls, and what is run later)
DOES = (("own({v})", OWN, "CMDS[0]"), ("binds({v})", BINDS, "cmd"), ("mylib.register(CMDS)", "", "CMDS[0]"), ("(cmd := mylib.load())", "", "cmd"),
        ("(CMDS.append(mylib.load()) or CMDS.pop(0) or {v})", "", "CMDS[0]"), ("([own() for _ in 'a'] and {v})", OWN, "CMDS[0]"),
        ("(lambda: own({v}))()", OWN, "CMDS[0]"))
HOLDS = "CMDS = ['ls']//cmd = 'ls'//"


def places():
    for value, codes in PLACES:
        for code, (does, own, read) in itertools.product(codes, DOES):
            code = code.replace("{e}", does.replace("{v}", value)) + "//"
            head = "class Err(Exception):\n    pass\n\n\nclass Base(object):\n    pass\n\n\n"
            held = head + (HOLDS + own).replace("//", "\n") + "\n\n"
            yield _program(held + code.replace("//", "\n") + "\n\n", "", read)
            yield _program(held, ("global cmd//" if own == BINDS else "") + code, read)
            yield _program(held + "@app.route('/g')\ndef g_():\n" + _lines("global cmd//" + code) + "\n\n", "", read)
            inside = HOLDS + own.replace("global", "nonlocal")
            yield _program(head, inside + code, read)
            yield _program(head, inside + "for _ in 'ab'://    os.system('nc ' + " + read + ")//    " + code.replace("//", "//    "))
            if not own:
                yield _program(head + "class Held(object):\n" + _lines(HOLDS + code) + "\n\n", "", "Held." + read)


FAMILIES = (lists, unusual, late, fields, names, bodies, callers, guards, declared, annotated, managers, places) + flow_statements.FAMILIES
# What the engine may say of a call only when nothing from outside arrives as it came. In the other families a text may be put
# together from what is clean and what is not; here it is one text, let through by the test or not.
SAID = {"guards": ("fixed", "sanitised", "bound")}


# (the families with grammar that not every Python takes)
NEWER = (places,) + flow_statements.FAMILIES


def taken(program):
    """Is it a program to the Python that runs? (Some of the grammar is newer than some Pythons, and 3.14 took some back.)"""
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            compile(program, "<program>", "exec")
        return True
    except SyntaxError:
        return False


def programs():
    """[(family, program)]: all of them, each once."""
    seen, out = set(), []
    for family in FAMILIES:
        for text in family():
            if text not in seen and (family not in NEWER or taken(text)):
                seen.add(text)
                out.append((family.__name__, text))
    return out
