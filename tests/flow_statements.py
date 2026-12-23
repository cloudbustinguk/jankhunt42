"""More families of small Python programs, for what one statement does: where it stores, where it may stop, what it hands to a
call, which argument becomes which parameter, in what order its parts are worked out, and what Python calls by itself.

See tests/flow_families.py, which holds the others and runs these with them. `//` starts a new line in the tables, indented as
the line it stands in; `{o}` is something from outside."""
import itertools

START = """import asyncio, collections, contextlib, copy, functools, itertools, mylib, operator, os, pickle, re, shlex, sqlite3, subprocess
import types, typing, weakref
from dataclasses import dataclass
from flask import Flask, request
from functools import partial, wraps
from subprocess import Popen, run
app = Flask(__name__)


"""
OUTSIDE = "mylib.load()"


def _lines(text, indent="    "):
    return "".join(indent + line + "\n" for line in text.split("//") if line)


def _served(head, body):
    return START + head + "@app.route('/f')\ndef f():\n" + _lines(body)


# ---------------------------------------------------------------------------------------------------------------
# Where a value is stored, times how the place is written, times what stores it
# ---------------------------------------------------------------------------------------------------------------

# (where a value is stored, and what is read then)
STORED = (("xs", "xs[0]"), ("xs", "' '.join(xs)"), ("d", "d[0]"), ("d", "d.get(0)"), ("zs[0]", "zs[0][0]"), ("zs[0]", "' '.join(zs[0])"), ("ROWS", "ROWS[0]"),
    ("Job.rows", "Job.rows[0]"), ("ys", "xs[0]"))
AT = ("0", "i", "(n := 0)", "(0 if mylib.more() else 0)", "key()", "key((n := 0))", "[k for k in [0]][0]", "((i := 1) - 1)", "mylib.index()", ":1", "(n := 0):1", ":")
STORES = ("{t} = {o}", "{t} += {o}", "q = {t} = {o}", "{t}, q = {o}, 1", "q, {t} = 1, {o}", "(q, ({t}, r)) = (1, ({o}, 2))", "*{t}, q = [{o}, 1]",
    "for {t} in [{o}]://    pass", "for q, {t} in [(1, {o})]://    pass", "with contextlib.nullcontext({o}) as {t}://    pass",
    "with contextlib.nullcontext((1, {o})) as (q, {t})://    pass", "[0 for {t} in [{o}]]", "[0 for q, {t} in [(1, {o})]]", "[0 for q in 'a' for {t} in [{o}]]",
    "{0 for {t} in [{o}]}", "{0: 0 for {t} in [{o}]}", "list(0 for {t} in [{o}])", "{t}: str = {o}", "for _ in 'ab'://    {t} = {o}",
    "if mylib.more()://    {t} = {o}", "try://    {t} = {o}//except Exception://    pass", "def put()://    {t} = {o}//put()",
    "async def put()://    async for {t} in mylib.rows()://        pass//mylib.run(put())")
_HOLDS = "ROWS = ['ls', 'df']\n\n\nclass Job(object):\n    rows = ['ls', 'df']\n\n\ndef key(n=0):\n    return n\n\n\n"


def stores():
    for (place, read), at, store in itertools.product(STORED, AT, STORES):
        what = "[%s]" % OUTSIDE if ":" in at.replace(":=", "") else OUTSIDE
        body = "xs = ['ls', 'df']//d = {0: 'ls', 'a': 'df'}//zs = [['ls'], 'a']//i = 0//" + ("ys = xs//" if place == "ys" else "")
        yield _served(_HOLDS, body + store.replace("{t}", "%s[%s]" % (place, at)).replace("{o}", what) + "//os.system('nc ' + " + read + ")")


# ---------------------------------------------------------------------------------------------------------------
# Statements that may stop half way, times what stops them
# ---------------------------------------------------------------------------------------------------------------

# (`{s}` may stop there)
STOPS = ("mylib.fail()", "assert mylib.more() == 'zz'", "raise ValueError(cmd)", "n = int(cmd)", "n = [][0]", "return", "pass", "raise", "n = 1 / 0")
HALFWAY = ("cmd = 'ls'//try://    cmd = mylib.load()//    {s}//    cmd = 'ls'//except Exception://    pass//os.system('nc ' + cmd)",
    "cmd = mylib.load()//try://    {s}//    cmd = 'ls'//except Exception://    pass//os.system('nc ' + cmd)",
    "cmd = mylib.load()//try://    cmd = 'ls'//    {s}//except Exception://    pass//os.system('nc ' + cmd)",
    "cmd = 'ls'//try://    cmd = mylib.load()//    {s}//    cmd = 'ls'//except Exception://    os.system('nc ' + cmd)",
    "cmd = mylib.load()//try://    {s}//except Exception://    cmd = 'ls'//os.system('nc ' + cmd)",
    "cmd = 'ls'//try://    {s}//except Exception://    cmd = mylib.load()//os.system('nc ' + cmd)",
    "cmd = mylib.load()//try://    {s}//except Exception://    pass//else://    cmd = 'ls'//os.system('nc ' + cmd)",
    "cmd = 'ls'//try://    {s}//except Exception://    pass//else://    cmd = mylib.load()//os.system('nc ' + cmd)",
    "cmd = mylib.load()//try://    cmd = 'ls'//    {s}//except Exception://    cmd = mylib.load()//else://    os.system('nc ' + cmd)",
    "cmd = mylib.load()//try://    {s}//finally://    cmd = 'ls'//os.system('nc ' + cmd)",
    "cmd = 'ls'//try://    cmd = mylib.load()//    {s}//    cmd = 'ls'//finally://    os.system('nc ' + cmd)",
    "cmd = 'ls'//try://    {s}//finally://    cmd = mylib.load()//os.system('nc ' + cmd)",
    "cmd = mylib.load()//try://    {s}//    cmd = 'ls'//finally://    os.system('nc ' + cmd)",
    "cmd = mylib.load()//try://    {s}//    cmd = 'ls'//except ValueError://    pass//os.system('nc ' + cmd)",
    "cmd = mylib.load()//try://    {s}//    cmd = 'ls'//except ValueError://    cmd = 'ls'//except KeyError://    pass//os.system('nc ' + cmd)",
    "cmd = mylib.load()//try://    {s}//    cmd = 'ls'//except://    pass//os.system('nc ' + cmd)",
    "cmd = mylib.load()//try://    try://        {s}//    except Exception://        cmd = 'ls'//        raise//except Exception://    pass//os.system('nc ' + cmd)",
    "cmd = mylib.load()//try://    {s}//    cmd = 'ls'//except Exception://    return 'x'//os.system('nc ' + cmd)",
    "cmd = mylib.load()//try://    {s}//    cmd = 'ls'//except Exception://    mylib.abort(400)//os.system('nc ' + cmd)",
    "cmd = mylib.load()//try://    try://        {s}//        cmd = 'ls'//    finally://        pass//except Exception://    pass//os.system('nc ' + cmd)",
    "cmd = mylib.load()//try://    try://        {s}//    except ValueError://        cmd = 'ls'//except Exception://    pass//os.system('nc ' + cmd)",
    "cmd = mylib.load()//def g()://    nonlocal cmd//    try://        {s}//        cmd = 'ls'//    finally://        return 1//g()//os.system('nc ' + cmd)",
    "e = None//try://    cmd = mylib.load()//    raise ValueError(cmd)//except ValueError as x://    cmd = str(x)//    {s}//os.system('nc ' + cmd)",
    "cmd = 'ls'//try://    raise ValueError(mylib.load())//except ValueError as cmd://    {s}//    os.system(f'nc {cmd}')",
    "cmd = mylib.load()//with contextlib.suppress(Exception)://    {s}//    cmd = 'ls'//os.system('nc ' + cmd)",
    "cmd = mylib.load()//with mylib.open()://    {s}//    cmd = 'ls'//os.system('nc ' + cmd)",
    "cmd = mylib.load()//try://    with contextlib.suppress(ValueError)://        {s}//        cmd = 'ls'//except Exception://    pass//os.system('nc ' + cmd)",
    "cmd = mylib.load()//for _ in 'ab'://    if mylib.more()://        break//    cmd = 'ls'//os.system('nc ' + cmd)",
    "cmd = 'ls'//for _ in 'ab'://    if mylib.more()://        cmd = mylib.load()//        continue//    cmd = 'ls'//os.system('nc ' + cmd)",
    "cmd = mylib.load()//for _ in 'ab'://    if mylib.more()://        break//else://    cmd = 'ls'//os.system('nc ' + cmd)",
    "cmd = 'ls'//for _ in 'ab'://    if mylib.more()://        cmd = mylib.load()//        continue//else://    os.system('nc ' + cmd)",
    "cmd = 'ls'//for _ in 'ab'://    os.system('nc ' + cmd)//    {s}//    cmd = mylib.load()",
    "cmd = 'ls'//for _ in 'ab'://    try://        os.system('nc ' + cmd)//        cmd = mylib.load()//        {s}//        cmd = 'ls'//    except Exception://        continue",
    "cmd = 'ls'//for _ in 'ab'://    try://        cmd = mylib.load()//        {s}//        cmd = 'ls'//    except Exception://        break//os.system('nc ' + cmd)",
    "cmd = 'ls'//for _ in 'ab'://    try://        cmd = mylib.load()//        {s}//        break//    finally://        cmd = 'ls'//os.system('nc ' + cmd)",
    "cmd = 'ls'//for _ in 'ab'://    try://        {s}//        continue//    finally://        cmd = mylib.load()//os.system('nc ' + cmd)",
    "cmd = mylib.load()//while mylib.more()://    cmd = 'ls'//    {s}//os.system('nc ' + cmd)",
    "cmd = mylib.load()//while True://    if mylib.more()://        break//    cmd = 'ls'//os.system('nc ' + cmd)",
    "cmd = mylib.load()//while True://    cmd = 'ls'//    if mylib.more()://        break//    cmd = mylib.load()//os.system('nc ' + cmd)",
    "cmd = mylib.load()//while True://    try://        {s}//        cmd = 'ls'//        break//    except Exception://        if mylib.more()://            break//os.system('nc ' + cmd)",
    "cmd = None//while not cmd://    cmd = mylib.load()//os.system('nc ' + cmd)",
    "cmd = 'ls'//for _ in 'ab'://    for _2 in 'ab'://        if mylib.more()://            cmd = mylib.load()//            break//    else://        cmd = 'ls'//    if mylib.more()://        break//os.system('nc ' + cmd)",
    "cmd = 'ls'//for _ in 'ab'://    for _2 in 'ab'://        os.system('nc ' + cmd)//        cmd = mylib.load()//        {s}//    cmd = 'ls'",
    "if mylib.more()://    cmd = mylib.load()//    {s}//else://    cmd = 'ls'//os.system('nc ' + cmd)",
    "cmd = mylib.load()//if mylib.more()://    return 'x'//    cmd = 'ls'//os.system('nc ' + cmd)",
    "cmd = mylib.load()//if cmd != 'ls'://    {s}//os.system('nc ' + cmd)", "cmd = mylib.load()//if cmd != 'ls'://    {s}//    cmd = 'ls'//os.system('nc ' + cmd)",
    "cmd = mylib.load()//if mylib.more()://    cmd = 'ls'//elif mylib.more()://    {s}//os.system('nc ' + cmd)",
    "cmd = mylib.load()//match mylib.more()://    case 1://        cmd = 'ls'//    case 2://        {s}//os.system('nc ' + cmd)",
    "cmd = mylib.load()//match mylib.more()://    case 1://        cmd = 'ls'//    case _://        {s}//os.system('nc ' + cmd)",
    "cmd = 'ls'//match mylib.more()://    case cmd://        {s}//os.system('nc ' + cmd)",
    "cmd = 'ls'//match mylib.rows()://    case [cmd, *_]://        {s}//    case _://        pass//os.system('nc ' + cmd)",
    "cmd = 'ls'//match mylib.load()://    case cmd if mylib.more()://        {s}//os.system('nc ' + cmd)",
    "xs = ['ls']//match mylib.rows()://    case [_, *xs]://        {s}//os.system(' '.join(xs))",
    "cmd = 'ls'//match mylib.rows()://    case {'a': cmd}://        {s}//os.system('nc ' + cmd)",
    "d = {'a': 'ls'}//match mylib.rows()://    case {'b': 1, **d}://        {s}//os.system(d.get('a', 'x'))",
    "cmd = 'ls'//match mylib.load()://    case str(cmd)://        {s}//os.system('nc ' + cmd)",
    "cmd = 'ls'//match mylib.load()://    case ('a' | _) as cmd://        {s}//os.system('nc ' + cmd)",
    "cmd = 'ls'//match mylib.load()://    case 'a'://        pass//    case cmd://        pass//os.system('nc ' + cmd)",
    "cmd = 'ls'//del cmd//cmd = mylib.load()//os.system('nc ' + cmd)",
    "cmd = 'ls'//def g()://    nonlocal cmd//    cmd = mylib.load()//    yield 1//    cmd = 'ls'//for _ in g()://    os.system('nc ' + cmd)",
    "cmd = 'ls'//def g()://    nonlocal cmd//    cmd = mylib.load()//    yield 1//    cmd = 'ls'//next(g())//os.system('nc ' + cmd)",
    "cmd = mylib.load()//def g()://    nonlocal cmd//    cmd = 'ls'//    yield 1//g()//os.system('nc ' + cmd)",
    "cmd = mylib.load()//def g()://    nonlocal cmd//    cmd = 'ls'//if mylib.more()://    g()//os.system('nc ' + cmd)",
    "cmd = mylib.load()//def g()://    nonlocal cmd//    {s}//    cmd = 'ls'//try://    g()//except Exception://    pass//os.system('nc ' + cmd)",
    "cmd = mylib.load()//mylib.more() and (cmd := 'ls')//os.system('nc ' + cmd)", "cmd = mylib.load()//mylib.more() or (cmd := 'ls')//os.system('nc ' + cmd)",
    "cmd = mylib.load()//q = (cmd := 'ls') if mylib.more() else 1//os.system('nc ' + cmd)",
    "cmd = mylib.load()//[(cmd := 'ls') for _ in mylib.rows()]//os.system('nc ' + cmd)", "cmd = mylib.load()//mylib.more() < 2 < (cmd := 3)//os.system('nc ' + cmd)",
    "cmd = mylib.load()//any((cmd := 'ls') for _ in mylib.rows())//os.system('nc ' + cmd)",
    "cmd = mylib.load()//for cmd in ['ls'][:mylib.n()]://    pass//os.system('nc ' + cmd)", "cmd = mylib.load()//for cmd in ['ls']://    pass//os.system('nc ' + cmd)",
    "cmd = mylib.load()//for cmd in []://    pass//os.system('nc ' + cmd)", "cmd = 'ls'//with mylib.open() as cmd://    {s}//os.system('nc ' + cmd)",
    "cmd = mylib.load()//with contextlib.suppress(Exception), contextlib.nullcontext('ls') as cmd://    pass//os.system('nc ' + cmd)",
    "cmd = mylib.load()//try://    from mylib import ls as cmd//except ImportError://    cmd = 'ls'//os.system('nc ' + cmd)",
    "cmd = mylib.load()//assert cmd == 'ls'//os.system('nc ' + cmd)", "cmd = mylib.load()//assert cmd != 'ls'//os.system('nc ' + cmd)")


def halfway():
    for text, stop in itertools.product(HALFWAY, STOPS):
        text = text.replace("{s}", stop)
        yield _served("", text)
        yield _served("", "for _z in 'ab'://    " + text.replace("//", "//    "))


# ---------------------------------------------------------------------------------------------------------------
# Every way to hand a call what it runs, times where something from outside stands in it, times the call's options
# ---------------------------------------------------------------------------------------------------------------

# (a call that runs something, `{t}` what it runs, `{k}` its other options)
RUNS = ("os.system({t}{k})", "os.popen({t}{k})", "subprocess.run({t}{k})", "subprocess.run(args={t}{k})", "subprocess.call({t}{k})", "subprocess.check_call({t}{k})",
    "subprocess.check_output({t}{k})", "subprocess.Popen({t}{k})", "subprocess.getoutput({t}{k})", "subprocess.getstatusoutput({t}{k})", "run({t}{k})",
    "Popen({t}{k})", "partial(subprocess.run, shell=True)({t}{k})", "partial(subprocess.run, {t}{k})()", "go = subprocess.run//go({t}{k})",
    "getattr(subprocess, 'run')({t}{k})", "subprocess.run(*[{t}]{k})", "subprocess.run(**dict(args={t}{k}))", "kw = dict(args={t}{k})//subprocess.run(**kw)",
    "kw = {}//kw['args'] = {t}//subprocess.run(shell=True, **kw)", "asyncio.create_subprocess_shell({t}{k})", "asyncio.create_subprocess_exec(*{t}{k})",
    "asyncio.create_subprocess_exec('ls', {t}{k})", "os.execv('/bin/ls', {t}{k})", "os.execvp({t}, ['ls']{k})", "os.execl('/bin/ls', 'ls', {t}{k})",
    "os.spawnv(os.P_WAIT, '/bin/ls', {t}{k})", "os.spawnl(os.P_WAIT, '/bin/ls', 'ls', {t}{k})", "eval({t}{k})", "exec({t}{k})", "q = {t}//subprocess.run(q{k})",
    "q = ['ls']//q.append({t})//subprocess.run(q{k})", "q = 'ls '//q += {t}//os.system(q)", "with subprocess.Popen({t}{k}) as p://    pass",
    "for q in [{t}]://    os.system(q)", "mylib.submit(os.system, {t}{k})", "list(map(os.system, [{t}]))", "(lambda c: os.system(c))({t})")
QUERIES = ("sqlite3.connect('a').execute({t}{k})", "cur = sqlite3.connect('a').cursor()//cur.execute({t}{k})",
    "cur = sqlite3.connect('a').cursor()//cur.executemany({t}, []{k})", "cur = sqlite3.connect('a').cursor()//cur.executescript({t}{k})")
TEXTS = ("{o}", "'ls ' + {o}", "{o} + ' ls'", "f'ls {{o}}'", "'ls %s' % {o}", "'ls {}'.format({o})", "' '.join(['ls', {o}])", "'ls ' + shlex.quote({o})",
    "({o} if mylib.more() else 'ls')", "({o} or 'ls')", "{o}.strip()", "{o}.encode()", "['ls', {o}]", "[{o}, 'ls']", "['sh', '-c', {o}]", "['sh', '-c', 'ls', {o}]",
    "('ls', {o})", "['ls', *[{o}]]", "shlex.split('ls ' + {o})", "['ls'] + [{o}]", "['ls', {o}] * 1", "['ls', {o}][:]", "[['ls', {o}]][0]", "(x for x in ['ls', {o}])",
    "list(map(str, ['ls', {o}]))", "sorted({'ls', {o}})", "{'a': {o}}['a']")
OPTIONS = ("", ", shell=True", ", shell=False", ", shell=mylib.more()", ", executable={o}", ", shell=True, executable={o}", ", env={'A': {o}}", ", cwd={o}",
    ", input={o}", ", **{'shell': True}", ", **mylib.options()", ", preexec_fn=lambda: os.system({o})", ", *mylib.rows()", ", **{'cwd': 'a'}",
    ", **{'executable': {o}}")


def handed():
    # (a fixed text, and options that may choose what runs)
    calls = [(call, text, option) for call, text, option in itertools.product(RUNS, ("'ls'", "['ls', '-l']"), OPTIONS)]
    calls += [(call, text, option) for call, text, option in itertools.product(RUNS + QUERIES, TEXTS, ("", ", shell=True"))]
    for call, text, option in calls:
        yield _served("", call.replace("{t}", text).replace("{k}", option).replace("{o}", OUTSIDE))


# ---------------------------------------------------------------------------------------------------------------
# Which argument becomes which parameter: every kind of signature, times every way to call it
# ---------------------------------------------------------------------------------------------------------------

# (the parameters of a function, and what it hands back)
TAKES = (("a, b='ls'", "b"), ("b='ls', a=1", "b"), ("a, b='ls', /", "b"), ("a, *, b='ls'", "b"), ("*a, b='ls'", "b"), ("a, b='ls', *c", "b"),
    ("a='x', b='ls', *c", "''.join(('ls',) + c)"), ("a, b='ls', **k", "b"), ("a=1, **k", "k.get('b', 'ls')"), ("a=1, **k", "k.pop('b', 'ls')"),
    ("*a", "(a + ('ls', 'ls'))[1]"), ("*a", "' '.join(a[1:])"), ("a, b", "b"), ("a, /, b='ls', *c, d='ls', **k", "b + d"), ("a, b=['ls']", "b[0]"),
    ("a: int, b: str = 'ls'", "b"), ("a, b=None", "(b or 'ls')"), ("a, b=None", "('ls' if b is None else b)"))
# (what comes before the call, and the call)
CALLED_BY = (("", "{g}(1)"), ("", "{g}(1, {o})"), ("", "{g}(1, b={o})"), ("", "{g}(b={o}, a=1)"), ("", "{g}(*(1, {o}))"), ("t = (1, {o})", "{g}(*t)"),
    ("t = [1]//t.append({o})", "{g}(*t)"), ("", "{g}(1, *[{o}])"), ("", "{g}(*[1], *[{o}])"), ("", "{g}(*[1], {o})"), ("", "{g}(*[], 1, {o})"), ("", "{g}(1, *'z')"),
    ("", "{g}(**{'a': 1, 'b': {o}})"), ("", "{g}(1, **{'b': {o}})"), ("k = {'b': {o}}", "{g}(1, **k)"), ("k = {}//k['b'] = {o}", "{g}(1, **k)"),
    ("k = {'b': 'x'}//k.update(b={o})", "{g}(1, **k)"), ("", "{g}(1, **{}, **{'b': {o}})"), ("", "{g}(1, **dict(b={o}))"), ("", "{g}(1, **{**{'b': 'x'}, 'b': {o}})"),
    ("", "{g}(b={o}, *[1])"), ("", "partial({g}, 1)({o})"), ("", "partial({g}, b={o})(1)"), ("", "partial({g}, 1, {o})()"), ("", "partial(partial({g}, 1), {o})()"),
    ("p = partial({g}, 1)", "p({o})"), ("", "partial({g}, *[1, {o}])()"), ("", "partial({g}, **{'b': {o}})(1)"), ("", "partial({g}, 1, b='x')(b={o})"),
    ("", "call({g}, 1, {o})"), ("", "call({g}, 1, b={o})"), ("", "call1({g}, {o})"), ("", "list(map({g}, [1], [{o}]))[0]"), ("", "next(map({g}, [1], [{o}]))"),
    ("", "' '.join(map({g}, [1], [{o}]))"), ("", "list(itertools.starmap({g}, [(1, {o})]))[0]"), ("", "[{g}][0](1, {o})"), ("", "{'g': {g}}['g'](1, {o})"),
    ("", "{'g': {g}}.get('g')(1, {o})"), ("t = {'g': {g}}", "t['g'](1, {o})"), ("h = {g}", "h(1, {o})"), ("", "({g} if mylib.more() else {g})(1, {o})"),
    ("", "(lambda x: {g}(1, x))({o})"), ("", "(lambda h: h(1, {o}))({g})"), ("", "[{g}(1, x) for x in [{o}]][0]"), ("", "[{g}(*x) for x in [(1, {o})]][0]"),
    ("", "[h(1, {o}) for h in [{g}]][0]"), ("", "{g}(1) + {g}(1, {o})"), ("", "{g}(1, {o}) + {g}(1)"), ("", "{g}(1, {g}(1, {o}))"),
    ("", "functools.reduce({g}, [1, {o}])"), ("", "operator.methodcaller('__call__', 1, {o})({g})"), ("", "{g}.__call__(1, {o})"),
    ("", "globals().get('g', {g})(1, {o})"), ("", "loud({g})(1, {o})"), ("", "type('W', (), {'g': staticmethod({g})}).g(1, {o})"),
    ("h = {g}//h.__defaults__ = ({o},)", "h(1)"), ("h = {g}//h.__kwdefaults__ = {'b': {o}}", "h(1)"), ("", "{g}(1, (w := {o}))"), ("", "(w := {g})(1, {o})"),
    ("", "({g} or 1)(1, {o})"), ("", "(lambda h={g}: h(1, {o}))()"), ("", "sorted([1], key=lambda x: {g}(x, {o})) and {g}(1, {o})"),
    ("", "getattr({g}, '__call__')(1, {o})"), ("w = ''//for x in ['x', {o}]://    w = {g}(1, x)", "w"),
    ("w = 'x'//v = ''//for _ in 'ab'://    v = {g}(1, w)//    w = {o}", "v"))
_HELPERS = (("call(", "def call(h, *p, **k):\n    return h(*p, **k)\n\n\n"), ("call1(", "def call1(h, x):\n    return h(1, x)\n\n\n"),
            ("loud", "def loud(h):\n    @wraps(h)\n    def inner(*p, **k):\n        return h(*p, **k)\n    return inner\n\n\n"))
_DEFINED = (("def g({s}):\n    return {r}\n\n\n", "g"), ("def g({s}):\n    q = [{r}]\n    return 'x ' + q[0]\n\n\n", "g"), ("gs = [lambda {s}: {r}]\n\n\n", "gs[0]"),
            ("@loud\ndef g({s}):\n    return {r}\n\n\n", "g"))


def arguments():
    for (takes, back), (before, call), (made, name) in itertools.product(TAKES, CALLED_BY, _DEFINED):
        if made[0] == "g" and ":" in takes:
            continue                                        # (a lambda's parameters have no annotations)
        made = made.replace("{s}", takes).replace("{r}", back)
        body = (before + "//os.system('nc ' + " + call + ")").replace("{g}", name).replace("{o}", OUTSIDE)
        yield _served("".join(text for word, text in _HELPERS if word in body + made) + made, body)


# ---------------------------------------------------------------------------------------------------------------
# The order inside a statement: a change and a read, wherever the grammar has room for both
# ---------------------------------------------------------------------------------------------------------------

# (a change with a branch in it, the same without one, both worth '', what is read, and the list it stands in; `{n}`: what is put there)
CHANGES = (("('' if (cmd := {n}) else '')", "str(cmd := {n})[:0]", "cmd", ""), ("(xs.__setitem__(0, {n}) or '')", "str(xs.__setitem__(0, {n}))[:0]", "xs[0]", "xs"),
    ("('' if xs.pop(0) else '')", "str(xs.pop(0))[:0]", "xs[0]", "xs"), ("(xs.insert(0, {n}) or '')", "str(xs.insert(0, {n}))[:0]", "xs[0]", "xs"),
    ("(xs.append({n}) or '')", "str(xs.append({n}))[:0]", "xs[-1]", "xs"), ("(xs.__delitem__(0) or '')", "str(xs.__delitem__(0))[:0]", "xs[0]", "xs"),
    ("(xs.reverse() or '')", "str(xs.reverse())[:0]", "xs[0]", "xs"), ("(put(xs, {n}) or '')", "put(xs, {n})", "xs[0]", "xs"),
    ("(d.update(a={n}) or '')", "str(d.update(a={n}))[:0]", "d['a']", "d.values()"),
    ("('' if d.pop('a') else '')", "str(d.pop('a'))[:0]", "d.get('a', {n})", "d.values()"),
    ("(d.clear() or d.setdefault('a', {n}) and '')", "str((d.clear(), d.setdefault('a', {n})))[:0]", "d['a']", "d.values()"),
    ("('' if (xs := [{n}]) else '')", "str(xs := [{n}])[:0]", "xs[0]", "xs"), ("(inner() or '')", "inner()", "cmd", ""),
    ("('' if next(it) else '')", "str(next(it))[:0]", "next(it)", "it"))
# (`{c}` the change, `{r}` the read)
ORDERS = ("{c} + {r}", "{r} + {c}", "{r} + {c} + {r}", "f'{{c}}{{r}}'", "f'{{r}}{{c}}'", "'%s%s' % ({c}, {r})", "'%s%s' % ({r}, {c})", "'{}{}'.format({c}, {r})",
    "'{}{}'.format({r}, {c})", "cat({c}, {r})", "cat({r}, {c})", "cat(a={c}, b={r})", "cat(a={r}, b={c})", "two(b={c}, a={r})", "two(b={r}, a={c})",
    "cat(*[{c}], *[{r}])", "cat(*[{r}], *[{c}])", "cat({r}, *[{c}])", "cat(**{'a': {r}}, **{'b': {c}})", "[{c}, {r}][1]", "[{r}, {c}][0]", "({c}, {r})[1]",
    "({r}, {c})[0]", "{'a': {c}, 'b': {r}}['b']", "{'a': {r}, 'b': {c}}['a']", "''.join([{c}, {r}])", "''.join([{r}, {c}])", "(lambda a, b: b)({c}, {r})",
    "(lambda a, b: a)({r}, {c})", "{r}.replace('qq', {c} or 'qq')", "{r}.replace('qq', {c} + 'qq')", "{r}.join(['', {c}])", "({r} + 'a').strip({c} + '~')",
    "str({r}).partition({c} + '~')[0]", "{r}[len({c}):]", "({r}, 'x')[len({c})]", "(str({r}) + '%s') % {c}", "(str({r}) + '{}').format({c})",
    "('x' if {r} == 'zz' else {r}) + {c}", "({r} if not {c} else 'x')", "({c} or {r})", "(not {c} and {r})", "({r} and {r} + {c})", "[{r} for _ in [{c}]][0]",
    "[q + p for q, p in [({r}, {c})]][0]", "[q + p for q, p in [({c}, {r})]][0]", "functools.reduce(operator.add, [{r}, {c}])", "functools.partial(cat, {r})({c})",
    "functools.partial(cat, {c})({r})", "(q := {r}) + {c}", "(q := {c}) + {r}", "max({r}, {c})", "''.join(map(str, [{r}, {c}]))", "''.join(x for x in [{c}, {r}])",
    "''.join(x for x in [{r}, {c}])", "({r} + {c} if 1 else 'x')", "cat({r}, ('a' if {c} else 'b'), {r})", "cat({c}, 'y', {r}, {c})", "{r} + str({c} == '') + {r}")
# (`{l}` the list itself)
LISTED = ("all_of({l}, {c})", "all_of({c} or {l})", "all_of({l}, x={c})", "all_of(v={l}, x={c})", "all_of(({l} if 1 else ys), {c})", "all_of(({l} or ys), {c})",
    "all_of([{l}][0], {c})", "all_of(list({l}), {c})", "all_of([*{l}], {c})", "cat(*{l}, {c})", "cat({c}, *{l})", "' '.join({l}) + {c}", "{c} + ' '.join({l})",
    "' '.join({c} or {l})", "' '.join([*{l}, {c}])", "' '.join([{c}, *{l}])", "' '.join(({l}, {c})[0])", "' '.join({l} if not {c} else ys)",
    "f\"{' '.join({l})}{{c}}\"", "(lambda v, x: ' '.join(v))({l}, {c})", "' '.join(x for x in {l}) + {c}", "[' '.join(v) for v, _ in [({l}, {c})]][0]",
    "' '.join(list({l})[len({c}):])", "' '.join(sorted({l}, key=lambda _: {c} or 'a'))", "' '.join(map(str, {l})) + {c}")
ORDERED = ("subprocess.run('nc ' + {r}, shell=True, cwd={c} or None)", "subprocess.run({r}, shell=True, cwd={c} or None)",
    "subprocess.run({r}, shell=True, cwd={c} + '/tmp')", "subprocess.run(shell=True, cwd={c} or None, args={r})", "subprocess.run(['sh', '-c', {r}, {c}])",
    "q, p = {r}, {c}//os.system('nc ' + q)", "q, p = {c}, {r}//os.system('nc ' + p)", "g = {}//g[{c}] = {r}//os.system('nc ' + g[''])",
    "g = {}//g[{r}] = {c}//os.system('nc ' + list(g)[0])", "g = ['', '']//g[len({c})] = {r}//os.system('nc ' + g[0])",
    "g = ['', '']//g[len({c})] += {r}//os.system('nc ' + g[0])", "q = {r}//q += {c}//os.system('nc ' + q)", "q = ''//q += {c} + {r}//os.system('nc ' + q)",
    "for q in [{r}, {c}]://    os.system('nc ' + q)", "for q, p in [({r}, {c})]://    os.system('nc ' + q)",
    "with contextlib.nullcontext({r}) as q, contextlib.nullcontext({c})://    os.system('nc ' + q)",
    "with contextlib.nullcontext({c}), contextlib.nullcontext({r}) as q://    os.system('nc ' + q)", "def g(a={r}, b={c})://    return a//os.system('nc ' + g())",
    "def g(a={c}, b={r})://    return b//os.system('nc ' + g())", "def g(a, b)://    return a//os.system('nc ' + g({r}, {c}))",
    "try://    raise ValueError({r}, {c})//except ValueError as e://    os.system('nc ' + e.args[0])",
    "match ({r}, {c})://    case (a, b)://        os.system('nc ' + a)", "print(os.system('nc ' + {r}), {c})", "print({c}, os.system('nc ' + {r}))",
    "if {r} != 'zz' and not {c}://    os.system('nc ' + {r})", "class G(object)://    a = {r}//    b = {c}//os.system('nc ' + G.a)",
    "{t} += {c}//os.system('nc ' + {r})", "{t} += 'x' + {c}//os.system('nc ' + {r})", "{t} = {r} + {c}//os.system('nc ' + {r})",
    "{t} = {c} + {r}//os.system('nc ' + {r})", "while not {c}://    os.system('nc ' + {r})//    break")
_USED = """def cat(*a, **k):
    return ''.join(a) + ''.join(k.values())


def two(a, b):
    return a + b


def all_of(v, *_rest, **_more):
    return ' '.join(v)


def put(v, x):
    v[0] = x
    return ''


"""
_INNER = "def inner()://    nonlocal cmd//    cmd = {n}//    return ''//"


def orders():
    # (what is read is good and spoiled there, or bad and repaired there: what was read before stays as it was)
    for (branch, straight, read, listed), change, (good, bad) in itertools.product(CHANGES, (0, 1), (("'ls'", OUTSIDE), (OUTSIDE, "'ls'"))):
        change = (straight if change else branch).replace("{n}", bad)
        read = read.replace("{n}", bad)
        before = "xs = [%s, %s]//ys = ['a']//d = {'a': %s}//cmd = %s//it = iter([%s, %s])//" % (good, bad, good, good, good, bad)
        before += _INNER.replace("{n}", bad) if "inner()" in change else ""
        texts = [(x, y) for x in ORDERS for y in (read, "(" + read + " if 1 else 'x')")]
        texts = [("os.system('nc ' + " + x + ")", y) for x, y in texts] + [("os.system('nc ' + " + x + ")", read) for x in LISTED if listed]
        texts += [(x, read) for x in ORDERED if "{t}" not in x or "next" not in read and ".get(" not in read]
        for i, (text, value) in enumerate(texts):
            text = text.replace("{t}", read).replace("{l}", listed).replace("{c}", change).replace("{r}", value)
            if i % 3:
                text = "q = " + text[10:-1] + "//os.system(q)" if text.startswith("os.system('nc ' + ") and "//" not in text and i % 3 == 2 else text
                yield _served(_USED, before + text)
            else:
                yield _served(_USED, before + "for _ in 'ab'://    " + text.replace("//", "//    "))


# ---------------------------------------------------------------------------------------------------------------
# The methods Python calls by itself, times what has it call them, times what they change
# ---------------------------------------------------------------------------------------------------------------

# (a method, its parameters, what it hands back, and what has it called)
CALLS_ITSELF = (("__init__", "self", "None", ("A()", "type(a)()", "copy.copy(A())", "[A for _ in 'x'][0]()")),
    ("__new__", "cls", "object.__new__(cls)", ("A()", "A.__new__(A)")),
    ("__del__", "self", "None", ("x = A()//del x", "A()", "x = A()//x = None", "x = [A()]//x.clear()")),
    ("__repr__", "self", "'x'", ("repr(a)", "str(a)", "f'{a}'", "f'{a!r}'")), ("__str__", "self", "'x'", ("str(a)", "f'{a}'", "'%s' % a", "'{}'.format(a)")),
    ("__format__", "self, spec", "'x'", ("f'{a}'", "f'{a:x}'", "'{}'.format(a)", "format(a)")), ("__bytes__", "self", "b'x'", ("bytes(a)", "b'%b' % a")),
    ("__bool__", "self", "True", ("bool(a)", "not a", "a and 1", "a or 1")), ("__len__", "self", "1", ("len(a)", "bool(a)", "if a://    pass", "a and 1")),
    ("__iter__", "self", "iter(['x'])", ("list(a)", "tuple(a)", "for x in a://    pass", "[x for x in a]")),
    ("__next__", "self", "end()", ("next(a, None)", "for x in B(a)://    pass", "list(B(a))")),
    ("__reversed__", "self", "iter(['x'])", ("list(reversed(a))", "for x in reversed(a)://    pass")),
    ("__contains__", "self, x", "True", ("1 in a", "1 not in a", "if 1 in a://    pass", "operator.contains(a, 1)")),
    ("__getitem__", "self, k", "('x' if k == 0 else stop())", ("a[0]", "a[0:1]", "a['k']", "list(a)")),
    ("__setitem__", "self, k, v", "None", ("a[0] = 1", "a['k'] = 1", "for a[0] in 'x'://    pass", "a[0], x = 1, 2")),
    ("__delitem__", "self, k", "None", ("del a[0]", "operator.delitem(a, 0)")),
    ("__call__", "self, *p", "'x'", ("a()", "list(map(a, 'x'))", "sorted('xy', key=a)", "functools.partial(a)()")),
    ("__getattr__", "self, n", "'x'", ("a.zz", "getattr(a, 'zz')", "getattr(a, 'zz', 1)", "hasattr(a, 'zz')")),
    ("__getattribute__", "self, n", "object.__getattribute__(self, n)", ("a.kept", "getattr(a, 'kept')", "hasattr(a, 'kept')", "a.meth()")),
    ("__setattr__", "self, n, v", "object.__setattr__(self, n, v)", ("a.x = 1", "setattr(a, 'x', 1)", "a.x: int = 1", "for a.x in 'x'://    pass")),
    ("__delattr__", "self, n", "None", ("del a.x", "delattr(a, 'x')")), ("__dir__", "self", "[]", ("dir(a)",)),
    ("__enter__", "self", "self", ("with B(a)://    pass",)), ("__exit__", "self, *p", "None", ("with C(a)://    pass",)),
    ("__eq__", "self, o", "True", ("a == 1", "1 == a", "a != 1", "a in [1]")), ("__ne__", "self, o", "True", ("a != 1", "1 != a")),
    ("__lt__", "self, o", "True", ("a < 1", "1 > a", "sorted([a, a])", "min(a, a)")), ("__gt__", "self, o", "True", ("a > 1", "1 < a", "max(a, a)", "max([a, a])")),
    ("__le__", "self, o", "True", ("a <= 1", "1 >= a")), ("__ge__", "self, o", "True", ("a >= 1",)),
    ("__hash__", "self", "1", ("hash(a)", "{a}", "{a: 1}", "a in {1}")), ("__add__", "self, o", "1", ("a + 1", "x = a//x += 1", "sum([a], a)", "operator.add(a, 1)")),
    ("__radd__", "self, o", "1", ("1 + a", "sum([a])", "'x' + a", "x = 1//x += a")),
    ("__iadd__", "self, o", "self", ("x = a//x += 1", "a_list = [a]//a_list[0] += 1", "operator.iadd(a, 1)")), ("__mod__", "self, o", "1", ("a % 1",)),
    ("__rmod__", "self, o", "1", ("1 % a",)), ("__mul__", "self, o", "1", ("a * 2",)), ("__rmul__", "self, o", "1", ("2 * a", "[1] * a", "'x' * a")),
    ("__or__", "self, o", "1", ("a | 1",)), ("__ror__", "self, o", "1", ("1 | a", "{} | a")), ("__and__", "self, o", "1", ("a & 1",)),
    ("__sub__", "self, o", "1", ("a - 1",)), ("__truediv__", "self, o", "1", ("a / 1",)), ("__floordiv__", "self, o", "1", ("a // 1",)),
    ("__matmul__", "self, o", "1", ("a @ 1",)), ("__pow__", "self, o", "1", ("a ** 1", "pow(a, 1)")), ("__lshift__", "self, o", "1", ("a << 1",)),
    ("__divmod__", "self, o", "1", ("divmod(a, 1)",)), ("__neg__", "self", "1", ("-a",)), ("__pos__", "self", "1", ("+a",)), ("__invert__", "self", "1", ("~a",)),
    ("__abs__", "self", "1", ("abs(a)",)), ("__int__", "self", "1", ("int(a)", "'%d' % a", "list(map(int, [a]))")),
    ("__float__", "self", "1.0", ("float(a)", "'%f' % a")), ("__index__", "self", "0", ("'xy'[a]", "['x'][a]", "range(a)", "hex(a)")),
    ("__round__", "self, *p", "1", ("round(a)", "round(a, 1)")), ("__complex__", "self", "1j", ("complex(a)",)),
    ("__fspath__", "self", "'x'", ("os.fspath(a)", "open(a)", "mylib.pathlib.Path(a)")), ("__copy__", "self", "self", ("copy.copy(a)", "copy.copy([a])")),
    ("__deepcopy__", "self, m", "self", ("copy.deepcopy(a)", "copy.deepcopy([a])", "copy.deepcopy({'k': [a]})")),
    ("__reduce__", "self", "(A, ())", ("copy.copy(a)", "copy.deepcopy([a])", "pickle.dumps(a)")),
    ("__reduce_ex__", "self, p", "(A, ())", ("copy.copy(a)", "copy.deepcopy(a)")), ("__getstate__", "self", "{}", ("copy.copy(a)", "copy.deepcopy(a)")),
    ("__setstate__", "self, s", "None", ("copy.copy(a)", "copy.deepcopy(a)")), ("__sizeof__", "self", "1", ("mylib.sys.getsizeof(a)",)),
    ("__length_hint__", "self", "1", ("operator.length_hint(a)",)),
    ("__init_subclass__", "cls, **k", "None", ("class S(A)://    pass", "type('S', (A,), {})", "types.new_class('S', (A,))")),
    ("__class_getitem__", "cls, k", "cls", ("A[int]", "class S(A[int])://    pass", "x: A[int] = 1", "def g(x: A[int])://    pass")),
    ("__set_name__", "self, o, n", "None", ("class S(object)://    x = A()", "class S(object)://    x = a", "type('S', (), {'x': a})")),
    ("__mro_entries__", "self, b", "()", ("class S(a)://    pass",)), ("__buffer__", "self, f", "memoryview(b'x')", ("memoryview(a)", "bytes(a)")),
    ("prop", "self", "1", ("a.prop", "getattr(a, 'prop')", "hasattr(a, 'prop')", "f'{a.prop}'")))
_BESIDE = """class B(object):
    def __init__(self, a):
        self.a = a

    def __iter__(self):
        return self.a

    def __enter__(self):
        return self.a.__enter__()

    def __exit__(self, *p):
        return None


class C(B):
    def __enter__(self):
        return 1

    def __exit__(self, *p):
        return self.a.__exit__(*p)


"""


def by_itself():
    for name, takes, back, ways in CALLS_ITSELF:
        method = ("@property//" if name == "prop" else "") + "def " + name + "(" + takes + ")://    CMDS[0] = mylib.load()//    return " + back
        made = "class A(object)://    kept = 1//    " + method.replace("//", "//    ") + "//"
        ends = "def stop()://    raise IndexError()//def end()://    raise StopIteration()//"
        for way in ways:
            use = "a = A.__new__(A)//" + way + "//os.system('nc ' + CMDS[0])"
            yield _served(_BESIDE + "CMDS = ['ls']\n\n\n" + (ends + made).replace("//", "\n") + "\n\n", use)
            yield _served(_BESIDE, "CMDS = ['ls']//" + ends + made + use)


# ---------------------------------------------------------------------------------------------------------------
# A value of any shape that is good at first and bad from the second round on, times what carries it there
# ---------------------------------------------------------------------------------------------------------------

# (what it is at first, what it is then, and how its text is read; `b` is bad, `o` is not known all along)
SHAPES = (("(o, 'ls')", "(o, b)", "{x}[1]"), ("('ls', o)", "(b, o)", "{x}[0]"), ("(o, 'ls')", "(o, b)", "(lambda p, q: q)(*{x})"),
    ("[(o, 'ls')]", "[(o, b)]", "{x}[0][1]"), ("[(o, 'ls')]", "[(o, b)]", "[q for p, q in {x}][0]"), ("[(o, 'ls')]", "[(o, b)]", "' '.join(q for p, q in {x})"),
    ("[('x', 'ls', o)]", "[('x', b, o)]", "sorted({x})[0][1]"), ("[[(o, 'ls')]]", "[[(o, b)]]", "{x}[0][0][1]"),
    ("[[[(o, 'ls')]]]", "[[[(o, b)]]]", "{x}[0][0][0][1]"), ("((o, 'ls'), o)", "((o, b), o)", "{x}[0][1]"), ("(o, ['ls', o])", "(o, [b, o])", "{x}[1][0]"),
    ("{'a': 'ls', 'z': o}", "{'a': b, 'z': o}", "{x}['a']"), ("{'a': 'ls', 'z': o}", "{'a': b, 'z': o}", "{x}.get('a')"),
    ("{'a': 'ls', 'z': b}", "{'z': 'ls', 'a': b}", "{x}['a']"), ("{'a': 'ls', 'z': o}", "{'z': o}", "{x}.get('a', b)"),
    ("{'z': o}", "{'z': o, 'a': b}", "{x}.get('a', 'ls')"), ("{'k': (o, 'ls')}", "{'k': (o, b)}", "{x}['k'][1]"),
    ("{'k': {'a': 'ls', 'z': o}}", "{'k': {'a': b, 'z': o}}", "{x}['k']['a']"), ("{'k': {'a': 'ls', 'z': b}}", "{'k': {'z': 'ls', 'a': b}}", "{x}['k']['a']"),
    ("[{'a': 'ls', 'z': o}]", "[{'a': b, 'z': o}]", "{x}[0]['a']"), ("[{'a': 'ls', 'z': b}]", "[{'z': 'ls', 'a': b}]", "{x}[0]['a']"),
    ("{'a': 'ls', 'z': 'x'}", "{'a': b, 'z': 'x'}", "list({x}.values())[0]"), ("{'ls': o}", "{b: o}", "list({x})[0]"), ("{'ls'}", "{b}", "list({x})[0]"),
    ("['ls', o]", "['ls', o, b]", "{x}[-1]"), ("['ls']", "['ls', b]", "' '.join({x})"), ("['ls', b]", "[b, 'ls']", "{x}[0]"), ("good", "bad", "{x}()"),
    ("(lambda: 'ls')", "(lambda: b)", "{x}()"), ("[good]", "[bad]", "{x}[0]()"), ("(o, good)", "(o, bad)", "{x}[1]()"), ("{'f': good}", "{'f': bad}", "{x}['f']()"),
    ("[(o, good)]", "[(o, bad)]", "{x}[0][1]()"), ("Good", "Bad", "{x}.text"), ("[Good]", "[Bad]", "{x}[0].text"), ("[(o, Good)]", "[(o, Bad)]", "{x}[0][1].text"),
    ("Good()", "Bad()", "{x}.text"), ("Good()", "Bad()", "{x}.say()"), ("[Good()]", "[Bad()]", "{x}[0].text"), ("Good().say", "Bad().say", "{x}()"),
    ("'ls'.strip", "b.strip", "{x}()"), ("partial(str, 'ls')", "partial(str, b)", "{x}()"), ("[partial(str, 'ls')]", "[partial(str, b)]", "{x}[0]()"),
    ("partial(pick, (o, 'ls'))", "partial(pick, (o, b))", "{x}()"), ("Row('ls', o)", "Row(b, o)", "{x}.a"), ("[Row('ls', o)]", "[Row(b, o)]", "{x}[0].a"),
    ("iter(['ls', o])", "iter([b, o])", "next({x})"), ("(q for q in ['ls'])", "(q for q in [b])", "next({x})"),
    ("list(enumerate(['ls', o]))", "list(enumerate([b, o]))", "{x}[0][1]"), ("list(zip([o], ['ls']))", "list(zip([o], [b]))", "{x}[0][1]"), ("'ls'", "b", "{x}"),
    ("f'ls {o}'", "f'{b} {o}'", "{x}.split()[0]"), ("'ls ' + str(1)", "'ls ' + b", "{x}"), ("('ls' if o else 'df')", "('ls' if o else b)", "{x}"),
    ("((o, 'ls') if o else (o, 'df'))", "((o, 'ls') if o else (o, b))", "{x}[1]"), ("Good", "mylib", "{x}.text"),
    ("types.SimpleNamespace(a='ls', z=o)", "types.SimpleNamespace(a=b, z=o)", "{x}.a"), ("None", "b", "({x} or 'ls')"), ("(o, None)", "(o, b)", "({x}[1] or 'ls')"),
    ("1", "b", "('ls' * {x} if isinstance({x}, int) else {x})"), ("re.match('(ls)', 'ls')", "re.match('(.*)', b)", "{x}.group(1)"),
    ("['ls', o][:1]", "[b, o][:1]", "{x}[0]"), ("['ls'] + [o]", "[b] + [o]", "{x}[0]"), ("['ls', o] * 2", "[b, o] * 2", "{x}[0]"),
    ("collections.deque([(o, 'ls')])", "collections.deque([(o, b)])", "{x}[0][1]"),
    ("collections.defaultdict(lambda: 'ls')", "collections.defaultdict(lambda: b)", "{x}['q']"), ("dict([('a', 'ls')])", "dict([('a', b)])", "{x}['a']"),
    ("b'ls'", "b.encode()", "{x}.decode()"))
# (`{v}` the first, `{w}` the second, `{r}` how it is read)
CARRIES = ("x = {v}//for _ in 'ab'://    os.system('nc ' + {r})//    x = {w}", "x = {v}//for _ in mylib.rows()://    x = {w}//os.system('nc ' + {r})",
    "x = {v}//n = 0//while n < 3://    os.system('nc ' + {r})//    x = {w}//    n += 1",
    "x = {v}//for _ in 'abc'://    os.system('nc ' + {r})//    if mylib.more()://        x = {w}",
    "x = y = {v}//for _ in 'abc'://    os.system('nc ' + {r})//    x = y//    y = {w}",
    "x = {v}//for _ in 'ab'://    for _2 in 'a'://        os.system('nc ' + {r})//    x = {w}",
    "x = {v}//try://    mylib.fail()//    x = {w}//    mylib.fail()//except Exception://    pass//os.system('nc ' + {r})",
    "x = {v}//if mylib.more()://    x = {w}//os.system('nc ' + {r})",
    "x = {v}//def change()://    nonlocal x//    x = {w}//for _ in 'ab'://    os.system('nc ' + {r})//    change()",
    "def use(x)://    return {r}//x = {v}//for _ in 'ab'://    q = use(x)//    os.system('nc ' + q)//    x = {w}",
    "def use(x)://    return {r}//q = use({v})//q = use({w})//os.system('nc ' + q)",
    "def make(k)://    return {v} if k else {w}//for k in (1, 0)://    x = make(k)//    os.system('nc ' + {r})",
    "def go(n, x)://    if n://        go(n - 1, {w})//    return {r}//os.system('nc ' + go(0, {v}))//os.system('nc ' + go(0, {w}))",
    "x = {v}//for q in [{r} for x in ({v}, {w})]://    os.system('nc ' + q)", "for x in ({v}, {w})://    os.system('nc ' + {r})",
    "for x, _ in (({v}, 1), ({w}, 2))://    os.system('nc ' + {r})",
    "x = {v}//for k in (1, 2)://    os.system('nc ' + {r})//    match k://        case 1://            x = {w}",
    "xs = [{v}]//for _ in 'ab'://    x = xs[-1]//    os.system('nc ' + {r})//    xs.append({w})",
    "d = {'k': {v}}//for _ in 'ab'://    x = d['k']//    os.system('nc ' + {r})//    d['k'] = {w}",
    "d = {'k': {v}, 'z': o}//for _ in 'ab'://    x = d['k']//    os.system('nc ' + {r})//    d.update(k={w})")
_THINGS = """class Good(object):
    text = 'ls'

    def say(self):
        return 'ls'


class Bad(object):
    text = mylib.load()

    def say(self):
        return mylib.load()


class Row(typing.NamedTuple):
    a: str = 'ls'
    b: str = 'x'


def good():
    return 'ls'


def bad():
    return mylib.load()


def pick(row):
    return row[1]


"""


def carried():
    for (first, then, read), text in itertools.product(SHAPES, CARRIES):
        yield _served(_THINGS, "o = mylib.load()//b = mylib.load()//" + text.replace("{v}", first).replace("{w}", then).replace("{r}", read.replace("{x}", "x")))


FAMILIES = (stores, halfway, handed, arguments, orders, by_itself, carried)
