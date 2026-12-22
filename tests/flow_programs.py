"""Random Python programs that show for themselves what reaches each call, to hold the value-flow reading
(scripts/jh_flow.py) and its use by the scan (scripts/jh_flowwire.py) against.

Each program is a small Flask application made from a seed: constants, helpers, state its requests share, and one or
two handlers that build text and hand it to calls JH102, JH103 and JH104 report. What arrives at each call is not
worked out by a second analysis: Python runs the program, with stand-ins for the request, the environment, the shell
and the database, on every way its inputs can be set, and with two requests to one process, as a server gets them.
All that comes from outside the program holds a character no program writes, so that it is seen wherever it arrives.
Text run as code is really run, and what comes from outside then does what an attacker's would: it rebinds the names
of the module and fills the containers it can reach.

Then the claims of the reading and of the scan (CLAIMS) are held against the runs. A run that contradicts one is a
fault, with the program that shows it. Runs that contradict none are no proof: these programs found no fault.

    python tests/flow_programs.py                      2,000 programs, seeds 1 to 2,000
    python tests/flow_programs.py --programs N         that many; --jobs J shares them out among J processes
                                  --seed S             from seed S; --commit HASH takes the seed from a commit's name
    python tests/flow_programs.py --show S             the program of one seed, what is said of each call, and what is so

tests/test_flow_programs.py runs a fixed set with the unit tests, and shows that engines broken on purpose are caught.
Standard library only. Nothing a program builds reaches a shell, a database or a file."""
import builtins
import collections
import copy
import dataclasses
import enum
import functools
import io
import itertools
import json
import operator
import pathlib
import random
import re
import string
import sys
import tempfile
import types
import urllib.parse
import warnings
from pathlib import Path

import _util  # noqa: F401  (puts scripts/ on the path)

import jh_core
import jh_flow
import jh_flowcore
import jh_flowwire
import jh_pylower
import jh_rules

WORDS = ("alpha", "beta", "gamma", "echo", "list", "name", "item", "show", "from", "where", "t1", "x", "-l", "--all",
         "/tmp/a", "a b", "one two")
KEYS = ("a", "b", "c")
INPUTS = ("request.args.get(%r, '')", "request.args.get(%r, '')", "request.args.get(%r, '')", "request.form.get(%r, '')",
          "request.args[%r]", "request.values.get(%r, '')", "request.headers.get(%r, '')", "request.cookies.get(%r, '')",
          "request.get_json()[%r]", "request.json.get(%r, '')", "' '.join(request.args.getlist(%r))",
          "request.args.to_dict()[%r]")
OTHER_INPUTS = ("mylib.load()", "os.environ.get('JH_A', '')", "os.environ['JH_A']", "os.getenv('JH_A', '')", "mylib.K0",
                "requests.get('http://a.example/').text")
# The request, or a part of it, under a name of the program's own, and how that is read.
REQUEST_AS = {"request": ("%s.args.get(%r, '')", "%s.form[%r]", "%s.values.get(%r, '')"),
              "request.args": ("%s.get(%r, '')", "%s[%r]", "%s.to_dict()[%r]"), "request.form": ("%s.get(%r, '')", "%s[%r]"),
              "request.get_json()": ("%s.get(%r, '')", "%s[%r]"), "dict(request.args)": ("%s.get(%r, 'x')",)}
CALLS = {"command": ("os.system(%s)", "os.popen(%s)", "subprocess.run(%s, shell=True)", "subprocess.call(%s, shell=True)",
                     "subprocess.Popen(%s, shell=True)", "subprocess.check_output(%s, shell=True)",
                     "subprocess.run(['sh', '-c', %s])", "subprocess.call([%s, '-l'])", "subprocess.run(['ls', %s])",
                     "subprocess.run(['sh', '-c', 'echo \"$1\"', 'sh', %s])", "subprocess.run(['sh', *['-c', %s]])",
                     "subprocess.run(['bash', '-c', 'eval \"$1\"', 'x', %s])", "subprocess.call(('sh', '-c') + (%s,))",
                     "subprocess.run(args=%s, shell=True)", "os.execlp('sh', 'sh', '-c', %s)",
                     "os.execvp('sh', ['sh', '-c', %s])", "os.execlp('ls', 'ls', '-l', %s)"),
         "code": ("eval(%s)", "eval(%s)", "exec(%s)", "exec(%s)", "exec(compile(%s, 'page', 'exec'))"),
         "sql": ("cur.execute(%s)", "db.execute(%s)", "cur.execute(%s, (request.args.get('a', ''),))")}
SQL = (("SELECT * FROM t WHERE a = '", "'"), ("SELECT a FROM t ORDER BY ", " LIMIT 5"), ("DELETE FROM t WHERE id = ", ""),
       ("INSERT INTO t VALUES ('", "')"), ("UPDATE t SET a = '", "' WHERE b = 1"))
# Code that is fixed text. Some of it changes nothing, some binds a name of the module, some reads the request itself.
CODE = ("x = 1", "len('abc')", "1 + 1", "global G\nG = 'w'", "global K0\nK0 = 'w'", "K0 = request.args.get('a', '')",
        "global G\nG = request.args.get('a', '')", "globals().update(K0=request.args.get('b', ''))",
        "LOG.append(request.args.get('c', ''))")
CODE_ON = {"list": "%s.append(request.args.get('c', ''))", "dict": "%s['k1'] = request.args.get('b', '')",
           "object": "%s.t = request.args.get('a', '')"}

# What stands for a text made of other texts: $e a text, $f one without an f-string in it, $w a word, $s a text of
# the request, $c a condition, $i 0 or 1, $n 1 to 5, $q a letter, $p and $b a word with a %s or a {} in it.
SHAPES = (
    "($e + $e)", "($e + $w)", "($w + $e)", "($p % ($e,))", "($p % $e)", "('%r' % $e)", "('a %(k)s' % {'k': $e})",
    "$b.format($e)", "'{x} {x}'.format(x=$e)", "'{} {}'.format(*[$w, $e])", "'{k}'.format(**{'k': $e})", "$e.format($w)",
    'f"""a {$f}"""', 'f"""{$f} b {$f}"""', 'f"""{$f!s:>9}"""', 'f"""{$w:>{$n}} {$f}"""',
    "$w.join([$e, $e])", "''.join(($e, $w, $e))", "$e.join([$w, $w])", "' '.join($e.split())", "$w.join($e.split($q))",
    "($e if $c else $e)", "($e if $c else $w)", "($e or $w)", "($e and $e)",
    "($w, $w)[$i]", "[$e, $e][$i]", "($e, $w)[$i]", "($e, $w)[::-1][$i]", "[*($e, $w)][$i]", "[$w, $e][-1:][0]",
    "{'k1': $e, 'k2': $w}['k1']", "{'k1': $w, 'k2': $e}.get('k1', $w)", "{'k1': $w}.get('k2', $e)",
    "{**{'k': $e}, 'l': $w}['k']", "dict(k1=$e)['k1']", "dict([('k', $e)])['k']", "dict(zip(['k'], [$e]))['k']",
    "list({'k': $e}.items())[0][1]", "{'a': $w, 'b': $w}.get($e, $w)", "($w, $w)[$e == $w]", "($w, $w)[len($e) % 2]",
    "$e.upper()", "$e.strip()", "$e.title()", "$e.center(9)", "$e[:$n]", "$e[$n:]", "$e[::-1]", "str($e)", "repr($e)",
    "str([$e])", "$e.replace($q, $e)", "$e.replace($e, $w)", "$e.split($q)[0]", "$e.partition(' ')[2]",
    "$e.encode('utf-8').decode('utf-8')", "(lambda q: q + $w)($e)", "(lambda q=$e: q)()", "(lambda *a: a[0])($e, $w)",
    "(lambda **k: k['q'])(q=$e)", "[(lambda: z) for z in ($e, $w)][0]()", "''.join(x for x in [$e, $w])",
    "''.join([x + $w for x in ($e, $w)])", "[x for x in ($e, $w)][$i]", "[b for a, b in [($w, $e)]][0]",
    "''.join(c for c in $e)", "next(x for x in [$e, $w] if x)", "' '.join(sorted([$e, $w]))", "max($e, $w)",
    "next(iter([$e]))", "''.join(map(str, [$e, $w]))", "''.join({$w: $e}.values())", "' '.join({$e: 1})",
    "mylib.pack($e)", "keep($e)", "again($e)", "''.join(parts($e))", "next(parts($e))", "Item($e).t", "Item($w, $e).both",
    "Item(q=$e, p=$w).u", "Item.make($e).t", "Item.plain($e)", "Deep($e).t", "Deep($e).get()", "Deep($w).get()", "Odd().t",
    "Odd().u", "Odd.u", "Even().u",
    "Odd().get()", "Even().get()", "Even().t", "str(Rich($e))", "Rich($w, $e)('x')", "' '.join(Rich($w, $e))", "Rich($e)['t']",
    "first($e, $w)", "first($w, $e)", "first(k=$e)", "first(*[$e, $w])", "first(**{'k': $e})", "named(p=$e)",
    "named(p=$w, q=$e)", "twice(lambda q: q + $w, $e)", "twice(lambda q: q + $e, $w)", "mylib.apply(lambda q: q + $w, $e)",
    "mylib.apply(lambda q: $w, $e)", "Row($e, $w).a", "Row($w, $e).a", "Row($w, $e)[1]", "Row($e, $w)._replace(b=$w).a",
    "Row(*[$w, $e]).b", "' '.join(Row($e, $w))", "Note($e).a", "Note(b=$e).a", "Note(b=$e).b", "Note(a=$w).b",
    "dataclasses.replace(Note($e), b=$w).a", "dataclasses.replace(Note($w), b=$e).b", "dataclasses.asdict(Note($e))['a']",
    "Shade($e).value", "Shade[$e].value", "Shade.A.value", "(Shade.B.value + $e)", "str(Shade.A)",
    "types.SimpleNamespace(t=$e).t", "types.SimpleNamespace(t=$w, u=$e).t", "functools.partial(first, $e)($w)",
    "functools.partial(first, $w)($e)", "functools.partial(first, k=$e)()", "functools.reduce(lambda a, b: a + b, [$e, $w])",
    "functools.reduce(lambda a, b: a + b, [$w, $w], $e)", "functools.reduce(lambda a, b: b, [$e, $w])",
    "str(pathlib.PurePosixPath('/tmp') / $e)", "str(pathlib.PurePosixPath($e) / $w)", "pathlib.PurePosixPath($e).name",
    "json.loads(json.dumps([$e]))[0]", "json.dumps($e, ensure_ascii=False)", "json.loads(json.dumps({'k': $e}))['k']",
    "re.sub('[a-z]', 'x', $e)", "re.sub('[a-z]', $e, $w)", "re.split(' ', $e)[0]", "re.match('(.*)', $e).group(1)",
    "re.findall('.+', $e)[0]", "io.StringIO($e).read()", "io.StringIO($e).getvalue()", "''.join(itertools.chain([$e], [$w]))",
    "''.join(itertools.chain.from_iterable([[$w], [$e]]))", "''.join(itertools.repeat($e, 2))",
    "collections.OrderedDict(k=$e)['k']", "collections.OrderedDict([('k', $w), ('l', $e)])['k']",
    "collections.deque([$w, $e]).pop()", "collections.ChainMap({'k': $w}, {'k': $e})['k']",
    "collections.ChainMap({}, {'k': $e})['k']", "copy.copy([$e])[0]", "copy.deepcopy({'k': [$e]})['k'][0]",
    "operator.itemgetter('k')({'k': $e, 'l': $w})", "operator.add($w, $e)", "urllib.parse.unquote($e)", "string.capwords($e)",
    "$e.format_map({'k': $e})", "$e.translate({97: $e})", "$e.splitlines()[0]", "$e.rsplit(' ', 1)[0]", "$e.casefold()",
    "$e.zfill(9)", "'%s %%s' % $e % $e", "'{:>{w}}'.format($e, w=9)", "'%(k)s' % dict(k=$e)", "[$e for _ in (1, 2)][0]",
    "{k: v for k, v in [('k', $e)]}['k']", "bytes($e, 'utf-8').decode('utf-8')",
    "''.join(x for x in ($e, $w) if x in ('x', 'ls'))", "({'x': $w}.get($e) or $w)", "(lambda a, *, b=$w: a + b)($e)",
    "(lambda *a, **k: k.get('b', $w))($e)", "' '.join(str(x) for x in ($e, 1, None))", "str(len($e))",
    "' '.join(($w,) * 2 + ($e,))", "list(filter(None, [$e, $w]))[0]", "min([$e, $w], key=len)", "''.join(reversed($e))",
    "[*map(str.upper, [$e])][0]", "Box.t", "Box.u", "Item.w", "Deep.w", "Open.w", "Note.a", "Item($e).show()", "Deep($e).show()",
    "Open($w).show()", "Deep($e).up()", "Odd().up()", "Shade.B.name", "', '.join(['x'] * len($e))", "', '.join('x' for _ in $e)",
    "first(**{'k': $e}, **{'l': $w})", "first(**{'l': $e}, **{'k': $w})", "str()", "''.join(list())", "tuple([$e, $w])[0]",
    "tuple(x for x in ($w, $e))[1]", "re.sub('[^a-z ]', '', $e)", "re.sub('[^a-z]+', 'x', $e)", "[$w, *[$e]][1]",
    "' '.join(a + b for a, b in zip([$e], [$w]))", "' '.join(a for i, a in enumerate([$w, $e]) if i)",
    "[a for a in enumerate([$e])][0][1]", "sum([[$w], [$e]], [])[0]", "dict(zip(('k', 'l'), ($e, $w)))['l']",
    "{**dict(k=$e), 'k': $w}['k']", "{'k': $w, **dict(k=$e)}['k']", "($e, $w).__getitem__(1)", "max([$w, $w], key=lambda q: $e)",
    "' '.join([$w] + ([$e] if $c else []))", "(None or $e)", "($e if $e is not None else $w)")
# The modules of the standard library a program imports when it uses them. They are real, and none reaches a file here.
LIBRARIES = dict((m.__name__, m) for m in (collections, copy, dataclasses, enum, functools, io, itertools, json, operator,
                                           pathlib, re, string, types))
CONDITIONS = ("$s", "$s", "$s", "not $s", "$s and $s", "$s or $s", "$v", "$v == $w", "$v != 'x'", "$v in ('x', 'list')",
              "$v not in ('x', 'list')", "$v not in ('x', 'list') and $s", "$v in ('x', 'list') or $s", "$w in $v",
              "$v in {'x': 1, 'list': 2}", "not $v", "len($v) > 3", "$v.startswith('x')", "isinstance($v, str)", "$v == $v")
# What a program may compare with a word of its own, where all of it is written in the program (see do_decide).
WRITTEN = ("Shade.A", "Shade.B", "str(Shade.A)", "'%s' % Shade.A", "Shade('x')", "Shade['A']", "Shade.A.value",
           "Shade.A.name", "Shade.B.value", "Ours.A", "Ours.B", "str(Ours.A)", "Below.A", "str(Below.A)", "Box.t",
           "Item.w", "Deep.w", "Box().show()", "Deep('x').w", "Note.a", "Note().b", "Note('ls').a", "Row('x', 'ls').a",
           "len('x')", "K0", "G", "['x', 'ls']", "('x', 'ls')[1]", "'x' * 2", "None", "'x' == 'x'")
COMPARED = ("== %s", "!= %s", "!= %s", "in (%s, 'list')", "not in (%s, 'list')", "not in [%s]", "< %s", "is None", "is not None")
READS = {
    "text": ("%s",),
    "list": ("' '.join(%s)", "' '.join(%s)", "%s[0]", "%s[-1]", "''.join(%s[:1])", "''.join(x for x in %s)", "%s.pop()",
             "''.join(reversed(%s))", "'{0[0]}'.format(%s)", "' '.join([*%s, 'x'])", "''.join(list(%s))"),
    "dict": ("%s['k1']", "%s['k2']", "%s.get('k1', 'x')", "''.join(%s.values())", "' '.join(%s)", "%s.pop('k2', 'x')",
             "''.join(k + v for k, v in %s.items())", "'{0[k1]}'.format(%s)", "{**%s, 'k3': 'x'}['k2']",
             "'{k1}'.format(**%s)", "'%%(k2)s' %% %s"),
    "object": ("%s.t", "%s.t", "%s.u", "%s.both", "%s.get()", "getattr(%s, 't')", "vars(%s).get('t', 'x')",
               "'{0.t}'.format(%s)", "%s.__dict__.get('t', 'x')", "type(%s).t", "%s.__class__.u",
               "operator.attrgetter('t')(%s)"),
    "rich": ("%s.t", "str(%s)", "'%%s' %% %s", "'{}'.format(%s)", "%s('x')", "' '.join(%s)", "%s['t']", "%s.both"),
    "note": ("%s.a", "%s.a", "%s.b", "getattr(%s, 'a')", "str(%s)", "dataclasses.astuple(%s)[0]"),
    "buffer": ("%s.getvalue()", "%s.getvalue()", "%s.read()"),
    "page": ("getattr(%s, 'k', 'x')", "getattr(%s, 'k', 'x')", "%s.get('k', 'x')", "%s.k"),
    "nest": ("' '.join(%s['k'])", "%s['k'][0]", "''.join(x for v in %s.values() for x in v)"),
    "maker": ("%s()",)}
STORES = {
    "list": ("%s.append(%s)", "%s.append(%s)", "%s.extend([%s])", "%s.insert(0, %s)", "%s[:] = [%s]", "%s[0] = %s",
             "%s[0] += %s", "fill(%s, %s)", "[%s.append(z) for z in (%s, 'x')]", "%s += [%s]", "%s += [%s]",
             "%s = [%s]", "%s.__iadd__([%s])", "%s[len('x'):] = [%s]"),
    "dict": ("%s['k1'] = %s", "%s['k2'] = %s", "%s.update(k1=%s)", "%s.update({'k2': %s})", "%s.update([('k2', %s)])",
             "%s.setdefault('k3', %s)", "%s['k1'] += %s", "fillk(%s, %s)", "putk(%s, 'k2', %s)", "%s |= {'k1': %s}",
             "%s = {'k1': 'x', 'k2': %s}",
             "%s.__setitem__('k1', %s)", "%s['k%%d' %% 1] = %s"),
    "object": ("%s.t = %s", "%s.t = %s", "%s.u = %s", "%s.t += %s", "%s.put(%s)", "%s.seen.append(%s)", "%s.both = %s",
               "%s.__dict__['t'] = %s", "%s.__dict__.update(t=%s)", "%s.seen += [%s]", "object.__setattr__(%s, 't', %s)"),
    "rich": ("%s.t = %s", "%s.u = %s", "%s.put(%s)", "%s.both = %s"),
    "nest": ("%s['k'].append(%s)", "%s['k'][0] = %s", "%s['k'] = [%s]", "%s['k'] += [%s]", "%s.setdefault('k', []).append(%s)"),
    "note": ("%s.a = %s", "%s.b = %s", "%s.a += %s"),
    "buffer": ("%s.write(%s)", "%s.write(%s)", "%s.writelines([%s])"),
    "page": ("%s.k = %s", "%s.k = %s", "setattr(%s, 'k', %s)")}
STEMS = {"list": "xs", "dict": "d", "object": "o", "rich": "o", "nest": "n", "note": "note", "buffer": "buf"}
# Definitions a program has when it uses one of their names.
DEFINITIONS = {
    "Box Item STORE": (
        "class Box(object):", "    t = 'x'", "    u = 'x'", "    w = 'x'", "    seen = []", "", "    def put(self, p):",
        "        self.t = p", "", "    def show(self):", "        return self.w",
        "", "    def get(self):", "        return self.t", "", "    @classmethod", "    def make(cls, p):",
        "        return cls(p)", "", "    @staticmethod", "    def plain(p):", "        return p", "",
        "    @property", "    def both(self):",
        "        return self.t + self.u", "", "    @both.setter", "    def both(self, p):", "        self.t = p", "", "",
        "class Item(Box):", "    def __init__(self, p, q='x'):",
        "        self.t = p", "        self.u = q", "", "", "STORE = Item('start')"),
    "Deep": ("class Deep(Item):", "    w = 'ls'", "", "    def __init__(self, p):", "        super().__init__(p, q='x')", "",
             "    def put(self, p):", "        super().put(p + 'x')", "", "    def get(self):",
             "        return super().get() + 'x'", "", "    def up(self):", "        return super().w"),
    "Open": ("class Open(Item):", "    w = os.getenv('JH_A', '')"),
    "Odd": ("class Odd(mylib.Base, Box):", "    u = 'ls'", "",    # the library's comes first, then this program's
            "    def up(self):", "        return super().get()"),
    "Even": ("class Even(Box, mylib.Base):", "    u = 'ls'"),
    "Rich": ("class Rich(Item):", "    def __str__(self):", "        return self.t", "", "    def __call__(self, q):",
             "        return q + self.u", "", "    def __iter__(self):", "        yield self.t", "        yield self.u", "",
             "    def __getitem__(self, key):", "        return getattr(self, key)"),
    "Row": ("Row = collections.namedtuple('Row', 'a b')",),
    "Note": ("@dataclasses.dataclass", "class Note(object):", "    a: str = 'x'", "    b: str = 'ls'"),
    "Shade": ("class Shade(enum.Enum):", "    A = 'x'", "    B = 'ls'"),
    "Ours": ("class Ours(mylib.Words):", "    A = 'x'", "    B = 'ls'"),                 # (an enum of the library's)
    "Below": ("class Above(mylib.Words):", "    pass", "", "", "class Below(Above):", "    A = 'x'"),
    "first": ("def first(*given, **more):", "    return given[0] if given else more['k']"),
    "named": ("def named(**given):", "    return given['p']"),
    "twice": ("def twice(f, p):", "    return f(f(p))"),
    "Held": ("class Held(object):", "    def __init__(self, p):", "        self.p = p", "",
             "    def __enter__(self):", "        return self.p", "", "    def __exit__(self, *given):", "        return True"),
    "MEMO": ("MEMO = {'k1': 'x', 'k2': 'ls'}",),
    "again": ("def again(p, n=2):", "    return p if n < 1 else again(p + 'x', n - 1)"),
    "fill": ("def fill(box, p):", "    box.append(p)"),
    "fillk": ("def fillk(box, p):", "    box['k1'] = p"),
    "putk": ("def putk(box, key, p):", "    box[key] = p"),
    "keep": ("def keep(p, kept=[]):", "    kept.append(p)", "    return ' '.join(kept)"),
    "parts": ("def parts(p):", "    yield p", "    yield 'x'"),
    "setg": ("def setg(p):", "    global G", "    G = p")}
WHERE = dict((name, names) for names in DEFINITIONS for name in names.split())
# The statements a program is mostly made of. One that mixes everything seldom does much with any one thing.
THEMES = {
    "all": ("call",) * 8 + ("text",) * 6 + ("two", "again", "again", "pair", "swap", "chain", "star", "walrus", "branch",
           "branch", "loop", "loop", "attempt", "context", "make", "make", "make", "grow", "grow", "grow", "alias",
           "inner", "setter", "share", "share", "leave", "leave", "run", "rebind", "visit", "rounds", "perhaps", "turns",
           "short", "decide", "decide", "decide"),
    "names": ("text", "text", "again", "again", "again", "swap", "pair", "chain", "walrus", "branch", "branch", "loop",
              "loop", "rounds", "attempt", "context", "setter", "inner", "leave", "call", "two", "turns", "short", "decide",
              "decide", "decide"),
    "containers": ("make", "make", "make", "grow", "grow", "grow", "grow", "alias", "alias", "star", "inner", "branch",
                   "loop", "call", "perhaps", "perhaps", "decide"),
    "shared": ("share", "share", "share", "share", "grow", "grow", "alias", "visit", "leave", "text", "branch", "call",
               "run", "rebind", "decide")}

# Characters no program writes, one for each place something comes from. Each input is such a character called as a
# function: a text that is seen wherever it arrives, and that takes the program over where it is run as code.
REQUEST = {"a": "甲()", "b": "乙()", "c": "丙()"}
ENVIRON, LIBRARY, TAKEN = "丁()", "己()", "戊()"
OUTSIDE = frozenset("甲乙丙丁己戊")


class Scope(object):
    """The names a place in the program can use, by what they hold: a text, a list of texts, a dict of texts, an object
    whose `t` and `u` are texts (`rich`: one with methods Python calls by itself), a data class, a dict of a list, a text
    buffer, what the request's functions share (`page`: flask.g), or a function that gives a text."""

    def __init__(self, of=None):
        self.of = dict((k, list(of.of[k]) if of else []) for k in READS)

    def add(self, kind, name):
        self.of[kind].append(name)


class Program(object):
    """The program of one seed. `text` is its source; `calls` are the reported calls in it, as (line, column, kind,
    number), lines from 1 and columns from 0. `render(order)` gives both with its top-level definitions in another
    order: a call keeps its number."""

    def __init__(self, seed):
        self.seed = seed
        r = self.r = random.Random(seed)
        self.names = self.numbers = 0                       # names and calls given out
        self.callees = {}                                   # the function each numbered call calls
        self.lines, self.indent, self.loops = [], 0, 0
        self.theme = THEMES[r.choice(("all", "names", "containers", "shared"))]
        self.outside = r.choice((0.02, 0.05, 0.1, 0.3))     # how often a text is one from outside
        self.due = r.randint(1, 8)                          # and the store that is given one in any case
        self.kinds = ("command", "sql") if r.random() < 0.6 else ("command", "code", "code", "sql")
        self.shared = self.theme is THEMES["shared"] or r.random() < 0.3        # requests share more than the constants
        self.rebinds = r.random() < 0.12                    # stores to a name of the module, or by the name of one
        self.tops, self.defined = [], set()
        module = Scope()
        constants = ["K0 = %s" % self.word()]
        module.add("text", "K0")
        if r.random() < 0.5:
            constants += r.choice((
                ["K1 = %s" % self.word()], ["K1 = K0 + %s" % self.word()], ["K1 = ' '.join(['ls', K0])"],
                ["K1 = %s" % r.choice(OTHER_INPUTS)],
                ["try:", "    K1 = %s" % r.choice(OTHER_INPUTS + (self.word(),) * 3), "except Exception:", "    K1 = 'ls'"]))
            module.add("text", "K1")
        self.tops += [constants, ["G = 'start'"], ["LOG = [%s]" % self.word()]]
        self.star = r.random() < 0.05                       # a library may bind the constants above it again
        if self.star:
            self.tops.insert(r.randint(0, len(self.tops)), ["from mylib import *"])
        if r.random() < 0.15:
            module.add("page", "g")
        if self.shared:
            for kind, name in (("text", "G"), ("list", "LOG"), ("dict", "MEMO"), ("object", "STORE")):
                module.add(kind, name)
        self.helpers = []
        for i in range(r.randint(0, 2)):
            scope = Scope(module)
            scope.add("text", "p")
            name, body = "h%d" % i, "    return %s" % self.expr(2, scope)
            if r.random() < 0.15:                           # one whose result another function adds to
                self.top("def loud%d(f):" % i, "    return lambda p: f(p) + %s" % self.expr(1, module), "", "",
                         "@loud%d" % i, "def %s(p):" % name, body)
            else:
                self.top("def %s(p):" % name, body)
            self.helpers.append(name)                       # (a helper calls only those before it)
        self.runner = "code" in self.kinds and r.random() < 0.3
        if self.runner:
            self.top("def go(p):", "    " + self.numbered(r.choice(CALLS["code"]) % "p"))
        self.handlers = ["run"] + (["other"] if r.random() < (0.6 if self.shared else 0.2) else [])
        self.pages = [name for name in self.handlers if r.random() < 0.1]       # those given a part of the address
        for name in self.handlers:
            page = "page" if name in self.pages else ""
            called = r.random() < 0.08                      # (named to the application by a call below it)
            self.lines = ["@app.route('/%s%s')" % (name, "/<page>" if page else "")] if not called else []
            self.lines.append("def %s(%s):" % (name, page))
            self.indent, scope = 1, Scope(module)
            self.own_globals = self.rebinds and r.random() < 0.5
            if page:
                scope.add("text", page)
            if self.own_globals:
                self.put("global G, K0")
            elif r.random() < 0.05:                         # a name of the handler's own that hides the module's
                self.put("K0 = %s" % self.expr(1, Scope()))
            self.other = name == "run" and len(self.handlers) > 1 and "other" not in self.pages
            self.block(r.randint(3, 9), scope, 0)
            for _ in range(r.randint(1, 2)):
                self.do_read(scope, 0)
            self.put("return 'ok'")
            if r.random() < 0.15:                           # statements no path reaches
                self.block(r.randint(1, 2), scope, 1)
                if self.other:
                    self.put("other()")
            if called:
                self.lines += ["", "", "app.add_url_rule('/%s%s', %r, %s)" % (name, "/<page>" if page else "", name, name)]
            self.top(*self.lines)
        self.text, self.calls = self.render()

    # ---- its parts

    def top(self, *lines):
        """A top-level definition, and before it those of the names it uses."""
        text = "\n".join(lines)
        for name, names in WHERE.items():
            if names not in self.defined and re.search(r"\b%s\b" % name, text):
                self.defined.add(names)
                self.top(*DEFINITIONS[names])
        self.tops.append(list(lines))

    def put(self, line):
        self.lines.append("    " * self.indent + line)

    def new(self, stem):
        self.names += 1
        return "%s%d" % (stem, self.names)

    def numbered(self, call):
        self.numbers += 1
        return "\0%d\0%s" % (self.numbers - 1, call)

    def word(self):
        return repr(self.r.choice(WORDS))

    def source(self):
        r = self.r
        return r.choice(INPUTS) % r.choice(KEYS) if r.random() < 0.85 else r.choice(OTHER_INPUTS)

    def fill_in(self, shape, depth, scope, plain=False):
        r = self.r
        out = shape.split("$")
        for i in range(1, len(out)):
            what = out[i][0]
            if what in "ef":
                got = self.expr(depth, scope, plain or what == "f")
                got = "(%s)" % got if got.startswith("{") else got          # `{{` in an f-string is a brace
            elif what == "s":
                got = r.choice(INPUTS) % r.choice(KEYS)
            elif what == "c":
                got = self.condition(scope)
            elif what == "v":
                got = r.choice(scope.of["text"] or ["'x'"])
            elif what in "pb":
                got = repr(r.choice(WORDS) + (" %s" if what == "p" else " {}") + r.choice(("", " b")))
            else:
                got = {"w": self.word, "i": lambda: str(r.randint(0, 1)), "n": lambda: str(r.randint(1, 5)),
                       "q": lambda: repr(r.choice("ael "))}[what]()
            out[i] = got + out[i][1:]
        return "".join(out)

    def condition(self, scope):
        return self.fill_in(self.r.choice(CONDITIONS), 0, scope)

    def leaf(self, scope):
        r = self.r
        if r.random() < self.outside:
            return self.source()
        kind = r.choice(("text", "text", "text", "text", "list", "dict", "object", "nest", "maker", "word", "rich", "note",
                         "buffer", "page"))
        if scope.of.get(kind):
            return r.choice(READS[kind]) % r.choice(scope.of[kind][-3:])        # (the newest names, mostly)
        return self.word()

    def expr(self, depth, scope, plain=False):
        """An expression that is a text. `plain`: without an f-string in it, whose quotes do not nest."""
        r = self.r
        if depth <= 0 or r.random() < 0.45:
            return self.leaf(scope)
        if self.helpers and r.random() < 0.15:
            return r.choice(("%s(%s)", "%s(%s)", "%s(p=%s)", "%s(*[%s])", "%s(**{'p': %s})")) % (
                r.choice(self.helpers), self.expr(depth - 1, scope, plain))
        shape = r.choice(SHAPES)
        while plain and "$f" in shape:
            shape = r.choice(SHAPES)
        return self.fill_in(shape, depth - 1, scope, plain)

    def stored(self, scope):
        """The text a store is given: one store of the program is given one from outside in any case."""
        self.due -= 1
        return self.source() if self.due == 0 else self.expr(1, scope)

    def call(self, scope, depth=2):
        r = self.r
        kind = r.choice(self.kinds)
        if kind == "sql":
            head, tail = r.choice(SQL)
            text = self.fill_in("(%r + $e + %r)" % (head, tail) if r.random() < 0.7 else 'f"""%s{$f}%s"""' % (head, tail),
                                max(0, depth - 1), scope)
        elif kind == "code" and r.random() < 0.4:
            on = r.choice(sorted(CODE_ON))
            text = repr(CODE_ON[on] % r.choice(scope.of[on]) if scope.of[on] and r.random() < 0.5 else r.choice(CODE))
        else:
            text = self.expr(depth, scope)
        return self.numbered(r.choice(CALLS[kind]) % text)

    # ---- statements

    def block(self, n, scope, nest):
        """n statements. What they bind can be used by the statements after them in the block, and nowhere else."""
        for _ in range(n):
            self.statement(scope, nest)

    def arm(self, n, scope, nest):
        self.indent += 1
        before = len(self.lines)
        self.block(n, Scope(scope), nest + 1)
        if len(self.lines) == before:
            self.put("pass")
        self.indent -= 1

    def statement(self, scope, nest):
        kind = self.r.choice(self.theme)
        if kind in ("branch", "loop", "attempt", "context") and nest >= 2 or kind == "loop" and self.loops:
            kind = "call"                                   # (a loop in a loop would multiply its texts too often)
        getattr(self, "do_" + kind)(scope, nest)

    def do_call(self, scope, nest):
        self.put(self.call(scope))

    def do_read(self, scope, nest):
        self.put(self.call(scope, 0))                       # (a call that reads what is there, as it is)

    def do_two(self, scope, nest):
        self.put("%s; %s" % (self.call(scope), self.call(scope)))

    def do_text(self, scope, nest):
        name = self.new("v")
        self.put("%s = %s" % (name, self.expr(2, scope)))
        scope.add("text", name)

    def own_texts(self, scope):
        return [t for t in scope.of["text"] if t[0] == "v"]

    def do_again(self, scope, nest):
        mine = self.own_texts(scope)
        if mine:
            self.put("%s %s %s" % (self.r.choice(mine), self.r.choice(("=", "+=")), self.stored(scope)))
        else:
            self.do_text(scope, nest)

    def do_pair(self, scope, nest):
        a, b = self.new("v"), self.new("v")
        self.put("%s, %s = %s, %s" % (a, b, self.expr(1, scope), self.expr(1, scope)))
        scope.of["text"] += [a, b]

    def do_swap(self, scope, nest):
        mine = self.own_texts(scope)
        if len(mine) > 1:
            a, b = self.r.sample(mine, 2)
            self.put("%s, %s = %s, %s" % (a, b, b, a))

    def do_chain(self, scope, nest):
        a, b = self.new("v"), self.new("v")
        self.put("%s = %s = %s" % (a, b, self.expr(1, scope)))
        scope.of["text"] += [a, b]

    def do_star(self, scope, nest):
        a, b = self.new("v"), self.new("xs")
        ways = ("%s, *%s = %s, %s, %s", "[%s, *%s] = [%s, %s, %s]", "%s, (*%s,) = %s, (%s, %s)", "%s, *%s = [*(%s, %s), %s]")
        self.put(self.r.choice(ways) % (a, b, self.expr(1, scope), self.expr(1, scope), self.word()))
        scope.add("text", a)
        scope.add("list", b)

    def do_walrus(self, scope, nest):
        kinds = [k for k in STEMS if scope.of[k]]
        kind = self.r.choice(kinds) if kinds and self.r.random() < 0.3 else self.r.choice(("text", "text", "list"))
        name = self.new(STEMS.get(kind, "v"))
        self.put("if (%s := %s):" % (name, self.r.choice(scope.of[kind]) if scope.of[kind] and self.r.random() < 0.7 else {
            "text": "%s", "list": "['x', %s]"}.get(kind, "%s") % self.expr(1, scope)))      # (or a second name for a thing)
        scope.add(kind, name)
        self.arm(1, scope, 2)

    def do_branch(self, scope, nest):
        self.put("if %s:" % self.condition(scope))
        self.arm(self.r.randint(1, 3), scope, nest)
        if self.r.random() < 0.6:
            self.put("else:")
            self.arm(self.r.randint(1, 2), scope, nest)

    def do_loop(self, scope, nest):
        r, inside = self.r, Scope(scope)
        if r.random() < 0.7:
            a, b = self.new("w"), self.new("w")
            ways = [("%s" % a, "(%s, %s)" % (self.word(), self.expr(1, scope))),
                    ("%s" % a, "(%s, %s)" % (self.word(), self.word())),
                    ("%s, %s" % (a, b), "[(%s, %s), (%s, %s)]" % (self.word(), self.expr(1, scope), self.expr(1, scope),
                                                                  self.word()))]
            ways += [("%s, %s" % (a, b), "zip([%s, %s], (%s, %s))" % (self.word(), self.expr(1, scope), self.expr(1, scope),
                                                                    self.word())),
                     ("%s" % a, "[p[1] for p in enumerate([%s, %s])]" % (self.word(), self.expr(1, scope)))]
            ways += [("%s" % a, "list(%s)" % name) for name in scope.of["list"][-2:]]
            ways += [("%s, %s" % (a, b), "list(%s.items())" % name) for name in scope.of["dict"][-1:]]
            names, over = r.choice(ways)
            self.put("for %s in %s:" % (names, over))
            for name in names.split(", "):
                inside.add("text", name)
        else:
            name = self.new("i")
            self.put("%s = 0" % name)
            self.put("while %s < 2:" % name)
            self.put("    %s += 1" % name)
        self.loops += 1
        self.arm(r.randint(1, 3), inside, nest)
        if r.random() < 0.3:
            self.put("    if %s:" % self.condition(inside))
            self.put("        %s" % r.choice(("break", "continue")))
            self.arm(1, inside, nest)
        self.loops -= 1
        if r.random() < 0.15:
            self.put("else:")
            self.arm(1, scope, nest)

    def do_rounds(self, scope, nest):
        """A loop whose call is given now one text and now another."""
        r, a, b = self.r, self.new("v"), self.new("v")
        self.put("%s, %s = %s, %s" % ((a, b) + tuple(r.sample((self.source(), self.word()), 2))))
        self.put(r.choice(("for %s in (%s, %s):", "for %s in (%s, %s, 'x'):", "for %s in list((%s, %s)):")) % (
            self.new("w"), self.word(), self.word()))
        kind, name = r.choice(self.kinds), r.choice((a, b))
        steps = [self.numbered(r.choice(CALLS[kind]) % name)] + r.sample(
            ("%s = %s" % (a, self.word()), "%s = %s" % (b, self.word()), "%s = %s" % (a, b), "%s = %s" % (b, a),
             "%s, %s = %s, %s" % (a, b, b, a), "%s = %s + %s" % (a, self.word(), b)), r.randint(1, 2))
        for step in r.sample(steps, len(steps)):
            self.put("    " + step)
        scope.of["text"] += [a, b]

    def do_decide(self, scope, nest):
        """A branch that depends on nothing but what is written in the program. The reading may work out which way it
        goes, and leaves out what it finds never runs: a text from outside that is put in place there must not be missed."""
        r, held, text = self.r, self.new("c"), self.new("v")
        outside, self.outside = self.outside, 0
        what = r.choice(WRITTEN) if r.random() < 0.6 else self.expr(2, Scope())
        self.outside = outside
        self.put("%s = %s" % (held, what))
        self.put("%s = %s" % (text, self.word()))
        self.put("if %s %s:" % (held, r.choice(COMPARED).replace("%s", r.choice(("'x'", "'x'", "'ls'", self.word())))))
        self.put("    " + r.choice(("%s = %s" % (text, self.source()), "%s += %s" % (text, self.source()), "return 'no'")))
        if r.random() < 0.4:
            self.put("else:")
            self.put("    %s = %s" % (text, self.stored(scope)))
        self.put(self.numbered(r.choice(CALLS[r.choice(self.kinds)]) % text))
        scope.add("text", text)

    def do_attempt(self, scope, nest):
        r = self.r
        self.put("try:")
        self.arm(r.randint(1, 2), scope, nest)
        kind = r.choice(("raise", "raise", "say", "nothing"))
        if kind != "nothing":
            self.put("    raise ValueError(%s)" % (self.word() if kind == "raise" else self.stored(scope)))
        inside = Scope(scope)
        if r.random() < 0.7:
            name = self.new("e")
            self.put("except Exception as %s:" % name)
            inside.add("text", "str(%s)" % name)
        else:
            self.put("finally:")
        self.arm(r.randint(1, 2), inside, nest)

    def do_context(self, scope, nest):
        name, inside = self.new("v"), Scope(scope)
        self.put("with Held(%s) as %s:" % (self.stored(scope), name))
        inside.add("text", name)
        self.arm(self.r.randint(1, 2), inside, nest)

    def do_make(self, scope, nest):
        r = self.r
        kind = r.choice(("list", "list", "list", "dict", "dict", "object", "object", "object", "nest", "note", "buffer", "rich"))
        name = self.new(STEMS[kind])
        if kind == "list":
            what = r.choice(("[%s, %s]" % (self.expr(1, scope), self.word()), "[%s]" % self.expr(1, scope), "[]",
                             "[x for x in (%s, 'x')]" % self.expr(1, scope)))
        elif kind == "dict":
            what = "{'k1': %s, 'k2': %s}" % (self.word(), self.expr(1, scope))
        elif kind == "object":
            what = r.choice(("Box()", "Item(%s)" % self.expr(1, scope), "Item(%s, q=%s)" % (self.word(), self.expr(1, scope)),
                             "Item(%s)" % self.word(), "Item.make(%s)" % self.expr(1, scope), "Deep(%s)" % self.expr(1, scope),
                             "Odd()", "Even()", "copy.copy(Item(%s))" % self.expr(1, scope)))
            scope.add("list", "%s.seen" % name)             # (a list all such objects share)
        elif kind == "rich":
            what = r.choice(("Rich(%s)" % self.expr(1, scope), "Rich(%s, %s)" % (self.word(), self.expr(1, scope))))
        elif kind == "note":
            what = r.choice(("Note()", "Note(%s)" % self.expr(1, scope), "Note(b=%s)" % self.expr(1, scope)))
        elif kind == "buffer":
            what = r.choice(("io.StringIO()", "io.StringIO(%s)" % self.expr(1, scope)))
        else:
            what = "{'k': %s}" % (r.choice(scope.of["list"]) if scope.of["list"] and r.random() < 0.6 else
                                  "[%s]" % self.expr(1, scope))
        if r.random() < 0.15:                               # one thing under two names from the start
            other = self.new(STEMS[kind])
            self.put("%s = %s = %s" % (other, name, what))
            scope.add(kind, other)
        else:
            self.put("%s = %s" % (name, what))
        scope.add(kind, name)

    def do_grow(self, scope, nest):
        kinds = [k for k in STORES if scope.of[k]]
        if kinds:
            kind = self.r.choice(kinds)
            name = self.r.choice(scope.of[kind][-3:])
            ways = [w for w in STORES[kind] if name not in ("LOG", "MEMO") or not w.startswith(("%s =", "%s +=", "%s |="))]
            self.put(self.r.choice(ways) % (name, self.stored(scope)))      # (no name of the module is bound this way)
        else:
            self.do_make(scope, nest)

    def do_alias(self, scope, nest):
        kinds = [k for k in STEMS if scope.of[k]]
        if kinds:
            kind = self.r.choice(kinds)
            name, what = self.new(STEMS[kind]), self.r.choice(scope.of[kind][-3:])
            if self.r.random() < 0.3:                       # one of two things
                what = "%s if %s else %s" % (what, self.condition(scope), self.r.choice(scope.of[kind][-3:]))
            self.put("%s = %s" % (name, what))
            scope.add(kind, name)

    def do_perhaps(self, scope, nest):
        """A name that holds nothing until something is put there."""
        kind = self.r.choice(("text", "list", "dict", "object", "note"))
        name = self.new(STEMS.get(kind, "v"))
        self.put("%s = None" % name)
        self.put("if %s:" % self.condition(scope))
        self.put("    %s = %s" % (name, {
            "text": "%s", "list": "[%s]", "dict": "{'k1': 'x', 'k2': %s}", "object": "Item(%s)", "note": "Note(%s)"}[kind] %
            self.stored(scope)))
        if self.r.random() < 0.5:
            self.put("if %s is None:" % name)
            self.put("    " + self.r.choice(("return 'no'", "%s = %s" % (name, {
                "text": "'x'", "list": "['x']", "dict": "{'k1': 'x', 'k2': 'ls'}", "object": "Box()", "note": "Note()"}[kind]))))
        scope.add(kind, name)

    def do_turns(self, scope, nest):
        """Texts that move from name to name, one step each time round."""
        r, names = self.r, [self.new("v") for _ in range(self.r.randint(3, 5))]
        for name in names:
            self.put("%s = %s" % (name, self.word()))
        count = self.new("i")
        if r.random() < 0.5:
            self.put("for %s in range(%d):" % (count, len(names)))
        else:                                               # (every loop ends: `while` counts)
            self.put("%s = 0" % count)
            self.put("while %s < %d:" % (count, len(names)))
            self.put("    %s += 1" % count)
        self.put("    %s = %s" % (", ".join(names), ", ".join(names[1:] + [r.choice((self.stored(scope), names[0]))])))
        if r.random() < 0.5:
            self.put("    " + self.numbered(r.choice(CALLS["command"]) % r.choice(names)))
        self.put("    if %s:" % self.condition(scope))
        self.put("        break")
        scope.of["text"] += names

    def do_short(self, scope, nest):
        """A short name for the request, or for a part of it, and a text read through it."""
        what = self.r.choice(sorted(REQUEST_AS))
        name, text = self.new("q"), self.new("v")
        self.put("%s = %s" % (name, what))
        self.put("%s = %s" % (text, self.r.choice(REQUEST_AS[what]) % (name, self.r.choice(KEYS))))
        scope.add("text", text)

    def do_inner(self, scope, nest):
        name, how = self.new("f"), self.r.random()
        if how < 0.3:                                       # its default is worked out where it is defined
            self.put("def %s(q=%s):" % (name, self.expr(1, scope)))
            self.put("    return q")
        elif how < 0.5:
            self.put("%s = lambda: %s" % (name, self.expr(1, scope)))
        else:                                               # it reads the names as they are when it is called
            self.put("def %s():" % name)
            self.put("    return %s" % self.expr(1, scope))
        scope.add("maker", name)

    def do_setter(self, scope, nest):
        mine = self.own_texts(scope)
        if mine:
            name, target = self.new("put"), self.r.choice(mine)
            self.put("def %s(p):" % name)
            self.put("    nonlocal %s" % target)
            self.put("    %s = p" % target)
            self.put("%s(%s)" % (name, self.stored(scope)))

    def do_share(self, scope, nest):
        if self.shared:
            self.put(self.r.choice(("setg(%s)", "setg(%s)", "STORE.put(%s)", "LOG.append(%s)", "MEMO['k2'] = %s",
                                    "STORE.t = %s", "fill(LOG, %s)", "Box.t = %s", "Box.seen.append(%s)")) % self.stored(scope))

    def do_leave(self, scope, nest):
        self.put("if %s:" % self.condition(scope))
        self.put("    " + self.r.choice(("return 'no'", "return 'no'", "return 'no'", "abort(400)", "raise ValueError('x')")))

    def do_run(self, scope, nest):
        if self.runner:
            self.put("go(%s)" % (self.stored(scope) if self.r.random() < 0.7 else repr(self.r.choice(CODE))))

    def do_visit(self, scope, nest):
        if self.other:                                      # (one handler calls the other, which never calls it back)
            self.put("other()")

    def do_rebind(self, scope, nest):
        if self.rebinds:
            ways = ["globals()['G'] = %s", "globals()['K0'] = %s", "globals().update(K0=%s)"]
            ways += ["G = %s", "K0 = %s", "K0 += %s"] if self.own_globals else []
            ways += ["%s, 't', %%s)" % ("setattr(" + o) for o in scope.of["object"][:2]]
            ways += ["vars(%s)['t'] = %%s" % o for o in scope.of["object"][:2]]
            self.put(self.r.choice(ways) % self.stored(scope))

    # ---- its text

    def render(self, order=None, to_run=False):
        """The text and its calls, with the top-level definitions in `order`, a permutation of them. The text to run is
        the same but for one thing: each reported call is a call of its own number, `_call3(...)`."""
        used = [m for m in LIBRARIES if any(re.search(r"(?<![\w.])%s\." % m, line) for top in self.tops for line in top)]
        used += ["urllib.parse"] if any("urllib.parse." in line for top in self.tops for line in top) else []
        lines = ["import %s" % m for m in sorted(used + ["os", "sqlite3", "subprocess"])]
        lines += ["", "import mylib", "import requests", "from flask import Flask, abort, g, request",
                  "", "app = Flask(__name__)", "db = sqlite3.connect(':memory:')", "cur = db.cursor()"]
        calls, long = [], False
        for i in (range(len(self.tops)) if order is None else order):
            top = self.tops[i]
            lines += ["", ""] if long or len(top) > 1 else []
            long = len(top) > 1
            for line in top:
                while "\0" in line:
                    before, number, after = line.split("\0", 2)
                    kind = "code" if after.startswith(("eval(", "exec(")) else \
                        "sql" if after.startswith(("cur.", "db.")) else "command"
                    calls.append((len(lines) + 1, len(before), kind, int(number)))
                    self.callees[int(number)] = after[:after.index("(")]
                    line = before + ("_call%s%s" % (number, after[after.index("("):]) if to_run else after)
                lines.append(line)
        return "\n".join(lines) + "\n", calls


# ---------------------------------------------------------------------------------------------------------------
# Running a program
# ---------------------------------------------------------------------------------------------------------------

class TooLong(Exception):
    """A text grew past the room a run is given."""


class Stopped(Exception):
    """What flask.abort raises: the program's own `except Exception` catches it, as it does there."""


def stop(code):
    raise Stopped(code)


class Given(dict):
    def __missing__(self, key):
        return ""

    def getlist(self, key):
        return [self[key]] if key in self else []

    def to_dict(self):
        return self


class Page(types.SimpleNamespace):
    """flask.g: one for each request."""

    def get(self, name, default=None):
        return getattr(self, name, default)


class Base(object):
    """A class of the library. What it does when an object is made, and in its methods, the program does not know."""

    def __init__(self, *given, **named):
        self.t = self.u = LIBRARY

    def get(self):
        return LIBRARY


# Two makers of classes that take long, for programs that run in some hundred processes each. No program changes the
# class, whose text is always the same, so that every process can be handed the one made first.
DATA_CLASSES = {}


def data_class(cls):
    if cls.__name__ not in DATA_CLASSES:
        DATA_CLASSES[cls.__name__] = dataclasses.dataclass(cls)
    return DATA_CLASSES[cls.__name__]


named_tuple = functools.lru_cache(maxsize=None)(collections.namedtuple)
MAKERS = {"dataclasses": dict(vars(dataclasses), dataclass=data_class),
          "collections": dict(vars(collections), namedtuple=named_tuple)}


class Words(enum.Enum):
    """An enum of the library, which the program makes its own of."""


def run_as_code(words):
    """Of an argument list, the part that names a program or is run by a shell. The rest is data to what runs."""
    if words[0] not in ("sh", "bash") or len(words) < 2:
        return words[0]
    if words[1] != "-c":
        return "%s %s" % (words[0], words[1])               # (the file the shell reads)
    return " ".join(words if "eval" in words[2:3] or "eval " in words[2] else words[:3])


ROOM = 100_000
SAFE = ("Exception", "ValueError", "__build_class__", "bytes", "classmethod", "dict", "filter", "getattr", "globals",
        "isinstance", "iter", "len", "list", "map", "max", "min", "next", "object", "property", "repr", "reversed", "setattr",
        "sorted", "staticmethod", "str", "sum", "super", "tuple", "type", "vars", "zip", "enumerate", "range")
COMPILED = {}


def quietly(text, name, how):
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")                     # (what Python says of a `return` in a `finally`, say)
        return compile(text, name, how)


def compiled(text, how):
    """The text as code, or None when it is none."""
    if (how, text) not in COMPILED:
        if len(COMPILED) > 5000:
            COMPILED.clear()
        try:
            COMPILED[(how, text)] = quietly(text.strip() if how == "eval" else text, "<text>", how)
        except (SyntaxError, ValueError):
            COMPILED[(how, text)] = None
    return COMPILED[(how, text)]


class Process(object):
    """One process of the program: its module is run once, then it answers requests one after another. What arrives at
    the calls is noted in `runs`."""

    def __init__(self, program, code, runs):
        self.program, self.runs, self.inputs = program, runs, Given()
        request = types.SimpleNamespace(args=self.inputs, form=self.inputs, values=self.inputs, headers=self.inputs,
                                        cookies=self.inputs, json=self.inputs, get_json=lambda: self.inputs)
        self.page = Page()
        modules = dict(LIBRARIES, **dict((name, types.SimpleNamespace(**given)) for name, given in MAKERS.items()))
        modules.update({
            "urllib.parse": urllib,
            "os": types.SimpleNamespace(environ=Given(JH_A=ENVIRON), getenv=lambda name, default=None: ENVIRON),
            "subprocess": None, "sqlite3": types.SimpleNamespace(connect=lambda path: types.SimpleNamespace(
                cursor=lambda: None)),
            "flask": types.SimpleNamespace(request=request, g=self.page, abort=stop, Flask=lambda name: types.SimpleNamespace(
                route=lambda path: lambda f: f, add_url_rule=lambda path, name, f: None)),
            "requests": types.SimpleNamespace(get=lambda url: types.SimpleNamespace(text=LIBRARY)),
            "mylib": types.SimpleNamespace(pack=lambda text: text, load=lambda: LIBRARY, apply=lambda f, p: f(p) + LIBRARY,
                                           Base=Base, Words=Words, K0=LIBRARY, K1=LIBRARY, G=LIBRARY)})
        names = dict((n, getattr(builtins, n)) for n in SAFE)
        names["__import__"] = lambda name, *rest: modules[name]
        names["compile"] = lambda text, *rest: text         # (what runs it compiles it)
        for mark in OUTSIDE:
            names[mark] = self.take_over
        for _line, _column, kind, number in program.calls:
            names["_call%d" % number] = self.stand_in(kind, number)
        self.names = {"__name__": "generated", "__builtins__": names}
        builtins.exec(code, self.names)

    def stand_in(self, kind, number):
        callee = self.program.callees[number]

        def call(*given, **options):
            text = given[0] if given else options["args"]               # (an SQL call's values are not its text)
            if callee.startswith("os.exec"):                            # the program, then its arguments, its name first
                text = [text] + list(given[2:] if callee == "os.execlp" else given[1][1:])
            part = text
            if type(text) is not str:
                part, text = run_as_code(text), " ".join(text)
            if len(text) > ROOM:
                raise TooLong()
            self.runs.made.add(number)
            if not OUTSIDE.isdisjoint(text):
                self.runs.outside.add(number)
            if not OUTSIDE.isdisjoint(part):
                self.runs.as_code.add(number)
            if kind == "code":
                # what eval and exec do, in the names of the place that calls them. A text that is no code, or that
                # fails, changes nothing here: the server answers that request with an error and goes on
                frame = sys._getframe(1)
                code = compiled(text, "eval" if number in self.program.evals else "exec")
                if code is not None:
                    before = self.held(frame)
                    try:
                        builtins.eval(code, frame.f_globals, dict(frame.f_locals))
                    except TooLong:
                        raise
                    except Exception:
                        pass
                    self.runs.changed = self.runs.changed or self.held(frame) != before
        return call

    def held(self, frame):
        """What the program holds where text is run as code: every name of the module and of the function, and what is
        in the containers and objects they name."""
        out = []
        for names in (self.names, frame.f_locals):
            for name, value in names.items():
                if type(value) in (str, list, dict) and not name.startswith("__"):
                    out.append((name, repr(value)))
                elif getattr(value, "seen", None) is not None:      # Box, or an object of it or of a class made of it
                    out.append((name, value.t, value.u, repr(value.seen)))
                elif type(value) is Page or type(value).__name__ == "Note":
                    out.append((name, repr(vars(value))))
                elif type(value) is io.StringIO:
                    out.append((name, value.getvalue()))
        return out

    def state(self):
        """All that a request can leave behind for the next one: what each name of the module is bound to, and what is
        in it (of a class what it holds, of a function its defaults). The request, flask.g and the modules are not in it."""
        out = []
        for name, value in self.names.items():
            if type(value) is type:
                own = [(k, repr(v)) for k, v in vars(value).items() if k[:2] != "__" and type(v) in (str, list, dict)]
            elif type(value) is types.FunctionType:
                own = repr(value.__defaults__)
            elif type(value) in (str, list, dict) and name != "__builtins__":
                own = repr(value)
            elif type(value).__module__ == "generated":
                own = repr(vars(value))
            else:
                own = None
            out.append((name, id(value), own))
        return out

    def take_over(self):
        """Text from outside is being run: it can do all that the program can."""
        frame = sys._getframe(1)
        names = frame.f_globals
        mine = [(k, v) for k, v in names.items() if not k.startswith("__")]
        for name, value in mine:
            if isinstance(value, str):
                names[name] = TAKEN
            elif name in self.program.helpers or name in ("keep", "again", "first", "named", "twice"):
                names[name] = lambda *given, **named: TAKEN
        for value in [v for _k, v in mine] + list(frame.f_locals.values()):
            if type(value) is list:
                value[:] = [TAKEN]
            elif type(value) is dict:
                for key in value:
                    value[key] = [TAKEN] if type(value[key]) is list else TAKEN
            elif value is names.get("Box"):
                value.t, value.u, value.seen[:] = TAKEN, TAKEN, [TAKEN]
            elif type(value).__name__ in ("Box", "Item", "Deep", "Odd", "Even", "Open", "Rich"):
                value.t = value.u = TAKEN
            elif type(value).__name__ == "Note":
                value.a = value.b = TAKEN
            elif type(value) is Page:
                value.k = TAKEN
            elif type(value) is io.StringIO:
                value.write(TAKEN)
        return TAKEN

    def answer(self, handler, on):
        self.page.__dict__.clear()
        self.inputs.clear()
        self.inputs.update((k, REQUEST[k]) for k in on)
        try:
            self.names[handler](*(REQUEST["a"],) if handler in self.program.pages else ())
        except TooLong:
            raise
        except Exception:
            pass                                            # an error page; the process goes on with what it holds


class Runs(object):
    """What the runs of a program showed, by the numbers of its calls: those `made` in some run, those given something
    from `outside` in some run, those given it in the part that is run (`as_code`: an argument of `ls` is not), and
    whether text run as code ever `changed` what the program held. The runs: every pair of requests, each with every
    choice of the inputs it sends, to a process of their own."""

    def __init__(self, program):
        self.made, self.outside, self.as_code, self.changed = set(), set(), set(), False
        text, _calls = program.render(to_run=True)
        lines = program.text.split("\n")
        program.evals = frozenset(number for line, column, _kind, number in program.calls
                                  if lines[line - 1].startswith("eval(", column))
        code = quietly(text, "generated.py", "exec")
        ways = [tuple(k for i, k in enumerate(KEYS) if mask >> i & 1) for mask in range(1 << len(KEYS))]
        requests = [(handler, on) for handler in program.handlers for on in ways]
        for first in requests:
            process = Process(program, code, self)
            before = process.state()
            process.answer(*first)
            if process.state() == before:                   # (the next request finds what this one found)
                continue
            for i, second in enumerate(requests):
                if i:
                    process = Process(program, code, self)
                    process.answer(*first)
                process.answer(*second)


# ---------------------------------------------------------------------------------------------------------------
# What is held against the runs
# ---------------------------------------------------------------------------------------------------------------

READ = "the reading reads every program, and sees every call a run makes"
FIXED = "a call the reading calls fixed is given nothing from outside, in any run"
CHECKED = "a call that runs a text from outside as it came is not called sanitised or bound"
REACHED = "a call a run makes is not said to be one no path reaches, unless code run from text changed what is held"
MARKED = "no finding is said to hold fixed text on a line where a call of its kind is given something from outside"
LISTED = "the scan lists the findings it lists without the reading, all of them and no other, and rates none differently"
SET_ASIDE = "--set-aside-fixed-text leaves out the findings said to hold fixed text, no other, and counts them"
ORDER = "with a program's definitions in another order its calls are read too, and no proof is wrong"
WORK = "a reading given less work is refused or proves no more, and one that did not finish proves nothing"
SOURCES = "with no table of request sources no proof is wrong"
OTHER_PROOFS = "other orders that prove more or less"
MORE = (MARKED, LISTED, SET_ASIDE, ORDER, WORK, SOURCES)                     # those that take longer to hold
CLAIMS = (READ, FIXED, CHECKED, REACHED) + MORE
RULES = {"code": "JH102", "command": "JH103", "sql": "JH104"}
PROOF = ("fixed", "high")


class Tally(object):
    """What was held and how often, and for each claim that was contradicted how often and by which program first."""

    def __init__(self):
        self.counts = collections.Counter()
        self.wrong = {}                                     # claim -> [times, first seed, what it shows]

    def hold(self, claim, so, seed, what=""):
        if not so:
            self.wrong.setdefault(claim, [0, seed, what])[0] += 1

    def add(self, other):
        self.counts.update(other.counts)
        for claim, (times, seed, what) in other.wrong.items():
            mine = self.wrong.setdefault(claim, [0, seed, what])
            mine[0] += times
            if seed < mine[1]:
                mine[1:] = [seed, what]


def verdicts(result, calls):
    """{number: (verdict, confidence)} for the calls the reading saw. An "unknown" that says no path reaches the call
    is given as "unreached"."""
    said = dict(((s.line, s.col), ("unreached" if s.why == "unreached" else s.verdict, s.confidence))
                for s in result.sinks)
    return dict((number, said[(line, column)]) for line, column, _kind, number in calls if (line, column) in said)


def proved(said):
    return set(number for number, verdict in said.items() if verdict == PROOF)


def scan(text, folder, reading=True, **options):
    path = Path(folder) / "app.py"
    path.write_text(text, encoding="utf-8")
    shipped = jh_rules.FLOW_LANGS
    if not reading:
        jh_rules.FLOW_LANGS = frozenset()
    try:
        return jh_rules.scan_sources([jh_core.load_source(path, Path(folder))], jh_rules.ScanOptions(
            min_severity="info", rule_ids=set(RULES.values()), **options))
    finally:
        jh_rules.FLOW_LANGS = shipped


def place(finding):
    return finding.rule, finding.line, finding.column


def check(seed, tally, folder, more=True):
    """Hold the claims against the program of one seed. `more`: the scan, the orders, the work and the sources too,
    which take longer than reading and running the program."""
    program = Program(seed)
    try:
        runs = Runs(program)
    except TooLong:
        tally.counts["left out: a text outgrew its room"] += 1
        return
    result = jh_flow.analyse_python(program.text, "app.py")
    tally.counts["programs"] += 1
    tally.hold(READ, result.analysed, seed, result.reason)
    if not result.analysed:
        return
    said = verdicts(result, program.calls)
    for line, column, _kind, number in program.calls:
        at = "line %d, column %d" % (line, column)
        verdict = said.get(number)
        tally.counts["calls"] += 1
        tally.counts["calls given something from outside"] += number in runs.outside
        tally.counts["calls called fixed"] += verdict == PROOF
        tally.hold(READ, verdict is not None or number not in runs.made, seed, "%s: not seen" % at)
        if verdict is not None:
            at = "%s: called %s" % (at, verdict[0])
            tally.hold(FIXED, verdict[0] != "fixed" or number not in runs.outside, seed, at)
            tally.hold(CHECKED, verdict[0] not in ("sanitised", "bound") or number not in runs.as_code, seed, at)
            tally.hold(REACHED, verdict[0] != "unreached" or number not in runs.made or runs.changed, seed, at)
    if more:
        check_scan(program, runs, tally, folder)
        check_orders(program, runs, said, tally)
        check_work(program, result, said, tally)
        check_sources(program, runs, tally)


def check_scan(program, runs, tally, folder):
    seed = program.seed
    outside = set((RULES[kind], line) for line, _column, kind, number in program.calls if number in runs.outside)
    without = scan(program.text, folder, reading=False)
    listed = scan(program.text, folder)
    fewer = scan(program.text, folder, set_aside_fixed_text=True)
    rated = [dict((place(f), (f.severity, f.confidence, f.title)) for f in got.findings) for got in (without, listed)]
    tally.hold(LISTED, rated[0] == rated[1] and "flow_fixed" not in listed.set_aside, seed)
    marked = set(place(f) for f in listed.findings if jh_flowwire.FIXED_NOTE in f.message)
    tally.counts["findings of the patterns"] += len(rated[0])
    tally.counts["findings said to hold fixed text"] += len(marked)
    for rule, line, column in marked:
        tally.hold(MARKED, (rule, line) not in outside, seed, "%s at line %d, column %d" % (rule, line, column))
    gone = set(rated[1]) - set(place(f) for f in fewer.findings)
    tally.hold(SET_ASIDE, gone == marked and dict(collections.Counter(at[0] for at in gone)) ==
               (fewer.set_aside.get("flow_fixed") or {}), seed, "%d said to, %d gone" % (len(marked), len(gone)))


def check_orders(program, runs, said, tally):
    if program.star:                                        # (what is above such an import and what is below matters)
        return
    r, tops = random.Random(program.seed), range(len(program.tops))
    for _ in range(2):
        order = r.sample(tops, len(tops))
        order.sort(key=lambda i: program.tops[i][0] != "class Box(object):")        # (a class comes after its bases)
        text, calls = program.render(order)
        now = jh_flow.analyse_python(text, "app.py")
        tally.counts["other orders read"] += 1
        mine = proved(verdicts(now, calls))
        tally.hold(ORDER, now.analysed and not mine & runs.outside, program.seed)
        # (what is proved may differ, rarely: the reading keeps what it did not know yet when it first met something)
        tally.counts[OTHER_PROOFS] += mine != proved(said)


def check_work(program, result, said, tally):
    full, last = proved(said), set()
    for share in (0.1, 0.4, 0.7, 1.0, 2.0, 8.0):
        try:
            got = jh_flowcore.analyse(jh_pylower.lower(program.text, "app.py"), program.text,
                                      max(1, int(result.work * share)))
        except jh_flowcore._Limit:
            tally.counts["readings refused for the work"] += 1
            now = set()
        else:
            tally.counts["readings given a share of the work"] += 1
            now = proved(verdicts(got, program.calls))
            tally.hold(WORK, got.settled or not now, program.seed, "not finished at %d%%" % (share * 100))
        tally.hold(WORK, last <= now <= full, program.seed, "at %d%% of the work" % (share * 100))
        last = now


def check_sources(program, runs, tally):
    tables = dict((n, getattr(jh_flow, n)) for n in jh_flowcore.TABLE_DEFAULTS if hasattr(jh_flow, n))
    jh_flowcore.register("python", dict(tables, SOURCE_ATTRS={}))
    try:
        now = jh_flow.analyse_python(program.text, "app.py")
    finally:
        jh_flowcore.register("python", tables)
    mine = proved(verdicts(now, program.calls))
    tally.counts["calls called fixed with no table of sources"] += len(mine)
    tally.hold(SOURCES, now.analysed and not mine & runs.outside, program.seed)


def run(first, programs, more=1):
    """The tally of the programs from one seed on; every `more`-th of them is held against all the claims."""
    tally = Tally()
    with tempfile.TemporaryDirectory(prefix="jh-programs-") as folder:
        for seed in range(first, first + programs):
            check(seed, tally, folder, seed % more == 0)
    return tally


def show(seed):
    program = Program(seed)
    runs = Runs(program)
    said = verdicts(jh_flow.analyse_python(program.text, "app.py"), program.calls)
    for i, line in enumerate(program.text.split("\n")[:-1], 1):
        print("%4d  %s" % (i, line))
    for line, column, _kind, number in program.calls:
        print("line %d, column %d: called %s (%s); in the runs %s" % ((line, column) + said.get(number, ("nothing", "-")) + (
            "it is given something from outside" if number in runs.outside else
            "it is given only what the program holds" if number in runs.made else "it is never made",)))


def value(argv, name, default):
    return argv[argv.index(name) + 1] if name in argv else default


def main(argv):
    if "--show" in argv:
        show(int(value(argv, "--show", None)))
        return 0
    programs, jobs = int(value(argv, "--programs", "2000")), int(value(argv, "--jobs", "1"))
    first = int(value(argv, "--commit", "0")[:8], 16) if "--commit" in argv else int(value(argv, "--seed", "1"))
    more = int(value(argv, "--more", "5"))
    if jobs > 1:
        import concurrent.futures
        each = -(-programs // jobs)
        with concurrent.futures.ProcessPoolExecutor(jobs) as pool:
            parts = [pool.submit(run, first + i * each, min(each, programs - i * each), more) for i in range(jobs)
                     if programs > i * each]
            tally = Tally()
            for part in parts:
                tally.add(part.result())
    else:
        tally = run(first, programs, more)
    print("Seeds %d to %d." % (first, first + programs - 1))
    for name, n in tally.counts.items():
        print("%9d  %s" % (n, name))
    for claim in CLAIMS:
        times, seed, what = tally.wrong.get(claim, (0, 0, ""))
        print("%s  %s%s" % ("CONTRADICTED" if times else "held        ", claim, "" if not times else
                            ": %d times, first by the program of seed %d%s. To see it: python tests/flow_programs.py "
                            "--show %d" % (times, seed, " (%s)" % what if what else "", seed)))
    return 1 if tally.wrong else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
