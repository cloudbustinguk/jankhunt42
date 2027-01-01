"""The programs that the readers of Python, JavaScript, PHP and Ruby work out, against what the languages themselves said of them.

tests/program_answers.txt has one program a line, made at random from harmless words: the language, the program, and what each call of T(...) in it was given,
as Python 3.14, Node 22, PHP 8.4 and Ruby 3.3 said. A program can end in an error; what came before that is there. Nothing is run here but the readers: they
only work out what a value is. null: the readers do not know this one (and may learn it); what they do say must be right."""
import ast
import collections
import json
import unittest
from pathlib import Path

import _util  # noqa: F401  (puts the scripts on the path)
import jh_jsparse
import jh_pyparse
import jh_rubytext
import jh_run
import jh_runphp
import jh_runpy
import jh_runruby
import jh_wordparse

ANSWERS = Path(__file__).resolve().parent / "program_answers.txt"
UNKNOWN = "?"


def number(value):
    return "f" + ("NAN" if value != value else "INF" if value == float("inf") else "-INF" if value == -float("inf") else "%.12e" % (value or 0.0))


class Traced:
    """What T(...) is given, in the first run"""

    def begin(self):
        super().begin()
        self.trace = []
        self.traces = [*getattr(self, "traces", ()), self.trace]

    def from_outside(self, one):
        pass


class Python(Traced, jh_runpy.PyRun):
    def begin(self):
        super().begin()
        self.top.names["T"] = jh_runpy.Does(self.told)
        self.top.names["__name__"] = "__main__"

    def told(self, args, named):
        self.trace.append([self.show(one) for one in args])
        return args[0] if args else None

    def show(self, v, deep=0):
        rp, kind = jh_runpy, type(v)

        def each(row):
            return ", ".join(self.show(one, deep + 1) for one in row)
        if deep > 6 or kind is rp.Thing:
            return UNKNOWN
        if kind is rp.Obj:
            return self.show(v.data, deep) if v.data is not rp.LACKS and v.cls.kind in ("dict", "NamedTuple") else "~"
        if kind in rp._SCALARS or kind in (range, slice):
            return repr(v)
        if kind is list:
            return "[" + each(v) + "]"
        if kind is tuple:
            return "(" + each(v) + "," * (len(v) == 1) + ")"
        if kind is collections.deque:
            return "deque(" + self.show(list(v)) + ")"
        if kind in rp._TABLES:
            return "{" + ", ".join(self.show(a, deep + 1) + ": " + self.show(b, deep + 1) for a, b in v.items()) + "}"
        if kind is rp.View:
            return self.show(v.row(), deep)
        if kind is rp.Bag:
            return "set(" + ", ".join(sorted(self.show(one, deep + 1) for one in v.items)) + ")"
        if kind is rp.Class or kind is rp.Known and (v.name in rp._TYPES or v.name in rp._ERRORS or v.name in ("object", "set", "frozenset", "type", "NoneType")):
            return "class " + v.name.rpartition(".")[2]
        return "~"


class JavaScript(Traced, jh_run.Script):
    def of_language(self, name, this, args):
        if name != "T":
            return super().of_language(name, this, args)
        self.trace.append([self.show(one).encode("utf-16-le", "surrogatepass").decode("utf-16-le", "surrogatepass") for one in args])
        return args[0] if args else jh_run.UNDEF

    def show(self, x, deep=0):
        rj, kind = jh_run, type(x)
        if x is None or x is rj.UNDEF or kind is bool:
            return "null" if x is None else "undefined" if x is rj.UNDEF else str(x).lower()
        if kind in (int, float):
            return str(x) if kind is int else "-0" if not x and rj.math.copysign(1, x) < 0 else rj.in_figures(x)
        if kind is str:
            return self.in_json(x)
        if kind is not rj.Thing and (rj.is_function(x) or kind in (rj.Sym, rj.Promise)):
            return "function" if rj.is_function(x) else "symbol" if kind is rj.Sym else "Promise"
        if kind is rj.List and deep < 6:
            return "[" + ",".join("hole" if one is rj.HOLE else self.show(one, deep + 1) for one in x.items) + "]"
        if kind is rj.Typed:
            return "Uint8Array" if x.name == "Buffer" else x.name
        if kind is rj.Rx:
            return x.raw
        if kind is rj.Obj and x.kind == "error":
            return "Error"
        if kind is rj.Obj and x.kind in ("map", "set") and deep < 6:
            rows = [self.show(k, deep + 1) + ("=>" + self.show(v, deep + 1)) * (x.kind == "map") for k, v in x.data.values()]
            return x.kind.title() + "[" + ",".join(rows) + "]"
        if kind is rj.Obj and x.kind not in ("weak", "iterator", "proxy", "decoder", "encoder") and deep < 6:
            return "{" + ",".join(self.in_json(k) + ":" + self.show(self.get(x, k), deep + 1) for k in self.names_in(x)) + "}"
        return UNKNOWN


class Php(Traced, jh_runphp.PhpRun):
    def library(self, name, args, named):
        if name != "t":
            return super().library(name, args, named)
        self.trace.append([self.show(one) for one in args])
        return self.plain(args[0]) if args else None

    def is_open(self, bind, f):
        return False                                                # (a name that has no value is null here, as in PHP)

    def show(self, v, deep=0):
        kind = type(v)
        if kind is jh_runphp.Cell:
            return self.show(v.value, deep)
        if deep > 5 or kind is jh_runphp.Thing or kind is jh_runphp.Arr and v.loose:
            return UNKNOWN
        if v is None or kind is bool:
            return "null" if v is None else str(v).lower()
        if kind in (int, float):
            return str(v) if kind is int else number(v)
        if kind is str:
            return "'" + v + "'"
        if kind is jh_runphp.Arr:
            return "[" + ", ".join(self.show(a) + "=>" + self.show(b, deep + 1) for a, b in v.items.items()) + "]"
        return "~"


class Ruby(Traced, jh_runruby.RubyRun):
    def call_by_name(self, name, args, named, block, f, bare=False):
        if name != "T":
            return super().call_by_name(name, args, named, block, f, bare)
        given = [*args, *([named] if named is not None and named.items else [])]
        self.trace.append([self.show(one) for one in given])
        return given[0] if given else None

    def show(self, v, deep=0):
        rr, kind = jh_runruby, type(v)

        def each(row):
            return ", ".join(self.show(one, deep + 1) for one in row)
        if deep > 5 or kind is rr.Thing or kind is rr.Str and v.text is None or kind in (rr.Row, rr.Table) and v.loose:
            return UNKNOWN
        if v is None or kind is bool:
            return "nil" if v is None else str(v).lower()
        if kind in (int, float):
            return str(v) if kind is int else number(v)
        if kind is rr.Sym:
            return ":'" + str(v) + "'"
        if kind is rr.Str:
            raw = b"".join(bytes([ord(c) - jh_rubytext._BINARY]) if ord(c) >= jh_rubytext._BINARY else c.encode("utf-8", "surrogateescape") for c in v.text)
            return "'" + raw.decode("utf-8") + "'" if raw.decode("utf-8", "replace").encode("utf-8") == raw else "b" + raw.hex()
        if kind is rr.Row:
            return "[" + each(v.items) + "]"
        if kind is rr.Table:
            return "{" + ", ".join(self.show(a, deep + 1) + "=>" + self.show(b, deep + 1) for a, b in v.items.values()) + "}"
        if kind is rr.Reach:
            return "(" + self.show(v.begin, deep + 1) + ("..." if v.open else "..") + self.show(v.end, deep + 1) + ")"
        if kind is rr.Bag:
            return "set[" + each(v.items.values()) + "]"
        if kind is rr.Class or kind is rr.Known and (v.name in rr._CLASSES or v.name in rr._MODULES):
            return "class " + (v.name or "")
        if kind is rr.Obj and type(v.data) in (rr.Str, rr.Row, rr.Table, rr.Bag) and "Exception" not in rr.above(v.cls.base):
            return self.show(v.data, deep)
        return "~"


def worked_out(lang, text, own_parser=False):
    """What T is given in the first run, and whether nothing of our own went wrong"""
    if lang == "python":
        try:
            tree = jh_pyparse.parse(text)[0] if own_parser else ast.parse(text)
        except SyntaxError:                                         # (match, for a Python before 3.10)
            tree = jh_pyparse.parse(text)[0]
        run = Python(tree, ["eval", "exec", "os.system"])
    elif lang == "js":
        tree = jh_jsparse.parse(text)
        run = JavaScript(tree, jh_jsparse.scopes(tree), text, ["T", "eval", "Function"])
    elif lang == "php":
        run = Php(*jh_wordparse.parse(text.encode("utf-8").decode("latin-1"), "php", False, True), ["unserialize"])
    else:
        run = Ruby(*jh_wordparse.parse(text, "ruby", False, True), ["eval"])
    run.work_out()
    return run.traces[0], not run.faulty


class Answers(unittest.TestCase):
    def test_every_program(self):
        asked = collections.Counter()
        for line in ANSWERS.read_text(encoding="utf-8").splitlines():
            lang, text, told = json.loads(line)
            with self.subTest(lang=lang, text=text):
                said, whole = worked_out(lang, text)
                self.assertTrue(whole)
                self.assertEqual([[None if want is None else one for one, want in zip(row, wanted)] if len(row) == len(wanted) else row
                                  for row, wanted in zip(said, told)], told)
                if lang == "python":                                # (and as the parser for files that the running Python cannot read has it)
                    self.assertEqual(worked_out(lang, text, True), (said, True))
            asked[lang] += 1
        self.assertEqual(sorted(asked), ["js", "php", "python", "ruby"])
        self.assertGreater(min(asked.values()), 100)


if __name__ == "__main__":
    unittest.main()
