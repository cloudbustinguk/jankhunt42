"""What a Python file does with the values it holds itself: jh_run, for Python. Loops with a counter, lists filled by place, tables copied name
by name, classes and generators are worked out in their order, as far as everything about them is known.

Nothing of the file is run. The tree of the parser is gone through with own functions; no road leads from here to a file, a process or the
network. What is asked of Python's own functions are texts, numbers and lists of them, by a fixed list of names, with a bound on what they can
make. What comes from elsewhere is a Thing, of which nothing is known but what the file itself puts into it."""
from __future__ import annotations

import ast
import bisect
import builtins
import copy
import functools
import heapq
import io
import itertools
import json
import math
import operator
import posixpath
import random
import re
import string
import struct
import types
from collections import ChainMap, Counter, OrderedDict, defaultdict, deque
from typing import Any, Callable, Dict, Iterable, Iterator, List as Rows, Optional, Sequence, Set, Tuple

import jh_pytext
from jh_run import MANY_ITEMS, MOST_ASKED, MOST_ITEMS, MOST_TEXT, Known, Run, Stop, Thing, Thrown

_COMPREHENSIONS = (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)
_DEFINITIONS = (ast.FunctionDef, ast.AsyncFunctionDef)
_SCALARS = frozenset((str, bytes, bytearray, int, float, bool, complex, type(None), type(...)))
_KEYS = _SCALARS - {bytearray}
_ROWS = frozenset((list, tuple, deque))
_NUMBERS = frozenset((int, float, bool))
_BUILTINS = frozenset(name for name in dir(builtins) if name[0] != "_") | {"__import__", "__build_class__", "unicode", "unichr", "raw_input", "xrange", "execfile", "reduce",
                                                                          "basestring", "long"}
_ERRORS = {name: one for name, one in vars(builtins).items() if isinstance(one, type) and issubclass(one, BaseException)}
_TYPES: Dict[str, Any] = {"str": str, "bytes": bytes, "bytearray": bytearray, "int": int, "float": float, "bool": bool, "list": list, "tuple": tuple, "dict": dict,
                          "complex": complex, "range": range, "slice": slice, "collections.deque": deque}
_IN_SCOPE = frozenset(("globals", "locals", "vars", "dir", "super"))
_NOTHING = frozenset(("print", "help", "breakpoint", "gc.collect", "sys.stdout.flush", "warnings.warn", "warnings.filterwarnings", "warnings.simplefilter", "atexit.register", "time.sleep"))
BREAK, CONTINUE = ("break", None), ("continue", None)


class _Nothing:
    __slots__ = ()


LACKS = _Nothing()                                                  # there is no such name


class _NotKnown(Exception):
    """What is gone through ends in something that is not known"""


class Args(list):                                                   # type: ignore[type-arg]
    """What a function is given. loose: and more, of which nothing is known"""
    loose = False


class Scope:
    """The names of the module, of a class, of one call of a function, or of a comprehension"""
    __slots__ = ("names", "up", "local", "shared", "of_class", "inner", "fn", "first", "module", "owner")

    def __init__(self, up: Optional["Scope"], module: Optional["Scope"], names: Optional[Dict[str, Any]] = None) -> None:
        self.names: Dict[str, Any] = {} if names is None else names
        self.up, self.module = up, self if module is None else module
        self.local: Iterable[str] = ()
        self.shared: Dict[str, str] = {}
        self.of_class = self.inner = False
        self.fn: Any = None
        self.first: Any = None
        self.owner: Any = None


class Fn:
    """A function of the file, where it was made"""
    __slots__ = ("node", "scope", "defaults", "named", "name", "owner", "fields")

    def __init__(self, node: Any, scope: Scope, name: str) -> None:
        self.node, self.scope, self.name = node, scope, name
        self.defaults: Rows[Any] = []
        self.named: Dict[str, Any] = {}
        self.owner: Any = None
        self.fields: Dict[str, Any] = {}


class Class:
    """A class of the file, or a kind of error that Python has"""
    __slots__ = ("name", "bases", "fields", "mro", "node", "kind", "meta", "loose", "one", "rows", "asks", "frozen", "below", "values")

    def __init__(self, name: str, bases: Rows[Any], fields: Dict[str, Any], node: Any = None) -> None:
        self.name, self.bases, self.fields, self.node = name, bases, fields, node
        self.kind = next((one.kind for one in bases if type(one) is Class and one.kind), "")
        self.meta: Any = next((one.meta for one in bases if type(one) is Class and one.meta is not None), None)
        self.loose = any(type(one) is Class and one.loose or type(one) is Thing for one in bases)
        self.one: Any = None                                        # the last object of it
        self.rows: Optional[Rows[Tuple[str, Any]]] = None           # @dataclass, NamedTuple: what it is given, in this order
        self.asks: Optional[Rows[Tuple[str, Any, str]]] = None      # @dataclass: and how: "named", "handed on" (InitVar), "not" (init=False)
        self.frozen: bool = any(type(one) is Class and one.frozen for one in bases)       # @dataclass(frozen=True)
        self.below: Rows[Class] = []
        self.values: Dict[str, Any] = {}                            # Enum: its members
        above = [one for one in bases if type(one) is Class]
        self.mro: Rows[Class] = [self, *(above[0].mro if len(above) == 1 else _in_line([[*one.mro] for one in above] + [above]))]
        for one in bases:
            if type(one) is Class:
                one.below.append(self)

    def look(self, name: str) -> Any:
        for one in self.mro:
            if name in one.fields:
                return one.fields[name]
        return LACKS


def _kind_noted(noted: ast.AST) -> str:
    """The last name of what is noted beside a field: InitVar, ClassVar, KW_ONLY"""
    if type(noted) is ast.Constant and type(noted.value) is str:
        return noted.value.partition("[")[0].rpartition(".")[2].strip()
    if type(noted) is ast.Subscript:
        noted = noted.value
    return getattr(noted, "attr", getattr(noted, "id", ""))


def _in_line(rows: Rows[Rows[Class]]) -> Rows[Class]:
    """In which order the classes above are asked"""
    out: Rows[Class] = []
    rows = [row for row in rows if row]
    while rows:
        first = next((row[0] for row in rows if not any(row[0] in other[1:] for other in rows)), rows[0][0])
        out.append(first)
        rows = [left for left in ([one for one in row if one is not first] for row in rows) if left]
    return out


class Obj:
    """An object of such a class. data: the text, the list ... that it is, when the class is made of such a kind"""
    __slots__ = ("cls", "fields", "data", "loose")

    def __init__(self, cls: Class, data: Any = LACKS) -> None:
        self.cls, self.data = cls, data
        self.fields: Dict[str, Any] = {}
        self.loose = cls.loose


class Bound:
    __slots__ = ("fn", "this")

    def __init__(self, fn: Any, this: Any) -> None:
        self.fn, self.this = fn, this


class Method:
    """A method of a text, a list and so on"""
    __slots__ = ("of", "name")

    def __init__(self, of: Any, name: str) -> None:
        self.of, self.name = of, name


class Lent:
    """What `with` hands to its block. closes: and is closed behind it"""

    __slots__ = ("value", "closes")

    def __init__(self, value: Any, closes: bool) -> None:
        self.value, self.closes = value, closes


class Does:
    """A function that was made by one of the language's own"""
    __slots__ = ("do",)

    def __init__(self, do: Callable[[Any, Dict[str, Any]], Any]) -> None:
        self.do = do


class Partial:
    __slots__ = ("fn", "args", "named")

    def __init__(self, fn: Any, args: Rows[Any], named: Dict[str, Any]) -> None:
        self.fn, self.args, self.named = fn, args, named


class Dispatch:
    """functools.singledispatch(f), singledispatchmethod(f): one function for each type of what it is given first"""
    __slots__ = ("fn", "kinds", "at")

    def __init__(self, fn: Any, at: int = 0) -> None:
        self.fn, self.at = fn, at
        self.kinds: Rows[Tuple[Any, Any]] = []


class Property:
    __slots__ = ("get", "set", "once", "cut")

    def __init__(self, get: Any, set_: Any = None, once: bool = False, cut: Any = None) -> None:
        self.get, self.set, self.once, self.cut = get, set_, once, cut


class Wrap:
    """staticmethod(f), classmethod(f)"""
    __slots__ = ("fn", "of_class")

    def __init__(self, fn: Any, of_class: bool) -> None:
        self.fn, self.of_class = fn, of_class


class Super:
    __slots__ = ("cls", "this")

    def __init__(self, cls: Class, this: Any) -> None:
        self.cls, self.this = cls, this


class Flow:
    """What hands out one thing after the other: iter(x), a generator, map(f, x)"""
    __slots__ = ("it", "back", "ahead")

    def __init__(self, it: Iterator[Any]) -> None:
        self.it = it
        self.back: Any = None                                       # what a generator returned
        self.ahead: Rows[Any] = []

    def __iter__(self) -> Iterator[Any]:
        return self

    def __next__(self) -> Any:
        return self.send(None)

    def send(self, value: Any) -> Any:
        try:
            return self.it.send(value) if hasattr(self.it, "send") else next(self.it)
        except StopIteration as end:
            self.back = end.value
            raise StopIteration(end.value) from None
        except ValueError:                                          # it goes through itself
            raise _NotKnown from None


class Match:
    __slots__ = ("found", "text", "rx")

    def __init__(self, found: Dict[str, Any], text: Any, rx: Any) -> None:
        self.found, self.text, self.rx = found, text, rx


class Rx:
    __slots__ = ("raw", "text")

    def __init__(self, raw: str, text: Any) -> None:
        self.raw, self.text = raw, text


class Buffer:
    """io.StringIO, io.BytesIO"""
    __slots__ = ("text", "at", "shut")

    def __init__(self, text: Any) -> None:
        self.text, self.at, self.shut = text, 0, False


class Shape:
    """string.Template"""
    __slots__ = ("template",)

    def __init__(self, text: str) -> None:
        self.template = text


class Names:
    """The table of names of a module that Python has: vars(builtins)"""
    __slots__ = ("of",)

    def __init__(self, of: Known) -> None:
        self.of = of


class Space:
    """The module that this file is"""
    __slots__ = ("scope",)

    def __init__(self, scope: Scope) -> None:
        self.scope = scope


class Bag:
    """A set. In which order one of texts is gone through is not the same in each run of a program: here it is that in which it was filled"""
    __slots__ = ("items", "frozen")

    def __init__(self, items: Iterable[Any] = (), frozen: bool = False) -> None:
        self.items: Dict[Any, None] = dict.fromkeys(items)
        self.frozen = frozen

    def row(self) -> Rows[Any]:
        return list(set(self.items)) if all(type(one) is int for one in self.items) else list(self.items)


class Done:
    """What an async function gives: it was worked out when it was called"""
    __slots__ = ("value",)

    def __init__(self, value: Any) -> None:
        self.value = value


class Thread:
    __slots__ = ("fn", "args", "named")

    def __init__(self, fn: Any, args: Rows[Any], named: Dict[str, Any]) -> None:
        self.fn, self.args, self.named = fn, args, named


class Default(dict):                                                # type: ignore[type-arg]
    """defaultdict"""
    make: Any = None


class Count(dict):                                                  # type: ignore[type-arg]
    """Counter"""


class Joined(dict):                                                 # type: ignore[type-arg]
    """ChainMap: the tables in one"""


_TABLES = frozenset((dict, Default, Count, Joined))
_HOLDS = _ROWS | _TABLES | {set, frozenset, bytearray, Args}
# whose names they have in the language itself; and the names that came later than the oldest Python that this is run by
_REAL: Dict[type, Tuple[type, ...]] = {
    Buffer: (io.StringIO, io.BytesIO), Flow: (types.GeneratorType, types.CoroutineType), Match: (re.Match,), Rx: (re.Pattern,), Shape: (string.Template,), Partial: (functools.partial,),
    Property: (property,), dict: (dict, OrderedDict), Default: (defaultdict,), Count: (Counter,), Joined: (ChainMap,),
    bytes: (bytes, memoryview), bytearray: (bytearray, memoryview)}
_NEWER = frozenset("bit_count total is_integer get_identifiers is_valid mapping removeprefix removesuffix take_bytes from_number".split())


def has_name(kind: type, name: str) -> Optional[bool]:
    """Has the language this name for such a thing: True for a function, None for something else, False for nothing"""
    for one in _REAL.get(kind, (kind,)):
        if hasattr(one, name):
            return True if callable(getattr(one, name)) else None
    return True if name in _NEWER else False


_VIEWS = frozenset(way + how for way in ("", "iter", "view") for how in ("keys", "values", "items"))


class View:
    """d.keys(), d.values(), d.items(): the table as it is when one looks. In Python 2 they are lists: where only a list will do, it is one"""
    __slots__ = ("of", "how", "own")

    def __init__(self, of: Dict[Any, Any], how: str) -> None:
        self.of, self.how = of, how
        self.own: Optional[Rows[Any]] = None

    def row(self) -> Rows[Any]:
        return self.own if self.own is not None else list(getattr(self.of, self.how)())


class _Inside:
    """What a function has inside: the names that are its own, those that it shares, and where it yields"""
    __slots__ = ("local", "shared", "yields")

    def __init__(self, node: Any) -> None:
        args = node.args
        self.local: Dict[str, None] = dict.fromkeys(one.arg for one in (*args.posonlyargs, *args.args, *args.kwonlyargs, args.vararg, args.kwarg) if one is not None)
        self.shared: Dict[str, str] = {}
        self.yields: Set[ast.AST] = set()                           # everything that has a yield in it
        todo: Rows[Tuple[ast.AST, Any]] = [(one, None) for one in (node.body if isinstance(node.body, list) else [node.body])]
        while todo:
            one, around = todo.pop()
            kind = type(one)
            here = (one, around)
            if kind in _DEFINITIONS or kind is ast.ClassDef:
                self.local[one.name] = None                         # type: ignore[attr-defined]
                todo += [(inner, here) for inner in one.decorator_list]                         # type: ignore[attr-defined]
                continue
            if kind is ast.Lambda:
                continue
            if kind in _COMPREHENSIONS:
                for inner in ast.walk(one):
                    if type(inner) is ast.NamedExpr:
                        self.local[inner.target.id] = None
                continue
            if kind is ast.Name:
                if type(one.ctx) is not ast.Load:                   # type: ignore[attr-defined]
                    self.local[one.id] = None                       # type: ignore[attr-defined]
                continue
            if kind is ast.Global or kind is ast.Nonlocal:
                self.shared.update(dict.fromkeys(one.names, "global" if kind is ast.Global else "nonlocal"))        # type: ignore[attr-defined]
            elif kind is ast.Import or kind is ast.ImportFrom:
                self.local.update(dict.fromkeys(name.asname or name.name.split(".")[0] for name in one.names))      # type: ignore[attr-defined]
            elif kind is ast.ExceptHandler or kind.__name__ in ("MatchAs", "MatchStar"):
                if one.name:                                        # type: ignore[attr-defined]
                    self.local[one.name] = None                     # type: ignore[attr-defined]
            elif kind.__name__ == "MatchMapping" and one.rest:      # type: ignore[attr-defined]
                self.local[one.rest] = None                         # type: ignore[attr-defined]
            elif kind is ast.Yield or kind is ast.YieldFrom:
                at: Any = here
                while at is not None and at[0] not in self.yields:
                    self.yields.add(at[0])
                    at = at[1]
            todo += [(inner, here) for inner in ast.iter_child_nodes(one)]
        for name in self.shared:
            self.local.pop(name, None)


class PyRun(Run):
    """A Python file"""

    def __init__(self, tree: ast.Module, names: Iterable[str] = ()) -> None:
        super().__init__(tree, names)
        self.insides: Dict[ast.AST, _Inside] = {}
        self.roots = {name.split(".")[0] for name in (*self.looked_for, *_DOES, *jh_pytext._FUNCTIONS, *jh_pytext.CONSTANTS) if "." in name or name in self.looked_for}
        self.inner_modules = {name.rpartition(".")[0] for name in (*self.looked_for, *_DOES, *jh_pytext._FUNCTIONS) if name.count(".") > 1}     # (urllib.parse, os.path)
        self.do: Dict[type, Callable[[Any, Scope], Any]] = {}

    # -- the file -----------------------------------------------------------------------------------------------------------

    def begin(self) -> None:
        self.own_name = Thing()
        self.top = Scope(None, None, {"__name__": self.own_name, "__doc__": ast.get_docstring(self.tree, False), "__file__": Thing(), "__builtins__": Known("builtins")})
        self.modules: Dict[str, Any] = {}
        self.added: Dict[Tuple[str, str], Any] = {}                 # what the file puts into a module: os.x = ...
        self.errors: Dict[str, Class] = {}
        self.made: Rows[Any] = []
        self.making: Rows[Class] = []                               # the classes that a class of classes is making now
        self.entered: Set[Any] = set()
        self.active: Dict[Any, int] = {}
        self.unasked: Dict[Any, int] = {}
        self.since: Dict[Any, int] = {}
        self.guarded = 0
        self.older = Thing()                                        # is it Python 2 that runs this?
        self.handed: Dict[str, Thing] = {}
        self.dice: Optional[random.Random] = None
        self.caught: Any = None

    def go(self) -> None:
        self.block(self.tree.body, self.top, True)
        done = 0
        while done < len(self.made):                                # what nobody calls in this file is called from elsewhere
            fresh = self.made[done:]
            done = len(self.made)
            for one in fresh if self.pattern % 2 == 0 else reversed(fresh):
                if one.node not in self.entered:
                    self.share(4, 2000, lambda one=one: self.from_outside(one))

    def from_outside(self, one: Any) -> None:
        try:
            if type(one) is Class:
                if one.one is None:
                    self.entered.add(one.node)
                    self.instance(one, self.strangers(one.look("__init__"), 1), {})
                return
            args = self.strangers(one, 0)
            cls = one.owner
            if type(cls) is Class and args and type(cls.fields.get(one.name)) is not Wrap:
                if cls.one is None:
                    cls.one = Obj(cls)
                    self.share(2, 1000, lambda: self.instance(cls, self.strangers(cls.look("__init__"), 1), {}))
                args[0] = cls.one
            elif type(cls) is Class and args and cls.fields[one.name].of_class:
                args[0] = cls
            got = self.enter(one, args, {})
            if type(got) is Flow:
                for _ in itertools.islice(got, 100):
                    pass
        except (Thrown, _NotKnown, StopIteration):
            pass

    def strangers(self, fn: Any, begin: int) -> Args:
        """What is not known for each thing that this function must be given"""
        if type(fn) is not Fn:
            args = Args()
            args.loose = True
            return args
        inside = fn.node.args
        return Args(Thing() for _ in (*inside.posonlyargs, *inside.args)[begin:len(inside.posonlyargs) + len(inside.args) - len(fn.defaults)])

    # -- what is told -------------------------------------------------------------------------------------------------------

    def ev(self, node: Any, f: Any) -> Any:
        kind = type(node)
        if kind is ast.Constant:
            return node.value
        self.left -= 1
        if self.left < self.floor:
            raise Stop
        do = self.how.get(kind)                                     # type: ignore[call-overload]
        if do is None:
            do = self.how[kind] = getattr(self, "e_" + kind.__name__, self.other)       # type: ignore[index]
        value = do(node, f)
        of = type(value)
        if of is str or of is bytes:
            if len(value) > MOST_TEXT:                              # (x = repr(x) in a loop)
                return Thing()
            self.note(node, value)
        elif of is Known:
            self.paths.setdefault(node, {})[value.name] = None
        elif of is Names:
            self.paths.setdefault(node, {})[value.of.name] = None
        elif of is Obj and type(value.data) is str:
            self.note(node, value.data)
        elif of in _HOLDS or of is Obj and type(value.data) in _HOLDS:
            many = len(value if of is not Obj else value.data) >> (3 if of is bytearray else 0)
            if many > MANY_ITEMS:
                self.pay(value, many)
        return value

    def told(self, node: Any) -> Rows[str]:
        out = []
        for one in super().told(node):
            try:
                out.append(jh_pytext.held(one))
            except jh_pytext.Unknown:
                continue
        return out

    def other(self, node: Any, f: Any) -> Any:
        for one in ast.iter_child_nodes(node):
            if isinstance(one, ast.expr):
                self.ev(one, f)
        return Thing()

    def error(self, name: str, *args: Any) -> Obj:
        made = Obj(self.of_error(name))
        made.fields["args"] = args
        return made

    def of_error(self, name: str) -> Class:
        """The class of an error that Python has"""
        got = self.errors.get(name)
        if got is None:
            above = [one.__name__ for one in _ERRORS[name].__bases__ if one.__name__ in _ERRORS]
            got = self.errors[name] = Class(name, [self.of_error(one) for one in above], {})
            got.kind = "error"
        return got

    def wrong(self, name: str, *args: Any) -> Any:
        """The program would stop here; where nobody listens it can also be that something was not understood"""
        if self.guarded:
            raise Thrown(self.error(name, *args))
        return Thing()

    # -- statements ---------------------------------------------------------------------------------------------------------

    def block(self, body: Iterable[Any], f: Scope, top: bool = False) -> Any:
        """None, or what ends it: BREAK, CONTINUE, or ("return", value)"""
        for one in body:
            self.left -= 1
            if self.left < self.floor:
                raise Stop
            kind = type(one)
            do = self.do.get(kind)
            if do is None:
                do = self.do[kind] = getattr(self, "s_" + kind.__name__, self.s_other)
            try:
                got = self.one_of_many(lambda: do(one, f)) if top else do(one, f)
                if type(got) is Thing:                              # (it was not gone through to its end)
                    raise _NotKnown
            except (_NotKnown, Stop) as end:
                if type(end) is Stop:
                    self.go_on()
                got = None
                for target in getattr(one, "targets", ()):
                    self.bind(target, Thing(), f)
            except (Thrown, RecursionError):
                if not top:
                    raise
                got = None
            except Exception:                                       # (one statement that went wrong here does not take the rest with it)
                self.faulty, got = True, None
            if got is not None:
                return got
        return None

    def s_other(self, node: Any, f: Scope) -> None:
        for one in ast.iter_child_nodes(node):
            if isinstance(one, ast.expr):
                self.ev(one, f)

    def s_Expr(self, node: ast.Expr, f: Scope) -> None:
        if type(node.value) is not ast.Constant:
            self.ev(node.value, f)

    def s_Pass(self, node: ast.Pass, f: Scope) -> None:
        pass

    s_Global = s_Nonlocal = s_TypeAlias = s_Pass                    # type: ignore[assignment]

    def s_Break(self, node: ast.Break, f: Scope) -> Any:
        return BREAK

    def s_Continue(self, node: ast.Continue, f: Scope) -> Any:
        return CONTINUE

    def s_Return(self, node: ast.Return, f: Scope) -> Any:
        return "return", None if node.value is None else self.ev(node.value, f)

    def s_Assign(self, node: ast.Assign, f: Scope) -> None:
        value = self.ev(node.value, f)
        for target in node.targets:
            self.bind(target, value, f)

    def s_AnnAssign(self, node: ast.AnnAssign, f: Scope) -> None:
        if f.of_class and type(node.target) is ast.Name:
            f.names.setdefault("__annotations__", {})[node.target.id] = node.annotation, f
        if node.value is not None:
            self.bind(node.target, self.ev(node.value, f), f)

    def s_AugAssign(self, node: ast.AugAssign, f: Scope) -> None:
        target = node.target
        if type(target) is ast.Name:
            old = self.ev(ast.copy_location(ast.Name(id=target.id, ctx=ast.Load()), target) if type(target.ctx) is not ast.Load else target, f)
            value = self.grown(type(node.op), old, self.ev(node.value, f))
            self.store(target.id, value, f)
        elif type(target) is ast.Attribute:
            of, name = self.ev(target.value, f), self.mangled(target.attr, f)
            value = self.grown(type(node.op), self.attr(of, name), self.ev(node.value, f))
            self.set_attr(of, name, value)
        elif type(target) is ast.Subscript:
            of, key = self.ev(target.value, f), self.ev(target.slice, f)
            value = self.grown(type(node.op), self.item(of, key), self.ev(node.value, f))
            self.set_item(of, key, value)
        else:
            return
        if type(value) in (str, bytes):
            self.note(node, value)
            self.note(target, value)

    def grown(self, sign: type, a: Any, b: Any) -> Any:
        """a += b: a list, a table and a set are changed in place"""
        kind = type(a)
        if kind is list and sign is ast.Add:
            row = self.listed(b)
            if row is None:
                return Thing()
            self.charge(len(row) >> 4)
            if len(a) + len(row) > MOST_ITEMS:
                raise Stop
            a += row
            return a
        if kind in _TABLES and sign is ast.BitOr and type(b) in _TABLES:
            a.update(b)
            return a
        if kind is Bag and not a.frozen and type(b) is Bag:
            got = self.reckon(sign, a, b)
            if type(got) is not Bag:
                return got
            a.items = got.items
            return a
        if kind is Obj:
            name = "__i" + _SIGNS.get(sign, "") + "__"
            does = a.cls.look(name)
            if does is not LACKS:
                return self.call(Bound(does, a), Args([b]))
        return self.reckon(sign, a, b)

    def s_Delete(self, node: ast.Delete, f: Scope) -> None:
        for one in node.targets:
            if type(one) is ast.Name:
                at = self.where(one.id, f)
                at.names.pop(one.id, None)
            elif type(one) is ast.Subscript:
                of, key = self.ev(one.value, f), self.ev(one.slice, f)
                if type(of) in (list, bytearray, dict, Default, Count, Joined, deque) and type(key) is not Thing:
                    try:
                        del of[key]
                    except (LookupError, TypeError) as fault:
                        self.wrong(type(fault).__name__, *fault.args)
                elif type(of) is Obj and of.cls.look("__delitem__") is not LACKS:
                    self.call(Bound(of.cls.look("__delitem__"), of), Args([key]))
            elif type(one) is ast.Attribute:
                of, name = self.ev(one.value, f), self.mangled(one.attr, f)
                fields = getattr(of, "fields", None)
                got = of.cls.look(name) if type(of) is Obj else LACKS
                if type(of) is Obj and of.cls.look("__delattr__") is not LACKS and not self.active.get(("delattr", id(of)), 0):
                    self.active[("delattr", id(of))] = 1
                    try:
                        self.call(Bound(of.cls.look("__delattr__"), of), Args([name]))
                    finally:
                        self.active[("delattr", id(of))] = 0
                elif type(got) is Property and not got.once:
                    if got.cut is not None:
                        self.call(got.cut, Args([of]))
                elif type(got) is Obj and got.cls.look("__delete__") is not LACKS:
                    self.call(Bound(got.cls.look("__delete__"), got), Args([of]))
                elif type(fields) is dict:
                    fields.pop(name, None)
            elif type(one) in (ast.Tuple, ast.List):
                self.s_Delete(ast.Delete(targets=one.elts), f)      # type: ignore[attr-defined]

    def s_Assert(self, node: ast.Assert, f: Scope) -> None:
        self.ev(node.test, f)

    def s_If(self, node: ast.If, f: Scope) -> Any:
        return self.block(node.body if self.truth(self.ev(node.test, f)) else node.orelse, f)

    def s_While(self, node: ast.While, f: Scope) -> Any:
        return self.part(lambda: self.loops(node, f))

    def part(self, do: Callable[[], Any]) -> Any:
        """A loop gets a part of the steps that are left; what stands behind it is gone through as well"""
        got = self.share(3, 1000, do)
        return None if type(got) is Thing else got

    def loops(self, node: ast.While, f: Scope) -> Any:
        rounds = 0
        while True:
            asked = self.asked
            if not self.truth(self.ev(node.test, f)):
                return self.block(node.orelse, f)
            got = self.block(node.body, f)
            if got is not None:
                if got is BREAK:
                    return None
                if got is not CONTINUE:
                    return got
            if self.asked != asked:                                 # something unknown decides how often
                rounds += 1
                if rounds > MOST_ASKED:
                    return None

    def s_For(self, node: ast.For, f: Scope) -> Any:
        row = self.ev(node.iter, f)
        return self.part(lambda: self.goes_over(node, row, f))

    s_AsyncFor = s_For

    def rounds_of(self, row: Any) -> Iterable[Any]:
        items = self.each(row)
        return items if items is not None else [Thing()] if self.decide() else []

    def goes_over(self, node: Any, row: Any, f: Scope) -> Any:
        rounds = 0
        try:
            for one in self.rounds_of(row):
                asked = self.asked
                self.left -= 1
                self.bind(node.target, one, f)
                got = self.block(node.body, f)
                if got is not None:
                    if got is BREAK:
                        return None
                    if got is not CONTINUE:
                        return got
                if self.asked != asked:
                    rounds += 1
                    if rounds > MOST_ASKED:
                        return None
        except _NotKnown:
            pass
        return self.block(node.orelse, f)

    def s_With(self, node: ast.With, f: Scope) -> Any:
        ways = []
        for one in node.items:
            way = self.ev(one.context_expr, f)
            got = self.goes_in(way)
            ways.append(way)
            if one.optional_vars is not None:
                self.bind(one.optional_vars, got, f)
        listens = any(type(one) is not Thing for one in ways)
        self.guarded += listens
        try:
            out = self.block(node.body, f)
        except Thrown as thrown:
            self.guarded -= listens
            listens = False
            still: Optional[Thrown] = thrown
            for one in reversed(ways):                              # (what one of them holds back the next one does not see)
                still = None if self.goes_out(one, still) else still
            if still is not None:
                raise
            return None
        finally:
            self.guarded -= listens
        for one in reversed(ways):
            self.goes_out(one, None)
        return out

    s_AsyncWith = s_With                                            # type: ignore[assignment]

    def goes_in(self, way: Any) -> Any:
        if type(way) is Obj:
            for name in ("__enter__", "__aenter__"):
                does = way.cls.look(name)
                if does is not LACKS:
                    return self.plainly(self.call(Bound(does, way), Args()))
            return Thing()
        if type(way) is Flow:                                       # @contextmanager
            return next(way, Thing())
        return way.value if type(way) is Lent else way if type(way) is Buffer else Thing()

    def goes_out(self, way: Any, thrown: Optional[Thrown]) -> bool:
        if type(way) is Obj:
            for name in ("__exit__", "__aexit__"):
                does = way.cls.look(name)
                if does is not LACKS:
                    value = None if thrown is None else thrown.value
                    given = Args([None, None, None] if value is None else [value.cls if type(value) is Obj else Thing(), value, Thing()])
                    return self.truth(self.plainly(self.call(Bound(does, way), given))) and thrown is not None
        elif type(way) is Flow:
            if thrown is not None and hasattr(way.it, "throw"):
                try:
                    way.it.throw(thrown)
                except StopIteration:
                    return True
                return True
            next(way, None)
        elif type(way) is Lent and way.closes:
            self.call(self.attr(way.value, "close"), Args())
        elif type(way) is Does and thrown is not None:              # contextlib.suppress(...)
            return bool(way.do([thrown.value], {}))
        return False

    def s_Try(self, node: ast.Try, f: Scope) -> Any:
        out, thrown = None, None
        self.guarded += 1
        try:
            try:
                out = self.block(node.body, f)
            except Thrown as fault:
                thrown = fault
            finally:
                self.guarded -= 1
            if thrown is not None:
                out = self.handled(node, thrown, f)
            else:
                if out is None:
                    out = self.block(node.orelse, f)
                self.unneeded = self.unneeded or not self.pattern
                if self.pattern % 2:                                # (what came from elsewhere could have failed)
                    for one in node.handlers:
                        self.quietly(one, f)
        finally:
            if node.finalbody:
                last = self.block(node.finalbody, f)
                if last is not None:
                    out = last
                    if thrown is not None:
                        thrown = None
        return out

    s_TryStar = s_Try                                               # type: ignore[assignment]

    def quietly(self, handler: ast.ExceptHandler, f: Scope) -> None:
        names = self.where(handler.name, f).names if handler.name else {}
        had = names.get(handler.name, LACKS)                        # type: ignore[arg-type]
        try:
            if handler.name:
                self.store(handler.name, Thing(), f)
            self.share(4, 500, lambda: self.block(handler.body, f))
        except Thrown:
            pass
        finally:
            self.forget(handler, f)
            if had is not LACKS:                                    # (when nothing was thrown it is what it was)
                names[handler.name] = had                           # type: ignore[index]

    def forget(self, handler: ast.ExceptHandler, f: Scope) -> None:
        """except E as e: behind it there is no e any more"""
        if handler.name:
            self.where(handler.name, f).names.pop(handler.name, None)

    def handler_for(self, node: ast.Try, thrown: Thrown, f: Scope) -> Optional[ast.ExceptHandler]:
        return next((one for one in node.handlers if one.type is None or self.caught_by(thrown.value, self.ev(one.type, f))), None)

    def handled(self, node: ast.Try, thrown: Thrown, f: Scope) -> Any:
        one = self.handler_for(node, thrown, f)
        if one is None:
            raise thrown
        before, self.caught = self.caught, thrown.value
        try:
            if one.name:
                self.store(one.name, thrown.value, f)
            return self.block(one.body, f)
        finally:
            self.caught = before
            self.forget(one, f)

    def caught_by(self, value: Any, kind: Any) -> bool:
        if type(kind) is tuple:
            return any(self.caught_by(value, one) for one in kind)
        if type(value) is not Obj or type(kind) is Thing:
            return self.decide()
        if type(kind) is Known:
            return kind.name in _ERRORS and self.of_error(kind.name) in value.cls.mro
        return type(kind) is Class and kind in value.cls.mro

    def s_Raise(self, node: ast.Raise, f: Scope) -> None:
        value = self.ev(node.exc, f) if node.exc is not None else self.caught
        if type(value) in (Class, Known):
            value = self.call(value, Args())
        if type(value) is Obj:
            if self.caught is not value and type(self.caught) in (Obj, type(None)):
                value.fields.setdefault("__context__", self.caught)
            if node.cause is not None:
                cause = self.ev(node.cause, f)
                value.fields["__cause__"], value.fields["__suppress_context__"] = self.call(cause, Args()) if type(cause) in (Class, Known) else cause, True
        if self.guarded or f.fn is not None:
            raise Thrown(value if type(value) is Obj else Thing())

    def s_FunctionDef(self, node: Any, f: Scope) -> None:
        fn = self.function(node, f, node.name)
        self.store(node.name, self.decorated(node, fn, f), f)

    s_AsyncFunctionDef = s_FunctionDef

    def decorated(self, node: Any, made: Any, f: Scope) -> Any:
        for one in [self.ev(one, f) for one in node.decorator_list][::-1]:
            got = self.call(one, Args([made]))
            if type(got) is not Thing:                              # (what is not known mostly hands the function on)
                made = got
        return made

    def function(self, node: Any, f: Scope, name: str) -> Fn:
        fn = Fn(node, f, name)
        fn.defaults = [self.ev(one, f) for one in node.args.defaults]
        fn.named = {one.arg: self.ev(value, f) for one, value in zip(node.args.kwonlyargs, node.args.kw_defaults) if value is not None}
        fn.owner = f.owner if f.of_class else None
        self.made.append(fn)
        return fn

    def s_ClassDef(self, node: ast.ClassDef, f: Scope) -> None:
        bases = [self.ev(one, f) for one in node.bases if type(one) is not ast.Starred]
        named = {one.arg: self.ev(one.value, f) for one in node.keywords if one.arg is not None}
        meta = named.pop("metaclass", None)
        cls = Class(node.name, [], {}, node)
        inner = Scope(f.up if f.of_class else f, f.module, cls.fields)
        inner.of_class, inner.owner = True, cls
        meta = next((one.meta for one in bases if type(one) is Class and one.meta is not None), None) if meta is None else meta
        cls.fields["__qualname__"], cls.fields["__module__"] = node.name, self.own_name
        if ast.get_docstring(node, False) is not None:
            cls.fields["__doc__"] = ast.get_docstring(node, False)
        self.block(node.body, inner)
        cls.fields.setdefault("__doc__", None)
        made = self.class_of(node.name, bases, cls.fields, node, cls, named, meta)
        self.store(node.name, self.decorated(node, made, f), f)

    def class_of(self, name: str, bases: Sequence[Any], fields: Dict[str, Any], node: Any, cls: Optional[Class] = None, named: Optional[Dict[str, Any]] = None, meta: Any = None) -> Any:
        """class name(*bases): ...; type(name, bases, fields)"""
        kinds, above = "", []
        for one in bases:
            if type(one) is Known:
                last = one.name.rpartition(".")[2]
                if one.name in _ERRORS:
                    above.append(self.of_error(one.name))
                elif one.name in _TYPES or last in ("Enum", "IntEnum", "StrEnum", "Flag", "IntFlag", "NamedTuple", "type", "Thread", "Template"):
                    kinds = kinds if kinds in ("str", "int") else "enum" if last in ("Enum", "Flag") else "enum int" if last[:3] == "Int" else "enum str" if last == "StrEnum" else last
                    if kinds in ("str", "int") and last in ("Enum",):
                        kinds = "enum " + kinds
                elif last not in ("object", "ABC", "Generic", "Protocol"):
                    above.append(Thing())
            elif type(one) in (Class, Thing):
                above.append(one)
                self.charge(len(one.mro) // 8 if type(one) is Class else 0)
        made = Class(name, above, fields, node)
        made.kind = kinds or made.kind
        if cls is not None:                                         # (its functions know it already)
            made.fields = cls.fields
            for slot in Class.__slots__:
                if slot != "below":
                    setattr(cls, slot, getattr(made, slot))
            cls.mro[0] = cls
            for one in above:
                if type(one) is Class:
                    one.below[-1] = cls
            made = cls
        made.meta = meta if type(meta) is Class else made.meta
        self.made.append(made)
        if made.kind[:4] == "enum":
            self.members(made)
        elif made.kind == "NamedTuple":
            made.rows = next((one.rows for one in above if type(one) is Class and one.kind == "NamedTuple"), None) or \
                [(one, fields.get(one, LACKS)) for one in fields.get("__annotations__", ())]        # (class P(namedtuple("P", "a b")): its fields are those)
        for key, value in list(fields.items()):
            if type(value) is Obj and value.cls.look("__set_name__") is not LACKS:
                self.call(Bound(value.cls.look("__set_name__"), value), Args([made, key]))
        for one in made.mro[1:]:
            does = one.fields.get("__init_subclass__", LACKS)
            if does is not LACKS:
                self.call(does.fn if type(does) is Wrap else does, Args([made]), dict(named or {}))
                break
        if type(made.meta) is Class:
            for way in ("__new__", "__init__"):
                does = made.meta.look(way)
                if does is not LACKS:
                    self.making.append(made)
                    try:
                        got = self.call(does.fn if type(does) is Wrap else does, Args([made.meta if way == "__new__" else made, name, tuple(bases), fields]), dict(named or {}))
                    finally:
                        self.making.pop()
                    if type(got) is Class and got is not made:
                        got.meta = made.meta
                        made = got
        return made

    def class_with(self, args: Any) -> Class:
        """What the __new__ of a class of classes hands on: super().__new__(meta, name, bases, dict(fields, more="x"))"""
        made: Class = self.making[-1]
        if type(args[1]) is str:
            made.name = args[1]
        if args[3] is not made.fields:
            fields = {key: value for key, value in args[3].items() if type(key) is str}
            made.fields.clear()
            made.fields.update(fields)
        return made

    def members(self, cls: Class) -> None:
        """class Color(Enum): RED = "x\""""
        last: Any = 0
        for name, value in list(cls.fields.items()):
            if name[:1] == "_" or type(value) in (Fn, Wrap, Property, Class, Does):
                continue
            if type(value) is Known and value.name == "enum.auto":
                value = name.lower() if cls.kind == "enum str" else last + 1 if type(last) is int else Thing()
            same = next((one for one in cls.values.values() if self.equal(one.fields["value"], value)), None)
            if same is None:
                same = Obj(cls, value if cls.kind in ("enum str", "enum int") else LACKS)
                if cls.look("__init__") is not LACKS:
                    same.fields["value"] = value
                    self.call(Bound(cls.look("__init__"), same), Args(value if type(value) is tuple else [value]))
                same.fields.update(name=name, value=value, _name_=name, _value_=value)
            last = value
            cls.values[name] = cls.fields[name] = same

    def s_Import(self, node: ast.Import, f: Scope) -> None:
        for one in node.names:
            self.store(one.asname or one.name.split(".")[0], self.module(one.name if one.asname else one.name.split(".")[0]), f)

    def s_ImportFrom(self, node: ast.ImportFrom, f: Scope) -> None:
        module = self.module(node.module or "") if not node.level else Thing()
        for one in node.names:
            if one.name == "*":
                if type(module) is Known:
                    for name in self.names_of(module):
                        self.store(name, self.attr(module, name), f)
                continue
            got = self.find(module, one.name)
            self.store(one.asname or one.name, Thing() if got is LACKS else got, f)

    def names_of(self, module: Known) -> Rows[str]:
        """The names in a module that are looked for"""
        begin = "" if module.name == "builtins" else module.name + "."
        return sorted({name[len(begin):] for name in (*self.looked_for, *_DOES) if name.startswith(begin) and "." not in name[len(begin):]})

    def module(self, name: str) -> Any:
        if name in ("builtins", "__builtin__", "__builtins__"):
            return Known("builtins")
        if name in ("__main__",):
            return Space(self.top)
        if name.split(".")[0] in self.roots:
            return Known(_SAME.get(name, name))
        return self.modules.setdefault(name, Thing())

    def s_Match(self, node: Any, f: Scope) -> Any:
        value = self.ev(node.subject, f)
        for case in node.cases:
            if self.fits(case.pattern, value, f) and (case.guard is None or self.truth(self.ev(case.guard, f))):
                return self.block(case.body, f)
        return None

    def fits(self, one: Any, value: Any, f: Scope) -> bool:
        kind = type(one).__name__
        if kind == "MatchAs":
            if one.pattern is not None and not self.fits(one.pattern, value, f):
                return False
            if one.name:
                self.store(one.name, value, f)
            return True
        if kind == "MatchOr":
            return any(self.fits(inner, value, f) for inner in one.patterns)
        if type(value) is Thing:
            for inner in ast.walk(one):
                name = getattr(inner, "name", None) if type(inner).__name__ in ("MatchAs", "MatchStar") else None
                if name:
                    self.store(name, Thing(), f)
            return self.decide()
        if kind == "MatchValue":
            return self.equal(self.ev(one.value, f), value)
        if kind == "MatchSingleton":
            return one.value is value
        if kind == "MatchSequence":
            if type(value) not in _ROWS:
                return False
            row = list(value)
            star = next((i for i, inner in enumerate(one.patterns) if type(inner).__name__ == "MatchStar"), None)
            if star is None:
                return len(row) == len(one.patterns) and all(self.fits(inner, got, f) for inner, got in zip(one.patterns, row))
            behind = len(one.patterns) - star - 1
            if len(row) < star + behind:
                return False
            if one.patterns[star].name:
                self.store(one.patterns[star].name, row[star:len(row) - behind], f)
            return all(self.fits(inner, got, f) for inner, got in zip(one.patterns[:star] + one.patterns[star + 1:], row[:star] + row[len(row) - behind:]))
        if kind == "MatchMapping":
            if type(value) not in _TABLES:
                return False
            keys = [self.ev(key, f) for key in one.keys]
            if any(key not in value for key in keys) or not all(self.fits(inner, value[key], f) for key, inner in zip(keys, one.patterns)):
                return False
            if one.rest:
                self.store(one.rest, {key: got for key, got in value.items() if key not in keys}, f)
            return True
        if kind == "MatchClass":
            cls = self.ev(one.cls, f)
            if not self.is_a(value, cls):
                return False
            names = self.listed(self.attr(cls, "__match_args__")) if type(cls) is Class and cls.look("__match_args__") is not LACKS else \
                [name for name, _ in cls.rows or ()] if type(cls) is Class else []
            if type(cls) is not Class and len(one.patterns) == 1:
                return self.fits(one.patterns[0], value, f)
            pairs = [*zip(names or (), one.patterns), *zip(one.kwd_attrs, one.kwd_patterns)]
            return all(self.find(value, name) is not LACKS and self.fits(inner, self.find(value, name), f) for name, inner in pairs)
        return self.decide()

    # -- names --------------------------------------------------------------------------------------------------------------

    def where(self, name: str, f: Scope) -> Scope:
        """The scope that a name is written to"""
        while f.inner:
            f = f.up                                                # type: ignore[assignment]
        how = f.shared.get(name)
        if how == "global":
            return f.module                                         # type: ignore[return-value]
        if how == "nonlocal":
            at = f.up
            while at is not None:
                if not at.of_class and (name in at.names or name in at.local) and at is not f.module:
                    return at
                at = at.up
        return f

    def store(self, name: str, value: Any, f: Scope) -> None:
        self.where(name, f).names[name] = value

    def bind(self, target: Any, value: Any, f: Scope) -> None:
        kind = type(target)
        if kind is ast.Name:
            if f.inner:
                f.names[target.id] = value
            else:
                self.store(target.id, value, f)
            if type(value) in (str, bytes):
                self.note(target, value)
        elif kind is ast.Tuple or kind is ast.List:
            row = self.listed(value)
            parts = target.elts
            star = next((i for i, one in enumerate(parts) if type(one) is ast.Starred), None)
            if row is None:
                for one in parts:
                    self.bind(one, Thing(), f)
            elif star is not None:
                behind = len(parts) - star - 1
                if len(row) < star + behind:
                    self.wrong("ValueError", Thing())
                    return
                for one, got in zip(parts[:star] + parts[star + 1:], row[:star] + row[len(row) - behind:]):
                    self.bind(one, got, f)
                self.bind(parts[star].value, row[star:len(row) - behind], f)
            elif len(row) != len(parts):
                self.wrong("ValueError", Thing())
            else:
                for one, got in zip(parts, row):
                    self.bind(one, got, f)
        elif kind is ast.Attribute:
            self.set_attr(self.ev(target.value, f), self.mangled(target.attr, f), value)
        elif kind is ast.Subscript:
            self.set_item(self.ev(target.value, f), self.ev(target.slice, f), value)
        elif kind is ast.Starred:
            self.bind(target.value, value, f)

    def mangled(self, name: str, f: Scope) -> str:
        """self.__x in a class A is self._A__x"""
        if name[:2] != "__" or name[-2:] == "__":
            return name
        at: Optional[Scope] = f
        while at is not None:
            owner = at.owner if at.of_class else at.fn.owner if at.fn is not None else None
            if owner is not None:
                return "_" + owner.name.lstrip("_") + name
            at = at.up
        return name

    def e_Name(self, node: ast.Name, f: Scope) -> Any:
        name = node.id
        if name in f.names:
            return f.names[name]
        if name in f.local and not f.shared.get(name):
            return self.wrong("UnboundLocalError", Thing())
        at = f.module if f.shared.get(name) == "global" else f.up
        while at is not None:
            if name in at.names and not at.of_class:
                return at.names[name]
            if name in at.local and not at.of_class and not at.shared.get(name):    # (the function around it has not got to that line yet)
                return self.wrong("NameError", Thing())
            at = at.up if at.shared.get(name) != "global" or at.of_class else None
        if name in f.module.names:                                  # type: ignore[union-attr]
            return f.module.names[name]                             # type: ignore[union-attr]
        if name in _BUILTINS:
            added = self.added.get(("builtins", name), LACKS)
            return Known(_SAME.get(name, name)) if added is LACKS else added
        if name == "__class__" and f.fn is not None:
            return f.fn.owner or Thing()
        if self.guarded:                                            # (some programs are handed names from outside)
            handed = self.handed.setdefault(name, Thing())
            if not self.choose(handed):
                return handed
        return self.wrong("NameError", "name '%s' is not defined" % name)

    # -- expressions --------------------------------------------------------------------------------------------------------

    def e_NamedExpr(self, node: ast.NamedExpr, f: Scope) -> Any:
        value = self.ev(node.value, f)
        self.store(node.target.id, value, f)
        return value

    def e_Tuple(self, node: Any, f: Scope) -> Any:
        row = self.several(node.elts, f)
        return Thing() if row is None else tuple(row)

    def e_List(self, node: Any, f: Scope) -> Any:
        row = self.several(node.elts, f)
        return Thing() if row is None else row

    def e_Set(self, node: Any, f: Scope) -> Any:
        row = self.several(node.elts, f)
        return Thing() if row is None else self.bag(row)

    def several(self, elts: Iterable[Any], f: Scope) -> Optional[Rows[Any]]:
        out: Optional[Rows[Any]] = []
        for one in elts:
            if type(one) is ast.Starred:
                row = self.listed(self.ev(one.value, f))
                out = None if row is None or out is None else out + row
            else:
                value = self.ev(one, f)
                if out is not None:
                    out.append(value)
        return out

    def e_Dict(self, node: ast.Dict, f: Scope) -> Any:
        out: Dict[Any, Any] = {}
        known = True
        for key, value in zip(node.keys, node.values):
            if key is None:
                got = self.table(self.ev(value, f))
                known = known and got is not None
                out.update(got or {})
            else:
                self.set_item(out, self.ev(key, f), self.ev(value, f))
        return out if known else Thing()

    def e_IfExp(self, node: ast.IfExp, f: Scope) -> Any:
        return self.ev(node.body if self.truth(self.ev(node.test, f)) else node.orelse, f)

    def e_BoolOp(self, node: ast.BoolOp, f: Scope) -> Any:
        value: Any = None
        for one in node.values:
            value = self.ev(one, f)
            if self.truth(value) is not (type(node.op) is ast.And):
                return value
        return value

    def e_UnaryOp(self, node: ast.UnaryOp, f: Scope) -> Any:
        value, sign = self.ev(node.operand, f), type(node.op)
        if sign is ast.Not:
            return not self.truth(value)
        if type(value) is Obj:
            does = value.cls.look({ast.USub: "__neg__", ast.UAdd: "__pos__", ast.Invert: "__invert__"}[sign])
            if does is not LACKS:
                return self.call(Bound(does, value), Args())
            value = value.data
        if type(value) not in _NUMBERS or sign is ast.Invert and type(value) is float:
            return Thing()
        return -value if sign is ast.USub else +value if sign is ast.UAdd else ~int(value)

    def e_BinOp(self, node: ast.BinOp, f: Scope) -> Any:
        return self.reckon(type(node.op), self.ev(node.left, f), self.ev(node.right, f))

    def reckon(self, sign: type, a: Any, b: Any) -> Any:
        """a + b, a % b, a | b ..."""
        one, two = type(a), type(b)
        if one is Obj or two is Obj:
            name = _SIGNS.get(sign, "")
            for this, other, way in ((a, b, "__" + name + "__"), (b, a, "__r" + name + "__")):
                does = this.cls.look(way) if type(this) is Obj else LACKS
                if does is not LACKS:
                    return self.call(Bound(does, this), Args([other]))
            if (one is not Obj or a.data is not LACKS) and (two is not Obj or b.data is not LACKS):
                return self.reckon(sign, a.data if one is Obj else a, b.data if two is Obj else b)
            return Thing() if one is Obj and a.loose or two is Obj and b.loose else self.wrong("TypeError", Thing())
        if one is Thing or two is Thing:
            return Thing()
        if one in _NUMBERS and two in _NUMBERS:
            if sign is ast.Add:
                got = a + b
                return got if type(got) is not float or math.isfinite(got) else Thing()
            got = jh_pytext.reckoned(sign, a, b)
            return Thing() if got is ... else self.wrong("ZeroDivisionError", Thing()) if got is None else got
        if (one is View or two is View) and sign is not ast.Mod:
            return self.with_view(sign, a, b)
        if sign is ast.Add:
            if one is two and one in (str, bytes, list, tuple, bytearray) or {one, two} == {bytes, bytearray}:
                if len(a) + len(b) > (MOST_TEXT if one in (str, bytes, bytearray) else MOST_ITEMS):
                    return Thing()
                self.left -= len(a) + len(b) >> 8
                return a + b
            if one is deque and two is deque:
                return a + b
        elif sign is ast.Mult:
            if two in (str, bytes, list, tuple, bytearray):
                a, b, one, two = b, a, two, one
            if one in (str, bytes, list, tuple, bytearray) and two in (int, bool):
                if abs(b) >= 1 << 63:
                    return self.wrong("OverflowError", Thing())
                if b > 0 and len(a) * b > (MOST_TEXT if one in (str, bytes, bytearray) else MOST_ITEMS):
                    return Thing()
                return a * b
        elif sign is ast.Mod and one in (str, bytes, bytearray):
            return self.by_percent(a, b)
        elif one is Bag and two is Bag:
            mine, more = a.items, b.items
            row = [*mine, *more] if sign is ast.BitOr else [one for one in mine if one in more] if sign is ast.BitAnd else [one for one in mine if one not in more] if sign is ast.Sub else \
                [*(one for one in mine if one not in more), *(one for one in more if one not in mine)] if sign is ast.BitXor else None
            if row is not None:
                return Bag(row, a.frozen)
        elif sign is ast.BitOr and one in _TABLES and two in _TABLES:
            made = copy.copy(a)
            made.update(b)
            return made
        elif sign is ast.Div and hasattr(a, "joinpath"):
            return Thing()
        elif sign is ast.BitOr and (one in (Class, Known) or two in (Class, Known)):
            return Thing()                                          # int | None
        if type(a) is Buffer or one in (Known, Flow, Method) or two in (Known, Flow, Method):
            return Thing()
        return self.wrong("TypeError", Thing())

    def by_percent(self, text: Any, value: Any) -> Any:
        """text % value"""
        row = list(value) if type(value) is tuple else [value]
        said = text if type(text) is str else bytes(text).decode("latin-1")
        if said.count("%") > 256 or not jh_pytext.sizes_fit(said, row):
            return Thing()
        if type(value) in _TABLES or type(value) is Obj and type(value.data) in _TABLES:
            row = [{key: self.shown(one, "%r" in said) for key, one in (value if type(value) is not Obj else value.data).items()}]
            if not self.plain(row):
                names = set(re.findall(r"%\((\w+)\)", said))
                row = [{key: one for key, one in row[0].items() if key in names}]
        else:
            row = [self.shown(one, "%r" in said or ")r" in said) for one in row]
        if not self.plain(row):
            return Thing()
        try:
            got = text % (row[0] if row and type(row[0]) is dict and "%(" in said else tuple(row))
        except (TypeError, ValueError, KeyError, OverflowError) as fault:
            return self.wrong(type(fault).__name__, *fault.args)
        return got if len(got) <= MOST_TEXT else Thing()

    def shown(self, value: Any, exact: bool = False) -> Any:
        """An object of the file as the text that it gives for %s"""
        if type(value) in _SCALARS or exact and self.plain(value):
            return value
        said = self.text_of(value) if not exact else None
        return Thing() if said is None else said

    def e_Compare(self, node: ast.Compare, f: Scope) -> Any:
        left = self.ev(node.left, f)
        value: Any = True
        for sign, one in zip(node.ops, node.comparators):
            right = self.ev(one, f)
            value = self.compared(type(sign), left, right)
            if not self.truth(value):
                return value
            left = right
        return value

    def compared(self, sign: type, a: Any, b: Any) -> Any:
        if sign is ast.Is or sign is ast.IsNot:
            if type(a) is Thing or type(b) is Thing:
                return self.decide() if a is not b else sign is ast.Is
            same = a.name == b.name if type(a) is Known and type(b) is Known else a is b or type(a) is type(b) and type(a) in (int, str, bool, bytes) and a == b
            return same is (sign is ast.Is)
        if sign is ast.In or sign is ast.NotIn:
            got = self.holds(b, a)
            return self.decide() if got is None else got is (sign is ast.In)
        if sign is ast.Eq or sign is ast.NotEq:
            if type(a) is Obj or type(b) is Obj:
                for this, other in ((a, b), (b, a)):
                    does = this.cls.look("__eq__") if type(this) is Obj else LACKS
                    if does is not LACKS:
                        got = self.call(Bound(does, this), Args([other]))
                        return got if sign is ast.Eq or type(got) is Thing else not self.truth(got)
            return self.equal(a, b) is (sign is ast.Eq)
        for this, other, way in ((a, b, _ORDERS[sign][0]), (b, a, _ORDERS[sign][1])):
            does = this.cls.look(way) if type(this) is Obj else LACKS
            if does is not LACKS:
                return self.call(Bound(does, this), Args([other]))
        a, b = (one.data if type(one) is Obj else one for one in (a, b))
        if type(a) in (Bag, View) and type(b) in (Bag, View):
            a, b = (one if type(one) is Bag else self.bag(one.row()) for one in (a, b))
            return _ORDERS[sign][2](set(a.items), set(b.items)) if type(a) is Bag and type(b) is Bag else Thing()
        if not self.plain(a) or not self.plain(b):
            return Thing()
        try:
            return _ORDERS[sign][2](a, b)
        except TypeError:
            return self.wrong("TypeError", Thing())

    def with_view(self, sign: Any, a: Any, b: Any) -> Any:
        """d.keys() & more: a set. d.items() + more: only where they are lists"""
        views = [one for one in (a, b) if type(one) is View]
        if sign in (ast.BitOr, ast.BitAnd, ast.Sub, ast.BitXor) and all(one.how != "values" for one in views):
            rows = [self.listed(one) for one in (a, b)]
            if any(row is None for row in rows):
                return Thing()
            one, two = (self.bag(row) for row in rows)
            return self.reckon(sign, one, two) if type(one) is Bag and type(two) is Bag else Thing()
        if any(self.as_list(one) is None for one in views):
            return self.wrong("TypeError", Thing())
        return self.reckon(sign, *(one.own if type(one) is View else one for one in (a, b)))

    def equal(self, a: Any, b: Any, deep: int = 0) -> bool:
        one, two = type(a), type(b)
        if a is b:
            return True
        if one in _SCALARS and two in _SCALARS:
            return bool(a == b)
        if one is Thing or two is Thing or deep > 20:
            return self.decide()
        if one is Obj:
            does = a.cls.look("__eq__")
            if does is not LACKS and deep:
                return self.truth(self.call(Bound(does, a), Args([b])))
            if a.data is not LACKS:
                return self.equal(a.data, b.data if two is Obj else b, deep + 1)
            if two is Obj and a.cls.name == b.cls.name == "SimpleNamespace" and not a.cls.fields and not b.cls.fields:
                return self.equal(a.fields, b.fields, deep + 1)
            if a.cls.rows is not None and two is Obj and a.cls is b.cls:
                return all(self.equal(a.fields.get(name), b.fields.get(name), deep + 1) for name, _ in a.cls.rows)
            return False
        if two is Obj:
            return b.data is not LACKS and self.equal(a, b.data, deep + 1)
        if one is two and one in _ROWS:
            self.charge(1 + (len(a) >> 2))
            return len(a) == len(b) and all(self.equal(x, y, deep + 1) for x, y in zip(a, b))
        if one in _TABLES and two in _TABLES:
            self.charge(1 + (len(a) >> 2))
            return len(a) == len(b) and all(key in b and self.equal(value, b[key], deep + 1) for key, value in a.items())
        if one is Bag and two is Bag:
            return set(a.items) == set(b.items)
        if one is View or two is View:
            if list in (one, two):
                return self.choose(self.older) and self.equal(*(this.row() if type(this) is View else this for this in (a, b)), deep + 1)
            if one not in (Bag, View) or two not in (Bag, View) or "values" in (getattr(a, "how", ""), getattr(b, "how", "")):
                return False
            mine, other = (list(this.items) if type(this) is Bag else this.row() for this in (a, b))
            self.charge(len(mine) * len(other) >> 6)
            return len(mine) == len(other) and all(any(self.equal(x, y, deep + 1) for y in other) for x in mine)
        if one is Known and two is Known:
            return bool(a.name == b.name)
        if one is Bound and two is Bound:
            return a.fn is b.fn and a.this is b.this
        return one is range and two is range and a == b

    def holds(self, row: Any, one: Any) -> Optional[bool]:
        """one in row; None: that is not known"""
        kind = type(row)
        if kind is Obj:
            does = row.cls.look("__contains__")
            if does is not LACKS:
                return self.truth(self.call(Bound(does, row), Args([one])))
            if row.data is not LACKS:
                return self.holds(row.data, one)
        if kind is Thing or type(one) is Thing:
            return None
        if kind in (str, bytes, bytearray):
            one = one.data if type(one) is Obj else one
            if type(one) in (str, bytes, bytearray, int):
                try:
                    return one in row
                except (TypeError, ValueError):
                    pass
            self.wrong("TypeError", Thing())
            return None
        if kind in _TABLES or kind is Bag:
            try:
                return one in (row.items if kind is Bag else row) or (None if any(type(key) is Thing for key in (row.items if kind is Bag else row)) else False)
            except TypeError:
                self.wrong("TypeError", Thing())
                return None
        if kind is range:
            return type(one) in _NUMBERS and one in row
        if kind is Names:
            return self.find(row.of, one) is not LACKS if type(one) is str else False
        if kind is Class and row.kind[:4] == "enum":
            return any(self.equal(one, value) or self.equal(one, value.fields["value"]) for value in row.values.values())
        items = self.each(row)
        return None if items is None else any(self.equal(one, got) for got in items)

    def truth(self, value: Any) -> bool:
        kind = type(value)
        if kind is bool:
            return bool(value)
        if kind is Thing:
            return self.choose(value)
        if kind is Obj:
            for name in ("__bool__", "__len__"):
                does = value.cls.look(name)
                if does is not LACKS:
                    return self.truth(self.call(Bound(does, value), Args()))
            return True if value.data is LACKS else self.truth(value.data)
        if kind is Bag or kind is View:
            return bool(value.items if kind is Bag else value.row())
        return bool(value) if kind in _SCALARS or kind in _ROWS or kind in _TABLES or kind is range else True

    # text, fields, items

    def e_JoinedStr(self, node: ast.JoinedStr, f: Scope) -> Any:
        said = self.put_side_by_side(one.value if type(one) is ast.Constant else self.ev(one, f) for one in node.values)
        return Thing() if said is None else self.bounded(said)

    def e_FormattedValue(self, node: ast.FormattedValue, f: Scope) -> Any:
        value = self.ev(node.value, f)
        shape = self.ev(node.format_spec, f) if node.format_spec is not None else ""
        return self.in_field(value, chr(node.conversion) if node.conversion > 0 else "", shape)

    def bounded(self, text: Any) -> Any:
        self.left -= len(text) >> 8
        return text if len(text) <= MOST_TEXT else Thing()

    def in_field(self, value: Any, how: str, shape: Any) -> Any:
        """f"{value!how:shape}" """
        if type(shape) is not str or jh_pytext.too_wide(shape):
            return Thing()
        if how:
            value = self.text_of(value) if how == "s" else self.repr_of(value)
            if value is None:
                return Thing()
            if how == "a" and not value.isascii():
                value = value.encode("ascii", "backslashreplace").decode("ascii")
        elif type(value) is Obj:
            does = value.cls.look("__format__")
            if does is not LACKS:
                return self.call(Bound(does, value), Args([shape]))
            value = value.data if value.data is not LACKS and value.cls.look("__str__") is LACKS and value.cls.kind[:4] != "enum" else self.text_of(value)
            if value is None:
                return Thing()
        elif type(value) not in _SCALARS and not shape:
            value = self.text_of(value)
            if value is None:
                return Thing()
        if type(value) not in _SCALARS or value is None and shape:
            return Thing()
        try:
            return self.bounded(format(value, jh_pytext.filled(value, shape)))
        except (TypeError, ValueError, OverflowError) as fault:
            return self.wrong(type(fault).__name__, *fault.args)

    def by_fields(self, text: str, given: Sequence[Any], named: Dict[str, Any]) -> Any:
        """text.format(...)"""
        out, number, counted = [], 0, False
        try:
            parts = list(string.Formatter().parse(text))
        except ValueError as fault:
            return self.wrong("ValueError", *fault.args)
        self.charge(len(parts) >> 1)
        for before, name, shape, how in parts:
            out.append(before)
            if name is None:
                continue
            m = re.match(r"[^.\[]*", name)
            first = m.group() if m else ""
            counted = first.isdigit() or counted
            if not first:
                first, number = str(number), number + 1
            if counted and number:                                  # ("{} {0}")
                return self.wrong("ValueError", "cannot switch from automatic field numbering to manual field specification" if first.isdigit() and m and m.group() else
                                  "cannot switch from manual field specification to automatic field numbering")
            if first.isdigit():
                if int(first) >= len(given):
                    return Thing() if getattr(given, "loose", False) else self.wrong("IndexError", Thing())
                value = given[int(first)]
            elif first in named:
                value = named[first]
            else:
                return Thing() if getattr(given, "loose", False) else self.wrong("KeyError", first)
            for way, item in re.findall(r"\.([^.\[]+)|\[([^\]]+)\]", name):
                value = self.attr(value, way) if way else self.item(value, int(item) if item.isdigit() else item)
            if shape and "{" in shape:
                shape = self.by_fields(re.sub(r"\{\}", lambda _: "{%d}" % number, shape), given, named)
            said = self.in_field(value, how or "", shape or "")
            if type(said) is not str:
                return Thing()
            out.append(said)
        return self.bounded("".join(out))

    def text_of(self, value: Any) -> Optional[str]:
        """str(value)"""
        kind = type(value)
        if kind is str:
            return str(value)
        if kind is Obj:
            does = value.cls.look("__str__")
            if does is not LACKS:
                got = self.call(Bound(does, value), Args())
                got = got.data if type(got) is Obj else got
                return got if type(got) is str else None
            if value.cls.kind == "error":
                row = value.fields.get("args", ())
                if value.cls.look("__repr__") is LACKS or row:
                    return "" if not row else (self.repr_of if value.cls.name == "KeyError" and len(row) == 1 else self.text_of)(row[0] if len(row) == 1 else row)
            if value.cls.kind[:4] == "enum":
                return self.text_of(value.data) if value.cls.kind != "enum" and value.data is not LACKS else value.cls.name + "." + str(value.fields.get("name"))
            if type(value.data) is str:
                return str(value.data)
        return self.repr_of(value)

    def repr_of(self, value: Any, deep: int = 0) -> Optional[str]:
        kind = type(value)
        if kind in _SCALARS:
            if kind is str and len(value) > MOST_TEXT:
                return None
            self.charge(len(value) >> 8 if kind is str else 0)
            try:
                return repr(value)
            except ValueError:                                      # (too many figures)
                return None
        if deep > 20 or kind is Thing:
            return None
        if kind is Obj:
            does = value.cls.look("__repr__")
            if does is not LACKS:
                got = self.call(Bound(does, value), Args())
                return got if type(got) is str else None
            if value.cls.rows is not None:
                row = [(name, self.repr_of(value.fields.get(name), deep + 1)) for name, _ in value.cls.rows]
                return None if any(said is None for _, said in row) else "%s(%s)" % (value.cls.name, ", ".join("%s=%s" % one for one in row))
            if value.cls.kind == "error":
                said = [self.repr_of(one, deep + 1) for one in value.fields.get("args", ())]
                return None if None in said else "%s(%s)" % (value.cls.name, ", ".join(map(str, said)))
            if value.cls.kind[:4] == "enum":
                last = self.repr_of(value.fields.get("value"), deep + 1)
                return None if last is None else "<%s.%s: %s>" % (value.cls.name, value.fields.get("name"), last)
            return self.repr_of(value.data, deep + 1) if value.data is not LACKS else None
        if kind is View:
            inside = self.repr_of(value.row(), deep + 1)
            return None if inside is None else "dict_%s(%s)" % (value.how, inside)
        if kind in _ROWS or kind is Bag or kind in _TABLES or kind is range:
            if kind is range:
                return repr(value)
            self.charge(1 + (len(value.items if kind is Bag else value) >> 2))
            if kind in _TABLES:
                pairs = [(self.repr_of(key, deep + 1), self.repr_of(one, deep + 1)) for key, one in value.items()]
                return None if any(None in pair for pair in pairs) or kind is not dict or sum(len(str(one)) for _, one in pairs) > MOST_TEXT else "{%s}" % ", ".join("%s: %s" % one for one in pairs)
            said = [self.repr_of(one, deep + 1) for one in (value.row() if kind is Bag else value)]
            if None in said:
                return None
            inside = ", ".join(map(str, said))
            if len(inside) > MOST_TEXT:
                return None
            if kind is Bag:
                return None if len(said) > 1 and any(type(one) is not int for one in value.items) else ("frozenset({%s})" if value.frozen else "{%s}") % inside if said else \
                    "frozenset()" if value.frozen else "set()"
            return "[%s]" % inside if kind is list else "deque([%s])" % inside if kind is deque else "(%s%s)" % (inside, "," * (len(said) == 1))
        if kind is Class:
            return None if value.name in self.errors else "<class '__main__.%s'>" % value.name
        if kind is Known and "." not in value.name:
            return "<class '%s'>" % value.name if value.name in _TYPES or value.name in _ERRORS else "<built-in function %s>" % value.name if value.name in _BUILTINS else None
        return None

    def e_Attribute(self, node: ast.Attribute, f: Scope) -> Any:
        return self.attr(self.ev(node.value, f), self.mangled(node.attr, f))

    def attr(self, of: Any, name: str) -> Any:
        got = self.find(of, name)
        return self.wrong("AttributeError", Thing()) if got is LACKS else got

    def for_type(self, many: Dispatch, args: Any) -> Any:
        """f.register(int, g), @f.register(int), @f.register with a type behind the first argument"""
        if len(args) > 1:
            many.kinds.append((args[0], args[1]))
            return args[1]
        given = args[0] if args else Thing()
        fn = given.fn if type(given) is Wrap else given
        if type(fn) is not Fn:
            return Does(lambda more, named: self.for_type(many, [given, *more]))
        first = (fn.node.args.posonlyargs + fn.node.args.args)[many.at:][:1]
        said = first[0].annotation if first else None
        many.kinds.append((self.ev(said, fn.scope) if said is not None and type(said) is not ast.Constant else Thing(), given))
        return given

    def fit_for(self, many: Dispatch, value: Any, itself: bool = False) -> Any:
        """The function for this value (itself: for this type). A Thing, when that cannot be told"""
        if any(type(kind) is Thing for kind, _ in many.kinds) or type(value) is Thing:
            return Thing()
        if itself:
            fits = [fn for kind, fn in many.kinds if kind is value or type(kind) is Known and type(value) is Known and kind.name == value.name]
            return fits[-1] if fits else Thing()
        rows = [(kind, fn) for kind, fn in many.kinds if self.is_a(value, kind)]
        exact = [fn for kind, fn in rows if type(kind) is Class and type(value) is Obj and kind is value.cls or type(kind) is Known and kind.name == type(value).__name__]
        return exact[-1] if exact else many.fn if not rows else rows[0][1] if all(kind is rows[0][0] for kind, _ in rows) else Thing()

    def bound(self, value: Any, this: Any, cls: Any) -> Any:
        kind = type(value)
        if kind is Dispatch and value.at:
            return Bound(value, this) if this is not None else value
        if kind is Fn:
            return value if this is None else Bound(value, this)
        if kind is Wrap:
            return Bound(value.fn, cls) if value.of_class else value.fn
        if kind is Property and this is not None:
            got = self.call(value.get, Args([this])) if value.get is not None else self.wrong("AttributeError", Thing())
            return got
        if kind is Obj and value.cls.look("__get__") is not LACKS:
            return self.call(Bound(value.cls.look("__get__"), value), Args([this, cls]))
        return value

    def find(self, of: Any, name: Any) -> Any:
        """of.name, or LACKS"""
        kind = type(of)
        if type(name) is not str:
            return Thing()
        if kind is Obj:
            return self.of_object(of, name)
        if kind is Thing:
            fields = of.fields
            if fields is None:
                fields = of.fields = {}
            return fields.setdefault(name, Thing())
        if kind is Class:
            return self.of_class(of, name)
        if kind is Known:
            return self.of_known(of.name, name)
        if kind is Fn:
            return self.of_function(of, name)
        if kind is Space:
            return of.scope.names.get(name, of.scope.names if name == "__dict__" else LACKS)
        if kind is Super:
            return self.of_super(of, name)
        if kind is Bound:
            return of.this if name == "__self__" else of.fn if name == "__func__" else of if name == "__call__" else self.find(of.fn, name)
        if kind is Partial:
            return {"func": of.fn, "args": tuple(of.args), "keywords": of.named, "__call__": of}.get(name, LACKS if has_name(kind, name) is False else Thing())
        if kind is Property:
            if name in ("setter", "getter", "deleter"):
                return Does(lambda args, named: Property(of.get if name != "getter" else args[0], args[0] if name == "setter" else of.set, of.once,
                                                         args[0] if name == "deleter" else of.cut))
            return {"fget": of.get, "fset": of.set, "fdel": of.cut}.get(name, LACKS if has_name(kind, name) is False else Thing())
        if kind is Dispatch:
            return Does(lambda args, named: self.for_type(of, args)) if name == "register" else Does(lambda args, named: self.fit_for(of, args[0], True)) if name == "dispatch" else \
                of.fn if name == "__wrapped__" else Thing() if name in ("registry", "_clear_cache") else self.find(of.fn, name)
        if kind is Wrap:
            return of.fn if name in ("__func__", "__wrapped__") else self.find(of.fn, name)
        if kind is Match and name in ("string", "re"):
            return of.text if name == "string" else of.rx
        if kind is Rx and name == "pattern":
            return of.text
        if kind is Shape and name in ("template", "delimiter"):
            return of.template if name == "template" else "$"
        if kind is Flow and name == "next":                         # (only in Python 2)
            return Method(of, name) if self.choose(self.older) else LACKS
        if kind in (Match, Rx, Shape, Buffer, Flow):
            does = has_name(kind, name)
            return Method(of, name) if does else LACKS if does is False else of.shut if name == "closed" else Thing()
        if kind is Thread:
            return Method(of, name) if name in ("start", "run", "join", "setDaemon", "cancel") else Thing()
        if kind in (Names, Done):
            return Method(of, name)
        if kind is Method:
            return of.name if name in ("__name__", "__qualname__") else of.of if name == "__self__" else of if name == "__call__" else Thing()
        if kind is Does:
            return of if name == "__call__" else Thing()
        if name == "__class__":
            return Known("dict_" + of.how if kind is View else "set" if kind is Bag else "collections.deque" if kind is deque else "NoneType" if of is None else kind.__name__)
        if kind is Default and name == "default_factory":
            return of.make
        if kind in _NUMBERS and name in ("real", "imag", "numerator", "denominator") and hasattr(of, name):
            return getattr(of, name)
        if kind is Bag:
            return Method(of, name) if hasattr(set, name) else LACKS
        if kind is View:
            return of.of if name == "mapping" else Method(of, name) if name == "isdisjoint" and of.how != "values" or name in _BY_SIGN or hasattr(list, name) and self.as_list(of) is not None else LACKS
        if kind is slice and name in ("start", "stop", "step"):
            return getattr(of, name)
        if name == "__doc__":
            return Thing()
        if name in ("decode", "has_key", "iteritems", "iterkeys", "itervalues"):
            return Method(of, name)
        does = has_name(kind, name)
        if does is None:                                            # range(3).start, deque.maxlen
            got = getattr(of, name, LACKS)
            return got if type(got) in _SCALARS else Thing()
        return Method(of, name) if does else LACKS

    def of_object(self, of: Obj, name: str) -> Any:
        cls = of.cls
        first = cls.look("__getattribute__")
        if first is not LACKS and name[:2] != "__":
            deep = self.active.get("getattribute", 0)
            if deep < 3:
                self.active["getattribute"] = deep + 1
                try:
                    return self.call(Bound(first, of), Args([name]))
                finally:
                    self.active["getattribute"] = deep
        return self.simply(of, name)

    def simply(self, of: Obj, name: str) -> Any:
        """What object.__getattribute__ finds, and __getattr__ when that is nothing"""
        cls = of.cls
        got = cls.look(name)
        if type(got) is Property:
            if got.once and name in of.fields:
                return of.fields[name]
            value = self.bound(got, of, cls)
            if got.once:
                of.fields[name] = value
            return value
        if type(got) is Obj and got.cls.look("__set__") is not LACKS:
            return self.bound(got, of, cls)
        if name in of.fields:
            return of.fields[name]
        if name == "__class__":
            return cls
        if name == "__dict__":
            return of.fields
        if got is not LACKS:
            return self.bound(got, of, cls)
        if of.data is not LACKS:
            inner = self.find(of.data, name)
            if inner is not LACKS:
                return inner
        if cls.kind == "error" and name in ("args", "value", "with_traceback", "add_note", "__cause__", "__context__", "__traceback__", "__suppress_context__", "name", "key", "obj", "errno", "strerror", "filename"):
            row = of.fields.get("args", ())
            return Does(lambda args, named: of) if name == "with_traceback" else Does(lambda args, named: None) if name == "add_note" else Thing() if name in ("__traceback__", "__context__") else \
                (row[0] if row else None) if name == "value" and cls.name == "StopIteration" else None if name == "__cause__" else False if name[:2] == "__" else Thing()
        getter = cls.look("__getattr__")
        if getter is not LACKS:
            return self.call(Bound(getter, of), Args([name]))
        if cls.kind == "Thread":
            return Does(lambda args, named: self.call(self.attr(of, "run"), Args())) if name in ("start", "run") and cls.look("run") is not LACKS else Thing()
        if name in ("_asdict", "_replace") and cls.rows is not None:
            return Does(lambda args, named: {one: of.fields.get(one) for one, _ in cls.rows or ()} if name == "_asdict" else self.replaced(of, named))
        if name in ("__init__", "__setattr__", "__getattribute__", "__str__", "__repr__", "__eq__", "__hash__", "__init_subclass__", "__new__", "__reduce__", "__sizeof__", "__dir__"):
            return self.of_super(Super(cls, of), name)
        if of.loose:
            return of.fields.setdefault(name, Thing())
        return Thing() if hasattr(BaseException if cls.kind == "error" else object, name) else LACKS

    def replaced(self, of: Obj, named: Dict[str, Any]) -> Obj:
        """dataclasses.replace(x, a=...), x._replace(a=...)"""
        if of.cls.kind != "NamedTuple" and type(of.data) is not tuple and of.cls.rows is not None and of.cls.look("__post_init__") is not LACKS:
            given = {name: named.get(name, of.fields.get(name)) for name, value in of.cls.rows
                     if name in named or not (type(value) is Partial and value.named.get("init") is False)}
            given.update(named)
            again = self.call(of.cls, Args(), given)
            if type(again) is Obj:
                return again
        made = Obj(of.cls, of.data)
        made.fields = {**of.fields, **named}
        if of.cls.kind == "NamedTuple" or type(of.data) is tuple:
            made.data = tuple(made.fields.get(name) for name, _ in of.cls.rows or ())
        return made

    def of_class(self, of: Class, name: str) -> Any:
        if name == "__annotations__":
            noted = of.fields.get(name, {})
            return {key: self.ev(*said) for key, said in noted.items()} if all(type(said) is tuple for said in noted.values()) else Thing()
        got = of.look(name)
        if got is not LACKS:
            return self.bound(got, None, of)
        if name in ("__name__", "__qualname__"):
            return of.name
        if name == "__dict__":
            return of.fields
        if name in ("__mro__", "__bases__"):
            return tuple(of.mro if name == "__mro__" else of.bases)
        if name == "__members__" and of.kind[:4] == "enum":
            return dict(of.values)
        if name == "__subclasses__":
            return Does(lambda args, named: list(of.below))
        if name == "__class__":
            return of.meta or Known("type")
        if type(of.meta) is Class:
            got = of.meta.look(name)
            if got is LACKS and of.meta.look("__getattr__") is not LACKS:
                return self.call(Bound(of.meta.look("__getattr__"), of), Args([name]))
            if got is not LACKS:
                return self.bound(got, of, of.meta)
        if name in ("__new__", "__init__", "__setattr__", "__getattribute__"):
            return Does(lambda args, named: self.call(self.of_super(Super(of, args[0]), name), Args(args[1:]), named) if args else Thing())
        if name == "_make" and of.rows is not None:
            return Does(lambda args, named: self.instance(of, Args(self.listed(args[0]) or ()), {}))
        if name == "_fields" and of.rows is not None:
            return tuple(one for one, _ in of.rows)
        if of.kind in _TYPES and hasattr(_TYPES[of.kind], name):
            return Known(of.kind + "." + name)
        return Thing() if of.loose or name == "__doc__" else LACKS

    def of_super(self, of: Super, name: str) -> Any:
        """super().name"""
        this = of.this
        cls = this.cls if type(this) is Obj else this if type(this) is Class else of.cls
        row = cls.mro[cls.mro.index(of.cls) + 1:] if of.cls in cls.mro else cls.mro[1:]
        for one in row:
            if name in one.fields:
                return self.bound(one.fields[name], this if type(this) is Obj else None, cls) if type(this) is Obj or name != "__new__" else one.fields[name]
        if name == "__init__":
            def init(args: Any, named: Dict[str, Any]) -> None:
                if type(this) is Obj:
                    if cls.kind == "error":
                        this.fields["args"] = tuple(args)
                    elif cls.kind in ("list", "dict", "deque") and args:
                        this.data = self.of_kind(cls.kind, args, named)
            return Does(init)
        if name == "__new__":
            return Does(lambda args, named: self.class_with(args) if len(args) == 4 and self.making and type(args[3]) is dict else
                        self.created(args[0], args[1:], named) if args and type(args[0]) is Class else Thing())
        if name == "__setattr__" and type(this) is Obj:
            return Does(lambda args, named: this.fields.__setitem__(args[0], args[1]) if len(args) > 1 and type(args[0]) is str else None)
        if name == "__delattr__" and type(this) is Obj:
            return Does(lambda args, named: this.fields.pop(args[0], None) and None if args and type(args[0]) is str else None)
        if name == "__getattribute__" and type(this) is Obj:
            return Does(lambda args, named: self.simply(this, args[0]) if args and type(args[0]) is str else Thing())
        if name in ("__init_subclass__", "__set_name__", "__exit__", "__del__"):
            return Does(lambda args, named: None)
        if type(this) is Obj and this.data is not LACKS:
            return self.find(this.data, name)
        if name in ("__str__", "__repr__") and type(this) is Obj:
            return Does(lambda args, named: Thing())
        if name in ("__eq__", "__ne__") and type(this) is Obj and cls.rows is None:
            return Does(lambda args, named: name == "__eq__" if args and args[0] is this else Thing())
        return Thing() if cls.loose or name[:2] == "__" else LACKS

    def of_function(self, of: Fn, name: str) -> Any:
        if name in of.fields:
            return of.fields[name]
        if name in ("__name__", "__qualname__"):
            return of.name
        if name == "__doc__":
            return ast.get_docstring(of.node, False) if type(of.node) is not ast.Lambda else None
        if name == "__defaults__":
            return tuple(of.defaults) or None
        if name == "__kwdefaults__":
            return of.named or None
        if name == "__globals__":
            return of.scope.module.names                            # type: ignore[union-attr]
        if name == "__dict__":
            return of.fields
        if name == "__call__":
            return of
        if name == "__get__":
            return Does(lambda args, named: Bound(of, args[0]) if args and args[0] is not None else of)
        if name == "__annotations__":
            given = of.node.args
            return {one.arg: self.ev(one.annotation, of.scope) for one in (*given.posonlyargs, *given.args, *given.kwonlyargs) if one.annotation is not None}
        return Thing() if name[:2] == "__" else LACKS

    def as_object(self, name: str, args: Any) -> Any:
        """object.__setattr__(self, "a", "b")"""
        if name == "__new__":
            return self.created(args[0], (), {}) if args and type(args[0]) is Class else Thing()
        if not args or type(args[0]) is not Obj or len(args) < 2 or type(args[1]) is not str:
            return Thing()
        if name == "__setattr__" and len(args) > 2:
            args[0].fields[args[1]] = args[2]
        elif name == "__delattr__":
            args[0].fields.pop(args[1], None)
        return self.simply(args[0], args[1]) if name == "__getattribute__" else None

    def of_known(self, of: str, name: str) -> Any:
        """What the language has under this name"""
        added = self.added.get((of, name), LACKS)
        if added is not LACKS:
            return added
        if of == "builtins":
            return Known(_SAME.get(name, name)) if name in _BUILTINS else Names(Known("builtins")) if name == "__dict__" else LACKS
        full = of + "." + name
        full = _SAME.get(full, full)
        if full == "dataclasses.FrozenInstanceError":
            return Known("AttributeError")                          # (it is one)
        if full in jh_pytext.CONSTANTS:
            return jh_pytext.CONSTANTS[full]
        if name == "__call__":
            return Known(of)
        if of == "object" and name in ("__setattr__", "__delattr__", "__getattribute__", "__new__"):    # (what a class of the file has of its own is not asked)
            return Does(lambda args, named: self.as_object(name, args))
        if of == "type" and name == "__new__" and self.making:
            return Does(lambda args, named: self.class_with(args) if len(args) == 4 and type(args[3]) is dict else Thing())
        if name in ("__name__", "__qualname__"):
            return of.rpartition(".")[2]
        if name == "__dict__":
            return Names(Known(of))
        if name == "__self__" and of in _BUILTINS:
            return Known("builtins")
        if name == "__module__" and of in _BUILTINS:
            return "builtins"
        if full in _DOES or full in self.looked_for or full in jh_pytext.FUNCTIONS or full in self.inner_modules or of in _TYPES and hasattr(_TYPES[of], name):
            return Known(full)
        if of in _TYPES or of in _ERRORS:
            return LACKS if of in _TYPES else Thing()
        return self.added.setdefault((of, name), Thing())

    def set_attr(self, of: Any, name: Any, value: Any) -> None:
        kind = type(of)
        if type(name) is not str:
            return
        if kind is Obj:
            does = of.cls.look("__setattr__")
            if does is not LACKS and self.active.get(("setattr", id(of)), 0) < 1:
                self.active[("setattr", id(of))] = 1
                try:
                    self.call(Bound(does, of), Args([name, value]))
                finally:
                    self.active[("setattr", id(of))] = 0
                return
            if of.cls.frozen:
                self.wrong("AttributeError", "cannot assign to field %r" % name)
                return
            got = of.cls.look(name)
            if type(got) is Property and not got.once:
                if got.set is not None:
                    self.call(got.set, Args([of, value]))
                return
            if type(got) is Obj and got.cls.look("__set__") is not LACKS:
                self.call(Bound(got.cls.look("__set__"), got), Args([of, value]))
                return
            of.fields[name] = value
        elif kind is Thing:
            if of.fields is None:
                of.fields = {}
            of.fields[name] = value
        elif kind is Class or kind is Fn:
            of.fields[name] = value
        elif kind is Known:
            self.added[(of.name, name)] = value
        elif kind is Space:
            of.scope.names[name] = value

    def e_Subscript(self, node: ast.Subscript, f: Scope) -> Any:
        return self.item(self.ev(node.value, f), self.ev(node.slice, f))

    def e_Slice(self, node: ast.Slice, f: Scope) -> Any:
        row = [None if one is None else self.ev(one, f) for one in (node.lower, node.upper, node.step)]
        row = [one.data if type(one) is Obj else one for one in row]
        return slice(*row) if all(one is None or type(one) in (int, bool) for one in row) else Thing()

    e_Index = e_Slice                                               # (before Python 3.9)

    def item(self, of: Any, key: Any) -> Any:
        """of[key]"""
        kind = type(of)
        if kind is Obj:
            for name in ("__getitem__",):
                does = of.cls.look(name)
                if does is not LACKS:
                    return self.call(Bound(does, of), Args([key]))
            if type(of.data) in _TABLES and type(key) is not Thing and of.cls.look("__missing__") is not LACKS and self.holds(of.data, key) is False:
                return self.call(Bound(of.cls.look("__missing__"), of), Args([key]))
            return self.item(of.data, key) if of.data is not LACKS else Thing() if of.loose else self.wrong("TypeError", Thing())
        if kind is Thing:
            if type(key) not in _KEYS:
                return Thing()
            if of.fields is None:
                of.fields = {}
            return of.fields.setdefault(("[]", key), Thing())
        key = key.data if type(key) is Obj and key.data is not LACKS and type(key.data) in _SCALARS else key
        if kind in _TABLES:
            if type(key) is Thing:
                return of[key] if key in of else Thing()
            try:
                if key in of:
                    return of[key]
            except TypeError:
                return self.wrong("TypeError", Thing())
            if kind is Default and of.make is not None:
                made = of[key] = self.call(of.make, Args())
                return made
            if len(of) > MANY_ITEMS:
                self.charge(len(of) >> 6)
            return 0 if kind is Count else Thing() if Thing in set(map(type, of)) else self.wrong("KeyError", key)
        if key is self.own_name and kind is Known and of.name == "sys.modules":
            return Space(self.top)
        if type(key) is Thing:
            return Thing()
        if kind is View:
            row = self.as_list(of)
            return self.wrong("TypeError", "'dict_%s' object is not subscriptable" % of.how) if row is None else self.item(row, key)
        if kind in (list, tuple, str, bytes, bytearray, range, deque):
            try:
                self.left -= len(of) >> 6 if type(key) is slice else 0
                return of[key]
            except (IndexError, TypeError, ValueError) as fault:
                return self.wrong(type(fault).__name__, *fault.args)
        if kind is Match:
            return self.in_match(of, "group", [key])
        if kind is Names:
            got = self.find(of.of, key)
            return self.wrong("KeyError", key) if got is LACKS else got
        if kind is Class:
            if of.kind[:4] == "enum":
                return of.values.get(key, Thing()) if type(key) is str else Thing()
            does = of.look("__class_getitem__")
            if does is not LACKS:
                return self.call(does.fn if type(does) is Wrap else does, Args([of, key]))
            if type(of.meta) is Class and of.meta.look("__getitem__") is not LACKS:
                return self.call(Bound(of.meta.look("__getitem__"), of), Args([key]))
            return of
        if kind is Known:
            if of.name == "sys.modules":
                return self.module(key) if type(key) is str else Thing()
            return of if of.name in _TYPES else Thing()
        return Thing() if kind not in _SCALARS else self.wrong("TypeError", Thing())

    def set_item(self, of: Any, key: Any, value: Any) -> None:
        kind = type(of)
        if kind is Obj:
            does = of.cls.look("__setitem__")
            if does is not LACKS:
                self.call(Bound(does, of), Args([key, value]))
            elif of.data is not LACKS:
                self.set_item(of.data, key, value)
            return
        key = key.data if type(key) is Obj and type(key.data) in (str, int) else key
        if kind is Thing:
            if type(key) in _KEYS:
                if of.fields is None:
                    of.fields = {}
                of.fields[("[]", key)] = value
        elif kind in _TABLES:
            try:
                of[key] = value
            except TypeError:
                self.wrong("TypeError", Thing())
            if len(of) > MOST_ITEMS:
                raise Stop
        elif kind is View:
            if self.as_list(of) is not None:
                self.set_item(of.own, key, value)
            else:
                self.wrong("TypeError", "'dict_%s' object does not support item assignment" % of.how)
        elif kind in (list, bytearray, deque) and type(key) is not Thing:
            if type(key) is slice:
                row = self.listed(value)
                if row is None:
                    return
                value = row
                if len(of) + len(row) > MOST_ITEMS:
                    raise Stop
            try:
                of[key] = value
            except (IndexError, TypeError, ValueError) as fault:
                self.wrong(type(fault).__name__, *fault.args)
        elif kind is Names and type(key) is str:
            self.added[(of.of.name, key)] = value

    # -- what is gone through -----------------------------------------------------------------------------------------------

    def e_Starred(self, node: ast.Starred, f: Scope) -> Any:
        return self.ev(node.value, f)

    def e_Lambda(self, node: ast.Lambda, f: Scope) -> Any:
        return self.function(node, f, "<lambda>")

    def scopes(self, node: Any, f: Scope, first: Any) -> Iterator[Scope]:
        """for ... in ... if ...: the names in each round"""
        inner = Scope(f if not f.of_class else f, f.module)
        inner.inner, inner.fn, inner.first, inner.owner = True, f.fn, f.first, f.owner

        def go(i: int) -> Iterator[Scope]:
            if i == len(node.generators):
                yield inner
                return
            part = node.generators[i]
            row = self.each(first if i == 0 else self.ev(part.iter, inner))
            for one in [Thing()] if row is None else row:
                self.left -= 1
                self.bind(part.target, one, inner)
                if all(self.truth(self.ev(test, inner)) for test in part.ifs):
                    yield from go(i + 1)
            if row is None:
                raise _NotKnown
        return go(0)

    def comprehended(self, node: Any, f: Scope, do: Callable[[Scope], Any]) -> bool:
        try:
            for n, one in enumerate(self.scopes(node, f, self.ev(node.generators[0].iter, f))):
                if n > MOST_ITEMS:
                    raise Stop
                do(one)
        except _NotKnown:
            return False
        return True

    def e_ListComp(self, node: ast.ListComp, f: Scope) -> Any:
        out: Rows[Any] = []
        return out if self.comprehended(node, f, lambda at: out.append(self.ev(node.elt, at))) else Thing()

    def e_SetComp(self, node: ast.SetComp, f: Scope) -> Any:
        out: Rows[Any] = []
        return self.bag(out) if self.comprehended(node, f, lambda at: out.append(self.ev(node.elt, at))) else Thing()

    def e_DictComp(self, node: ast.DictComp, f: Scope) -> Any:
        out: Dict[Any, Any] = {}
        return out if self.comprehended(node, f, lambda at: self.set_item(out, self.ev(node.key, at), self.ev(node.value, at))) else Thing()

    def e_GeneratorExp(self, node: ast.GeneratorExp, f: Scope) -> Any:
        rounds = self.scopes(node, f, self.ev(node.generators[0].iter, f))
        return Flow(self.ev(node.elt, at) for at in rounds)

    def e_Await(self, node: ast.Await, f: Scope) -> Any:
        return self.plainly(self.ev(node.value, f))

    def plainly(self, value: Any) -> Any:
        """What stands behind an await"""
        while type(value) is Done:
            value = value.value
        if type(value) is Obj and value.cls.look("__await__") is not LACKS:
            flow = self.call(Bound(value.cls.look("__await__"), value), Args())
            if type(flow) is Flow:
                for _ in itertools.islice(flow, 100):
                    pass
                return flow.back
        return value

    def e_Yield(self, node: ast.Yield, f: Scope) -> Any:            # (in the middle of an expression)
        return Thing()

    e_YieldFrom = e_Yield                                           # type: ignore[assignment]

    def bag(self, row: Iterable[Any], frozen: bool = False) -> Any:
        try:
            return Bag(row, frozen)
        except TypeError:
            return self.wrong("TypeError", Thing())

    def each(self, row: Any) -> Optional[Iterator[Any]]:
        """One after the other; None: nothing is known of what is in it"""
        kind = type(row)
        if kind is list:
            return self.along(row)
        if kind in (str, bytes, bytearray, tuple, range):
            return iter(row)
        if kind in _TABLES or kind is deque:
            return self.while_same(iter(row), list(row))
        if kind is View:
            return self.along(row.own) if row.own is not None else self.while_same(iter(getattr(row.of, row.how)()), row.row())
        if kind is Flow:
            return row                                              # type: ignore[no-any-return]
        if kind is Bag:
            return self.while_same(self.in_set(row), row.row())
        if kind is Obj:
            does = row.cls.look("__iter__")
            if does is LACKS:
                does = row.cls.look("__aiter__")
            if does is not LACKS:
                got = self.call(Bound(does, row), Args())
                if type(got) is Obj and got.cls.look("__next__") is not LACKS:
                    return self.by_next(got)
                return self.each(got) if got is not row else None
            if row.data is not LACKS:
                return self.each(row.data)
            if row.cls.look("__getitem__") is not LACKS:
                return self.by_number(row)
            return None
        if kind is Class and row.kind[:4] == "enum":
            return iter(list(row.values.values()))
        if kind is Class and type(row.meta) is Class and row.meta.look("__iter__") is not LACKS:
            return self.each(self.call(Bound(row.meta.look("__iter__"), row), Args()))
        if kind is Buffer:
            return iter(row.text[row.at:].splitlines(True))
        if kind is Names:
            return iter([*self.names_of(row.of)])
        return None

    def while_same(self, now: Iterator[Any], was: Rows[Any]) -> Iterator[Any]:
        """Nothing may come or go while a table, a set, a deque is gone through; where nobody listens it goes on with what was in it"""
        done = 0
        try:
            for one in now:
                yield one
                done += 1
        except RuntimeError as fault:
            if type(fault) is not RuntimeError:                     # (too deep)
                raise
            self.wrong("RuntimeError", str(fault))
            yield from was[done:]

    @staticmethod
    def in_set(row: Bag) -> Iterator[Any]:
        many = len(row.items)
        for one in [*row.row(), LACKS]:
            if len(row.items) != many:
                raise RuntimeError("Set changed size during iteration")
            if one is not LACKS:
                yield one

    def as_list(self, view: View) -> Optional[Rows[Any]]:
        """Where only a list will do; None: this is Python 3"""
        if view.own is None and (not self.guarded or self.choose(self.older)):
            view.own = view.row()
        return view.own

    @staticmethod
    def along(row: Rows[Any]) -> Iterator[Any]:
        i = 0
        while i < len(row):                                         # (it can grow on the way)
            yield row[i]
            i += 1

    def by_next(self, one: Obj) -> Iterator[Any]:
        does = one.cls.look("__next__")
        for _ in range(MOST_ITEMS):
            self.guarded += 1
            try:
                got = self.call(Bound(does, one), Args())
            except Thrown as thrown:
                if type(thrown.value) is Obj and thrown.value.cls.name in ("StopIteration", "StopAsyncIteration"):
                    return
                raise
            finally:
                self.guarded -= 1
            yield got

    def by_number(self, one: Obj) -> Iterator[Any]:
        does = one.cls.look("__getitem__")
        for i in range(MOST_ITEMS):
            self.guarded += 1
            try:
                got = self.call(Bound(does, one), Args([i]))
            except Thrown as thrown:
                if type(thrown.value) is Obj and self.of_error("IndexError") in thrown.value.cls.mro:
                    return
                raise
            finally:
                self.guarded -= 1
            yield got

    def listed(self, row: Any) -> Optional[Rows[Any]]:
        """All of it, as a list of its own"""
        if type(row) is list or type(row) is tuple:
            self.left -= len(row) >> 4
            return list(row)
        items = self.each(row)
        if items is None:
            return None
        out: Rows[Any] = []
        try:
            for one in items:
                out.append(one)
                self.left -= 1
                if len(out) > MOST_ITEMS or self.left < self.floor:
                    raise Stop
        except _NotKnown:
            return None
        return out

    def table(self, value: Any) -> Optional[Dict[Any, Any]]:
        if type(value) is Obj and type(value.data) in _TABLES:
            value = value.data
        if type(value) in _TABLES:
            return dict(value)
        if type(value) is Obj and value.cls.look("keys") is not LACKS:
            keys = self.listed(self.call(self.attr(value, "keys"), Args()))
            return None if keys is None else {key: self.item(value, key) for key in keys}
        if type(value) is Names:
            return {name: self.attr(value.of, name) for name in self.names_of(value.of)}
        return None

    def plain(self, value: Any, deep: int = 0) -> bool:
        """Nothing but texts, numbers, and lists and tables of them"""
        kind = type(value)
        if kind in _SCALARS:
            return True
        if deep > 20:
            return False
        if kind in _ROWS:
            self.charge(1 + (len(value) >> 3))                      # (x = [x, x] in a loop: each of them is gone through)
            return all([self.plain(one, deep + 1) for one in value])
        if kind in _TABLES:
            self.charge(1 + (len(value) >> 2))
            return all(self.plain(key, deep + 1) and self.plain(one, deep + 1) for key, one in value.items())
        return kind is range and len(value) <= MOST_ITEMS or kind is slice

    # -- calls --------------------------------------------------------------------------------------------------------------

    def e_Call(self, node: ast.Call, f: Scope) -> Any:
        fn = self.ev(node.func, f)
        args = Args()
        for one in node.args:
            if type(one) is ast.Starred:
                row = self.listed(self.ev(one.value, f))
                args.loose = args.loose or row is None
                args += row or ()
            else:
                args.append(self.ev(one, f))
        named: Dict[str, Any] = {}
        for part in node.keywords:
            value = self.ev(part.value, f)
            if part.arg is not None:
                named[part.arg] = value
                continue
            row_ = self.table(value)
            args.loose = args.loose or row_ is None
            named.update((str(key), one) for key, one in (row_ or {}).items() if type(key) is str)
        if type(fn) is Known and fn.name in _IN_SCOPE:
            return self.in_scope(fn.name, args, f)
        try:
            return self.call(fn, args, named)
        except _NotKnown:
            return Thing()

    def in_scope(self, name: str, args: Rows[Any], f: Scope) -> Any:
        while f.inner and f.up is not None:
            f = f.up
        if name == "super":
            if len(args) > 1:
                return Super(args[0], args[1]) if type(args[0]) is Class else Thing()
            owner = f.fn.owner if f.fn is not None else None
            return Super(owner, f.first) if type(owner) is Class and type(f.first) in (Obj, Class) else Thing()
        if name == "globals":
            return f.module.names                                   # type: ignore[union-attr]
        if not args:
            return f.names if name != "dir" else sorted(f.names)
        of = args[0]
        if name == "vars":
            got = self.find(of, "__dict__")
            return Thing() if got is LACKS else got
        rows = [of.fields, *(one.fields for one in of.cls.mro)] if type(of) is Obj else [one.fields for one in of.mro] if type(of) is Class else [of.scope.names] if type(of) is Space else None
        return Thing() if rows is None else sorted({key for row in rows for key in row if type(key) is str})

    def call(self, fn: Any, args: Any, named: Optional[Dict[str, Any]] = None) -> Any:
        kind = type(fn)
        named = {} if named is None else named
        if kind is Fn:
            return self.enter(fn, args, named)
        if kind is Bound:
            given = Args([fn.this, *args])
            given.loose = getattr(args, "loose", False)
            return self.call(fn.fn, given, named)
        if kind is Known:
            return self.library(fn.name, args, named)
        if kind is Method:
            return self.done_by(fn.of, fn.name, args, named)
        if kind is Class:
            return self.instance(fn, args, named)
        if kind is Does:
            return fn.do(args, named)
        if kind is Partial:
            given = Args([*fn.args, *args])
            given.loose = getattr(args, "loose", False)
            return self.call(fn.fn, given, {**fn.named, **named})
        if kind is Obj:
            does = fn.cls.look("__call__")
            return self.call(Bound(does, fn), args, named) if does is not LACKS else Thing() if fn.loose else self.wrong("TypeError", Thing())
        if kind is Wrap:
            return self.call(fn.fn, args, named)
        if kind is Dispatch:
            return self.call(self.fit_for(fn, args[fn.at]) if len(args) > fn.at else Thing(), args, named)
        return Thing() if kind is Thing else self.wrong("TypeError", Thing())

    def inside(self, node: Any) -> _Inside:
        got = self.insides.get(node)
        if got is None:
            got = self.insides[node] = _Inside(node)
        return got

    def enter(self, fn: Fn, args: Any, named: Dict[str, Any]) -> Any:
        node = fn.node
        self.entered.add(node)
        strange = bool(args) and all(type(one) is Thing for one in args)
        deep = self.active.get(node, 0)
        if deep and strange or deep > 150:                          # (it calls itself with something of which nothing is known)
            return Thing()
        if strange:
            seen = self.unasked[node] = self.unasked.get(node, 0) + 1
            if seen > 24:
                return Thing()
        asked = self.asked
        if deep > 2 and self.since.get(node, asked) != asked:       # something unknown decided whether it goes on
            return Thing()
        self.left -= 1
        inside = self.inside(node)
        at = fn.scope
        f = Scope(at.up if at.of_class else at, at.module)
        f.local, f.shared, f.fn, f.first = inside.local, inside.shared, fn, args[0] if args else None
        if not self.hand_over(fn, args, named, f):
            return self.wrong("TypeError", Thing())
        if inside.yields:
            return Flow(self.one_by_one(node, inside, f))
        before = self.since.get(node, LACKS)
        self.active[node], self.since[node] = deep + 1, asked
        try:
            if type(node) is ast.Lambda:
                return self.ev(node.body, f)
            got = self.block(node.body, f)
            back = got[1] if got is not None and got[0] == "return" else None
            return Done(back) if type(node) is ast.AsyncFunctionDef else back
        finally:
            self.active[node] = deep
            if before is LACKS:
                self.since.pop(node, None)
            else:
                self.since[node] = before

    def hand_over(self, fn: Fn, args: Any, named: Dict[str, Any], f: Scope) -> bool:
        """Each thing that is given under the name that it has there"""
        inside, names = fn.node.args, f.names
        loose, left = getattr(args, "loose", False), dict(named)
        places = [*inside.posonlyargs, *inside.args]
        without = len(places) - len(fn.defaults)
        for i, one in enumerate(places):
            if i < len(args):
                if one.arg in left and i >= len(inside.posonlyargs) and not loose:      # (given twice)
                    return False
                names[one.arg] = args[i]
            elif one.arg in left and i >= len(inside.posonlyargs):
                names[one.arg] = left.pop(one.arg)
            elif loose:
                names[one.arg] = Thing()
            elif i >= without:
                names[one.arg] = fn.defaults[i - without]
            else:
                return False
        if inside.vararg is not None:
            names[inside.vararg.arg] = Thing() if loose else tuple(args[len(places):])
        elif len(args) > len(places):
            return False
        for one in inside.kwonlyargs:
            if one.arg in left:
                names[one.arg] = left.pop(one.arg)
            elif one.arg in fn.named:
                names[one.arg] = fn.named[one.arg]
            elif loose:
                names[one.arg] = Thing()
            else:
                return False
        if inside.kwarg is not None:
            names[inside.kwarg.arg] = Thing() if loose else left
        elif left:
            return False
        return True

    # -- functions that yield -----------------------------------------------------------------------------------------------

    def one_by_one(self, node: Any, inside: _Inside, f: Scope) -> Iterator[Any]:
        if type(node) is ast.Lambda:
            return (yield from self.y_ev(node.body, inside.yields, f))
        got = yield from self.y_block(node.body, inside.yields, f)
        return got[1] if got is not None and got[0] == "return" else None

    def y_ev(self, node: Any, marked: Set[Any], f: Scope) -> Any:
        if type(node) is ast.Yield:
            value = None if node.value is None else (yield from self.y_ev(node.value, marked, f))
            self.left -= 1
            return (yield value)
        if type(node) is ast.YieldFrom:
            row = self.ev(node.value, f)
            items = self.each(row)
            if items is None:
                yield Thing()
                raise _NotKnown
            if type(items) is Flow and hasattr(items.it, "send"):
                return (yield from items.it)                        # type: ignore[misc]
            for one in items:
                self.left -= 1
                yield one
            return items.back if type(items) is Flow else None
        if type(node) is ast.Await:
            return self.plainly((yield from self.y_ev(node.value, marked, f)))
        if node in marked:                                          # f((yield), 1), "a" + (yield)
            names = {}
            for inner in ast.walk(node):
                if type(inner) is ast.Yield:
                    names[inner] = yield from self.y_ev(inner, marked, f)
                    break
            old = self.how.get(ast.Yield)                           # type: ignore[call-overload]
            self.how[ast.Yield] = lambda one, at: names.get(one, Thing())       # type: ignore[index]
            try:
                return self.ev(node, f)
            finally:
                self.how.pop(ast.Yield) if old is None else self.how.update({ast.Yield: old})   # type: ignore
        return self.ev(node, f)

    def y_block(self, body: Iterable[Any], marked: Set[Any], f: Scope) -> Any:
        for one in body:
            got = self.block([one], f) if one not in marked else (yield from self.y_statement(one, marked, f))
            if got is not None:
                return got
        return None

    def y_statement(self, one: Any, marked: Set[Any], f: Scope) -> Any:
        kind = type(one)
        self.charge(1)
        if kind is ast.Expr:
            yield from self.y_ev(one.value, marked, f)
        elif kind is ast.Assign:
            value = yield from self.y_ev(one.value, marked, f)
            for target in one.targets:
                self.bind(target, value, f)
        elif kind is ast.AugAssign and type(one.target) is ast.Name:
            old = self.ev(ast.copy_location(ast.Name(id=one.target.id, ctx=ast.Load()), one), f)
            self.store(one.target.id, self.grown(type(one.op), old, (yield from self.y_ev(one.value, marked, f))), f)
        elif kind is ast.Return:
            return "return", (yield from self.y_ev(one.value, marked, f))
        elif kind is ast.If:
            test = yield from self.y_ev(one.test, marked, f)
            return (yield from self.y_block(one.body if self.truth(test) else one.orelse, marked, f))
        elif kind is ast.While:
            rounds = 0
            while True:
                asked = self.asked
                self.charge(1)
                if not self.truth((yield from self.y_ev(one.test, marked, f))):
                    return (yield from self.y_block(one.orelse, marked, f))
                got = yield from self.y_block(one.body, marked, f)
                if got is BREAK:
                    return None
                if got is not None and got is not CONTINUE:
                    return got
                rounds += self.asked != asked
                if rounds > MOST_ASKED:
                    return None
        elif kind is ast.For or kind is ast.AsyncFor:
            row = yield from self.y_ev(one.iter, marked, f)
            for item in self.rounds_of(row):
                self.charge(1)
                self.bind(one.target, item, f)
                got = yield from self.y_block(one.body, marked, f)
                if got is BREAK:
                    return None
                if got is not None and got is not CONTINUE:
                    return got
            return (yield from self.y_block(one.orelse, marked, f))
        elif kind is ast.With or kind is ast.AsyncWith:
            ways = []
            for part in one.items:
                ways.append(self.ev(part.context_expr, f))
                got = self.goes_in(ways[-1])
                if part.optional_vars is not None:
                    self.bind(part.optional_vars, got, f)
            got = yield from self.y_block(one.body, marked, f)
            for way in reversed(ways):
                self.goes_out(way, None)
            return got
        elif kind is ast.Try:
            thrown = None
            try:
                got = yield from self.y_block(one.body, marked, f)
            except Thrown as fault:
                thrown, got = fault, None
            if thrown is not None:
                handler = self.handler_for(one, thrown, f)
                if handler is not None:
                    if handler.name:
                        self.store(handler.name, thrown.value, f)
                    got = yield from self.y_block(handler.body, marked, f)
                    self.forget(handler, f)
            elif got is None:
                got = yield from self.y_block(one.orelse, marked, f)
            last = yield from self.y_block(one.finalbody, marked, f)
            if last is not None:
                return last
            if thrown is not None and self.handler_for(one, thrown, f) is None:
                raise thrown
            return got
        else:
            return self.block([one], f)
        return None

    # -- objects ------------------------------------------------------------------------------------------------------------

    def instance(self, cls: Class, args: Any, named: Dict[str, Any]) -> Any:
        """cls(...)"""
        if cls.node is not None:
            self.entered.add(cls.node)
        if cls.kind[:4] == "enum":
            value = args[0] if args else None
            return next((one for one in cls.values.values() if self.equal(one.fields["value"], value) or one is value), None) or self.wrong("ValueError", Thing())
        if type(cls.meta) is Class and cls.meta.look("__call__") is not LACKS and self.active.get(("meta", id(cls)), 0) < 1:
            self.active[("meta", id(cls))] = 1
            try:
                return self.call(Bound(cls.meta.look("__call__"), cls), args, named)
            finally:
                self.active[("meta", id(cls))] = 0
        self.charge(1)
        does = cls.look("__new__")
        if does is not LACKS:
            given = Args([cls, *args])
            given.loose = getattr(args, "loose", False)
            made = self.call(does.fn if type(does) is Wrap else does, given, dict(named))
            if type(made) is not Obj or cls not in made.cls.mro:
                return made
        else:
            made = self.created(cls, args, named)
        cls.one = made
        does = cls.look("__init__")
        if does is not LACKS:
            self.call(Bound(does, made), args, named)
        elif cls.rows is not None and cls.kind != "NamedTuple":
            self.fill(made, args, named)
        return made

    def created(self, cls: Class, args: Sequence[Any], named: Dict[str, Any]) -> Obj:
        made = Obj(cls)
        if cls.kind == "error":
            made.fields["args"] = tuple(args)
        elif cls.kind == "NamedTuple":
            self.fill(made, args, named)
            made.data = tuple(made.fields.get(name) for name, _ in cls.rows or ())
        elif cls.kind in _TYPES or cls.kind == "deque":
            made.data = self.of_kind(cls.kind, args if cls.look("__init__") is LACKS or cls.kind not in ("list", "dict", "deque") else (), {} if cls.kind != "dict" else named)
        elif cls.kind == "Thread" and "target" in named:
            made.fields["run"] = Partial(named["target"], self.listed(named.get("args", ())) or [], {})
        return made

    def of_kind(self, kind: str, args: Sequence[Any], named: Dict[str, Any]) -> Any:
        return self.library("collections.deque" if kind == "deque" else kind, Args(args), dict(named))

    def fill(self, made: Obj, args: Sequence[Any], named: Dict[str, Any]) -> None:
        """What @dataclass writes as __init__"""
        left, on = list(args), []
        for name, value, how in made.cls.asks or [(name, value, "") for name, value in made.cls.rows or ()]:
            if left and how in ("", "handed on"):
                value = left.pop(0)
            elif name in named and how != "not":
                value = named[name]
            elif type(value) is Partial and type(value.fn) is Known and value.fn.name == "dataclasses.field":
                value = value.named["default"] if "default" in value.named else self.call(value.named["default_factory"], Args()) if "default_factory" in value.named else Thing()
            elif value is LACKS:
                value = Thing()
            if how == "handed on":
                on.append(value)
            else:
                made.fields[name] = value
        if left and not getattr(args, "loose", False) and made.cls.asks is not None:
            self.wrong("TypeError", Thing())                        # (more than it takes)
        does = made.cls.look("__post_init__")
        if does is not LACKS:
            self.call(Bound(does, made), Args(on))

    def is_a(self, value: Any, kind: Any) -> bool:
        """isinstance(value, kind)"""
        if type(kind) is tuple:
            return any(self.is_a(value, one) for one in kind)
        if type(value) is Thing or type(kind) is Thing:
            return self.decide()
        if type(kind) is Class:
            return type(value) is Obj and kind in value.cls.mro or type(value) is Class and type(value.meta) is Class and kind in value.meta.mro
        if type(kind) is not Known:
            return self.decide()
        name = kind.name.rpartition(".")[2]
        if type(value) is View:
            return name in ("object", "Iterable", "Collection", "Sized", "MappingView", value.how.capitalize() + "View") or name == "Set" and value.how != "values" or \
                name in ("list", "Sequence", "MutableSequence") and self.choose(self.older)
        if type(value) is Obj:
            if name in _ERRORS:
                return self.of_error(name) in value.cls.mro
            return name == "object" or value.data is not LACKS and self.is_a(value.data, kind)
        if name == "object":
            return True
        if name in ("Mapping", "MutableMapping"):
            return type(value) in _TABLES
        if name in ("Sequence", "Iterable", "Collection", "Hashable", "Sized", "Callable", "Iterator", "Generator"):
            return name == "Callable" and type(value) in (Fn, Bound, Known, Class, Method, Partial, Does) or \
                name in ("Iterable", "Sequence", "Collection", "Sized") and type(value) in (str, bytes, list, tuple, range, *(() if name == "Sequence" else (dict, Default, Count, Bag)))
        if name in ("set", "frozenset"):
            return type(value) is Bag and value.frozen is (name == "frozenset")
        if name in ("basestring", "unicode"):
            return type(value) is str
        if name == "type":
            return type(value) is Class or type(value) is Known and value.name in _TYPES
        if name in ("Pattern", "Match"):
            return type(value) is (Rx if name == "Pattern" else Match)
        if name in ("Number", "Integral", "Real"):
            return type(value) in _NUMBERS
        real = _TYPES.get(kind.name)
        return self.decide() if real is None and name not in ("function", "FunctionType", "LambdaType", "NoneType", "OrderedDict", "defaultdict") else \
            isinstance(value, real) if real is not None else value is None if name == "NoneType" else type(value) is Fn if name[-4:] in ("Type", "tion") else \
            type(value) is Default if name == "defaultdict" else False

    # -- methods ------------------------------------------------------------------------------------------------------------

    def done_by(self, of: Any, name: str, args: Any, named: Dict[str, Any]) -> Any:
        """of.name(...)"""
        kind = type(of)
        if getattr(args, "loose", False):
            if kind is list and name in ("append", "extend", "insert"):
                of.append(Thing())
            return Thing()
        try:
            if name in _BY_SIGN and kind in _SCALARS | _ROWS | _TABLES | {Bag, View, range}:
                return self.by_sign(of, name, args)
            if kind is View:
                return self.of_list(of.own, name, args, named) if of.own is not None else self.of_bag(self.bag(of.row()), name, args)
            if kind is str or kind is bytes or kind is bytearray:
                return self.of_text(of, name, args, named)
            if kind is list or kind is deque:
                return self.of_list(of, name, args, named)
            if kind in _TABLES:
                return self.of_table(of, name, args, named)
            if kind is Bag:
                return self.of_bag(of, name, args)
            if kind is tuple or kind is range:
                return self.of_list(list(of), name, args, named) if name in ("index", "count") else Thing()
            if kind in _NUMBERS:
                return self.of_number(of, name, args, named)
            if kind is Match:
                return self.in_match(of, name, args)
            if kind is Rx:
                return self.by_pattern(of, name, args, named)
            if kind is Buffer:
                return self.of_buffer(of, name, args)
            if kind is Flow:
                return self.of_flow(of, name, args)
            if kind is Shape:
                return self.of_shape(of, name, args, named)
            if kind is Names:
                return self.of_names(of, name, args)
            if kind is Thread:
                return self.in_thread(of) if name == "start" else self.call(of.fn, Args(of.args), of.named) and None if name == "run" else None if name in ("join", "setDaemon", "cancel") else Thing()
            if kind is Done:
                return of.value if name == "result" else Thing()
        except (IndexError, KeyError, ValueError, TypeError, AttributeError, OverflowError, UnicodeError, LookupError) as fault:
            return self.wrong(type(fault).__name__ if type(fault).__name__ in _ERRORS else "ValueError", *(one for one in fault.args if type(one) in _SCALARS))
        return Thing()

    def in_thread(self, one: Thread) -> None:
        """What goes wrong there stays there"""
        try:
            self.call(one.fn, Args(one.args), one.named)
        except Thrown:
            pass

    def by_sign(self, of: Any, name: str, args: Rows[Any]) -> Any:
        """(5).__add__(3), "a".__len__()"""
        how, first = _BY_SIGN[name], args[0] if args else None
        if how is None:
            if name == "__len__":
                return self.library("len", Args([of]), {})
            if name == "__contains__":
                return self.compared(ast.In, first, of)
            if name in ("__getitem__", "__getslice__"):
                return self.item(of, first)
            if name == "__setitem__":
                return self.set_item(of, first, args[1])
            if name == "__delitem__":
                return Thing() if type(first) is Thing or type(of) not in (list, bytearray, dict, Default, Count, Joined, deque) else of.__delitem__(first)
            if name[2:-2] in ("iter", "reversed", "str", "repr", "bool", "int", "float", "abs", "index"):
                return self.library({"index": "int"}.get(name[2:-2], name[2:-2]), Args([of]), {})
            if name == "__format__":
                return self.in_field(of, "", first)
            return self.wrong("AttributeError", Thing())
        sign, turned = how
        if sign in _ORDERS or sign in (ast.Eq, ast.NotEq):
            return self.compared(sign, of, first)
        return self.reckon(sign, first, of) if turned else self.reckon(sign, of, first) if name[2] != "i" or name == "__invert__" else self.grown(sign, of, first)

    def of_text(self, of: Any, name: str, args: Rows[Any], named: Dict[str, Any]) -> Any:
        args = [one.data if type(one) is Obj and one.data is not LACKS else one for one in args]
        if type(of) is bytearray and name in ("append", "extend", "insert", "pop", "remove", "reverse", "clear"):
            row = [self.listed(args[0]) if name == "extend" else one for one in args]
            return getattr(of, name)(*row) if self.plain(row) and len(of) < MOST_TEXT else Thing()
        if name == "join":
            row_ = self.listed(args[0]) if args else None
            if row_ is None:
                return Thing()
            row_ = [one.data if type(one) is Obj and one.data is not LACKS else one for one in row_]
            if any(type(one) is Thing for one in row_):
                return Thing()
            if sum(len(one) + len(of) for one in row_ if type(one) in (str, bytes, bytearray)) > MOST_TEXT or not self.plain(row_):
                return Thing() if self.plain(row_) else self.wrong("TypeError", Thing())
            return self.bounded(of.join(row_))
        if name == "format":
            given = Args(args)
            return self.by_fields(of, given, named) if type(of) is str else self.wrong("AttributeError", Thing())
        if name == "format_map":
            row__ = self.table(args[0])
            return Thing() if row__ is None else self.by_fields(of, [], row__)
        if name == "translate" and args and type(args[0]) is dict and type(of) is str:
            table = args[0]
            if not all(type(key) is int and type(one) in (str, int, type(None)) for key, one in table.items()) or sum(len(one) for one in table.values() if type(one) is str) > 2000:
                return Thing()
            return self.bounded(of.translate(table))
        if type(of) is not str and name in ("tobytes", "tolist", "release", "toreadonly"):
            return bytes(of) if name == "tobytes" else list(of) if name == "tolist" else None if name == "release" else of
        if name in ("encode", "decode"):
            if name == "encode" and type(of) is not str or name == "decode" and type(of) is str:
                return self.wrong("AttributeError", Thing())
            return self.by_code(of, name, *args, **named)
        if name not in jh_pytext.METHODS and name not in jh_pytext.ANSWERS and name not in ("maketrans", "fromhex", "hex"):
            return Thing() if hasattr(of, name) else self.wrong("AttributeError", Thing())
        if not self.plain(args) or not self.plain(list(named.values())):
            return Thing()
        if name in ("zfill", "center", "ljust", "rjust", "expandtabs") and any(type(one) is int and one * (len(of) + 1) > MOST_TEXT for one in args):
            return Thing()
        if name == "replace" and len(args) > 1 and type(args[0]) is type(of) and type(args[1]) is type(of) and (of.count(args[0]) + 1) * len(args[1]) > MOST_TEXT:
            return Thing()
        self.left -= len(of) >> 6
        got = getattr(of, name)(*args, **named)
        return got if type(got) not in (str, bytes) else self.bounded(got)

    def by_code(self, of: Any, name: str, encoding: Any = "utf-8", errors: Any = "strict") -> Any:
        """text.encode(how), and its way back"""
        if type(encoding) is not str or type(errors) is not str:
            return Thing()
        how = encoding.lower().replace("-", "_")
        if how in ("utf_8", "utf8", "ascii", "latin_1", "latin1", "utf_16", "utf_16_le", "utf_16_be", "utf_32", "utf_32_le", "utf_32_be", "utf_7", "unicode_escape", "raw_unicode_escape",
                   "cp037", "cp500", "cp437", "cp1252", "iso_8859_1", "utf_8_sig", "cp1026", "cp875", "cp1140", "punycode"):
            return self.bounded(getattr(of, name)(encoding, errors))
        return self.wrong("LookupError", Thing())

    def of_list(self, of: Any, name: str, args: Rows[Any], named: Dict[str, Any]) -> Any:
        self.left -= len(of) >> 6
        if name in ("append", "appendleft"):
            if len(of) >= MOST_ITEMS:
                raise Stop
            return getattr(of, name)(args[0])
        if name in ("extend", "extendleft"):
            row = self.listed(args[0])
            if row is None:
                return of.append(Thing())
            if len(of) + len(row) > MOST_ITEMS:
                raise Stop
            return getattr(of, name)(row)
        if name in ("insert", "rotate"):
            return getattr(of, name)(*args) if all(type(one) in (int, bool) for one in args[:1]) else None
        if name in ("pop", "popleft"):
            if args and type(args[0]) is not int:
                return Thing()
            return getattr(of, name)(*args)
        if name in ("reverse", "clear", "copy"):
            return getattr(of, name)()
        if name == "sort":
            row = self.in_order(list(of), named.get("key"), named.get("reverse", False))
            if row is not None:
                of[:] = row
            return None
        if name in ("index", "count", "remove"):
            if name == "count":
                return sum(self.equal(one, args[0]) for one in list(of))
            first, last = (args[1] if len(args) > 1 else 0), (args[2] if len(args) > 2 else len(of))
            if type(first) is not int or type(last) is not int:
                return Thing()
            at = next((i for i in range(*slice(first, last).indices(len(of))) if self.equal(of[i], args[0])), None)
            if at is None:
                return self.wrong("ValueError", Thing())
            if name == "remove":
                del of[at]
                return None
            return at
        return Thing()

    def in_order(self, row: Rows[Any], key: Any, turned: Any) -> Optional[Rows[Any]]:
        """sorted(row, key=...); None: the order is not known"""
        self.charge(len(row) >> 1)
        keys = [self.call(key, Args([one])) for one in row] if key is not None else row
        if keys and type(keys[0]) is Compared:
            return sorted(row, key=lambda one: Compared(self, one, keys[0].by), reverse=self.truth(turned))
        if any(type(one) is Obj and one.data is LACKS for one in keys):
            made = [Compared(self, one, None) for one in keys]
        else:
            made = [one.data if type(one) is Obj else one for one in keys]
            if not self.plain(made):
                return None
        try:
            order = sorted(range(len(row)), key=made.__getitem__, reverse=self.truth(turned))       # type: ignore[arg-type]
        except TypeError:
            self.wrong("TypeError", Thing())
            return None
        return [row[i] for i in order]

    def of_table(self, of: Any, name: str, args: Rows[Any], named: Dict[str, Any]) -> Any:
        self.left -= len(of) >> 6
        first = args[0] if args else None
        first = first.data if type(first) is Obj and type(first.data) in (str, int) else first
        if name in ("get", "pop", "setdefault"):
            if type(first) is Thing and first not in of:
                return Thing()
            if first in of:
                return of.pop(first) if name == "pop" else of[first]
            if any(type(one) is Thing for one in of):
                return Thing()
            if name == "setdefault":
                of[first] = args[1] if len(args) > 1 else None
                return of[first]
            return args[1] if len(args) > 1 else None if name == "get" else self.wrong("KeyError", first)
        if name in _VIEWS:
            return View(of, name.replace("view", "")) if name[:4] != "iter" else Flow(self.each(View(of, name[4:])))
        if name == "update":
            if type(of) is Count:
                for one, n in (self.counted(first) or {}).items() if args else ():
                    of[one] = of.get(one, 0) + n
                return None
            for one in args:
                got = self.table(one)
                rows = self.listed(one) if got is None else None
                if got is None and rows is None:
                    of[Thing()] = Thing()
                    continue
                for key, value in got.items() if got is not None else [self.pair(row) for row in rows or ()]:
                    of[key] = value
            of.update(named)
            return None
        if name == "copy":
            return copy.copy(of)
        if name == "clear":
            return of.clear()
        if name == "popitem":
            if not of:
                return self.wrong("KeyError", Thing())
            key = next(iter(of)) if named.get("last") is False or args and args[0] is False else next(reversed(of))
            return key, of.pop(key)
        if name == "fromkeys":
            row = self.listed(first)
            return Thing() if row is None else dict.fromkeys(row, args[1] if len(args) > 1 else None)
        if name == "has_key":
            return first in of
        if name == "move_to_end":
            value = of.pop(first)
            if named.get("last", args[1] if len(args) > 1 else True):
                of[first] = value
            else:
                rest = dict(of)
                of.clear()
                of[first] = value
                of.update(rest)
            return None
        if type(of) is Count:
            if name == "most_common":
                row = sorted(of.items(), key=lambda one: one[1], reverse=True) if self.plain(list(of.values())) else None
                return Thing() if row is None else row[:first] if type(first) is int else row
            if name == "elements":
                return Flow(iter([one for one, n in of.items() if type(n) is int for _ in range(min(n, 1000))]))
            if name == "total" and self.plain(list(of.values())):
                return sum(of.values())
            if name == "subtract":
                for one, n in (self.counted(first) or {}).items() if args else ():
                    of[one] = of.get(one, 0) - n
                return None
        if name == "__missing__" and type(of) is Default and of.make is not None:
            of[first] = self.call(of.make, Args())
            return of[first]
        return Thing()

    def pair(self, row: Any) -> Tuple[Any, Any]:
        got = self.listed(row)
        if got is None or len(got) != 2:
            raise _NotKnown
        return got[0], got[1]

    def of_bag(self, of: Bag, name: str, args: Rows[Any]) -> Any:
        items = of.items
        if name in ("add", "discard", "remove"):
            if name == "remove" and args[0] not in items:
                return self.wrong("KeyError", args[0])
            if name == "add":
                items[args[0]] = None
            else:
                items.pop(args[0], None)
            return None
        if name == "pop":
            return items.popitem()[0] if len(items) == 1 else self.wrong("KeyError", Thing()) if not items else Thing()
        if name == "clear":
            return items.clear()
        if name == "copy":
            return Bag(items, of.frozen)
        rows = [self.listed(one) for one in args]
        if any(one is None for one in rows):
            return Thing()
        if name in ("union", "update", "intersection", "difference", "symmetric_difference", "intersection_update", "difference_update", "symmetric_difference_update"):
            made: Any = of
            for one in rows:
                made = self.reckon({"un": ast.BitOr, "up": ast.BitOr, "in": ast.BitAnd, "di": ast.Sub, "sy": ast.BitXor}[name[:2]], made, Bag(one or ()))
            if name[-6:] == "update":
                of.items = made.items
                return None
            return Bag(made.items, of.frozen)
        if name in ("issubset", "issuperset", "isdisjoint"):
            return getattr(set(items), name)(set(rows[0] or ()))
        return Thing()

    def of_number(self, of: Any, name: str, args: Rows[Any], named: Dict[str, Any]) -> Any:
        if type(of) is float:
            return getattr(of, name)() if name in ("is_integer", "hex", "as_integer_ratio") else Thing()
        if name == "to_bytes" and self.plain(args) and all(type(one) in (int, str, bool) and (type(one) is not int or one < MOST_TEXT) for one in (*args, *named.values())):
            given = dict(zip(("length", "byteorder"), args), **named)
            return int(of).to_bytes(given.pop("length", 1), given.pop("byteorder", "big"), **given)
        return getattr(of, name)() if name in ("bit_length", "conjugate", "bit_count", "as_integer_ratio") and hasattr(of, name) else of if name in ("__int__", "__index__") else Thing()

    def of_flow(self, of: Flow, name: str, args: Rows[Any]) -> Any:
        if name in ("__next__", "send", "__anext__", "next"):
            try:
                got = of.send(args[0] if args else None)
                return Done(got) if name == "__anext__" else got
            except StopIteration as end:
                return self.wrong("StopIteration", *(() if end.value is None else (end.value,)))
        if name == "__iter__":
            return of
        if name == "close":
            of.it = iter(())
            return None
        if name == "throw" and hasattr(of.it, "throw"):
            value = args[0] if args else Thing()
            try:
                return of.it.throw(Thrown(self.call(value, Args()) if type(value) in (Class, Known) else value))
            except StopIteration:
                return self.wrong("StopIteration")
        return Thing()

    def of_buffer(self, of: Buffer, name: str, args: Rows[Any]) -> Any:
        first = args[0] if args else None
        if name == "close":
            of.shut = True
            return None
        if of.shut:
            return self.wrong("ValueError", "I/O operation on closed file")
        if name in ("readable", "writable", "seekable"):
            return True
        if name in ("write", "writelines"):
            rows = [first] if name == "write" else self.listed(first)
            for one in rows or [Thing()]:
                if type(one) is not type(of.text) or len(of.text) + len(one) > MOST_TEXT:
                    if type(of.text) is Thing or type(one) is Thing:
                        of.text = Thing()
                        return Thing()
                    return self.wrong("TypeError", Thing())
                of.text, of.at = of.text[:of.at] + one + of.text[of.at + len(one):], of.at + len(one)
            return len(first) if name == "write" else None
        if type(of.text) is Thing:
            return Thing()
        if name in ("getvalue", "getbuffer"):
            return of.text
        if name in ("read", "readline", "readlines"):
            rest = of.text[of.at:]
            size = first if type(first) is int and first >= 0 else len(rest)
            if name == "readlines":
                of.at = len(of.text)
                return rest.splitlines(True)
            got = rest[:size] if name == "read" else (rest.splitlines(True) or [rest])[0][:size]
            of.at += len(got)
            return got
        if name == "seek":
            of.at = len(of.text) if len(args) > 1 and args[1] == 2 else first if type(first) is int else 0
            return of.at
        if name == "tell":
            return of.at
        if name == "truncate":
            of.text = of.text[:first if type(first) is int else of.at]
            return len(of.text)
        return None if name == "flush" else Thing()

    def of_shape(self, of: Shape, name: str, args: Rows[Any], named: Dict[str, Any]) -> Any:
        if name not in ("substitute", "safe_substitute"):
            return Thing()
        table = {**(self.table(args[0]) or {} if args else {}), **named}
        said = {key: self.text_of(one) for key, one in table.items()}
        if any(said.get(key, "") is None for key in jh_pytext.template_names(of.template)):
            return Thing()
        try:
            return self.bounded(getattr(string.Template(of.template), name)({key: one for key, one in said.items() if one is not None}))
        except (KeyError, ValueError) as fault:
            return self.wrong(type(fault).__name__, *fault.args)

    def of_names(self, of: Names, name: str, args: Rows[Any]) -> Any:
        if name in ("get", "__getitem__", "pop"):
            got = self.find(of.of, args[0]) if args else LACKS
            return got if got is not LACKS else args[1] if len(args) > 1 else None if name == "get" else self.wrong("KeyError", args[0] if args else None)
        if name == "update" and args:
            for key, one in (self.table(args[0]) or {}).items():
                self.set_item(of, key, one)
            return None
        rows = self.names_of(of.of)
        return [*rows] if name == "keys" else [self.attr(of.of, one) for one in rows] if name == "values" else [(one, self.attr(of.of, one)) for one in rows] if name == "items" else Thing()

    # -- patterns -----------------------------------------------------------------------------------------------------------

    def rx(self, said: Any, flags: Any = 0) -> Any:
        if type(said) is Rx:
            return said
        if type(said) not in (str, bytes) or type(flags) is not int:
            return Thing()
        try:
            return Rx(jh_pytext.pattern_of(jh_pytext.held(said), flags), said)
        except jh_pytext.Unknown:
            return Thing()

    def by_pattern(self, rx: Rx, name: str, args: Rows[Any], named: Dict[str, Any]) -> Any:
        """re.compile(...).sub(...), findall, match ..."""
        order = ("repl", "string", "count") if name in ("sub", "subn") else ("string", "maxsplit") if name == "split" else ("string",)
        given = dict(zip(order, args), **named)
        text = given.get("string")
        text = text.data if type(text) is Obj else text
        if type(text) not in (str, bytes) or len(text) > MOST_TEXT:
            return Thing()
        self.left -= 2 + (len(text) >> 5)
        try:
            held = jh_pytext.held(text)
            if name in ("sub", "subn"):
                by, most = given.get("repl"), given.get("count", 0)
                if type(most) is not int:
                    return Thing()
                if type(by) not in (str, bytes) or type(by) is Obj:
                    return self.replaced_by(rx, by, text, held, most, name)
                got = jh_pytext.by_pattern(name, rx.raw, [jh_pytext.held(by), held], {"count": most})
            else:
                got = jh_pytext.by_pattern(name, rx.raw, [held, *args[1:]] if name == "split" else [held], {key: one for key, one in named.items() if key != "string"})
        except jh_pytext.Unknown:
            return Thing()
        if got is ...:
            return Thing()
        if got is None:
            return self.wrong("ValueError", Thing())
        if name in ("match", "search", "fullmatch"):
            return None if got is jh_pytext.NOTHING else Match(got, text, rx)
        if name == "finditer":
            return Flow(iter([Match(one, text, rx) for one in got]))
        back = self.back(got, type(text) is bytes)
        return tuple(back) if name == "subn" else back

    def back(self, value: Any, raw: bool) -> Any:
        if isinstance(value, str):
            return jh_pytext.letters_of(value).encode("latin-1") if raw else value
        return [tuple(self.back(part, raw) for part in one) if isinstance(one, list) else self.back(one, raw) for one in value] if isinstance(value, list) else value if type(value) is int else None

    def replaced_by(self, rx: Rx, by: Any, text: Any, held: str, most: int, name: str) -> Any:
        """re.sub(pattern, function, text)"""
        found = jh_pytext.places(rx.raw, held, most)
        if found is ... or type(by) is Thing:
            return Thing()
        out, at = [], 0
        for one in found:
            said = self.call(by, Args([Match(one, text, rx)]))
            said = said.data if type(said) is Obj else said
            if type(said) is not type(text):
                return Thing()
            out += [text[at:one[jh_pytext.BEGINS]], said]
            at = one[jh_pytext.ENDS]
        got = self.bounded(type(text)().join([*out, text[at:]]))
        return (got, len(found)) if name == "subn" else got

    def in_match(self, of: Match, name: str, args: Rows[Any]) -> Any:
        raw, found = type(of.text) is bytes, of.found
        begin, end = found[jh_pytext.BEGINS], found[jh_pytext.ENDS]
        if name in ("group", "__getitem__"):
            out = []
            for one in args or [0]:
                if type(one) not in (str, int) or str(one) not in found:
                    return Thing() if type(one) is Thing else self.wrong("IndexError", "no such group")
                out.append(self.back(found[str(one)], raw) if found[str(one)] is not jh_pytext.NOTHING else None)
            return out[0] if len(out) == 1 else tuple(out)
        rows = {key: self.back(one, raw) if one is not jh_pytext.NOTHING else args[0] if args else None for key, one in found.items() if key not in (jh_pytext.BEGINS, jh_pytext.ENDS)}
        if name == "groups":
            return tuple(rows[key] for key in sorted((key for key in rows if key.isdigit() and key != "0"), key=int))
        if name == "groupdict":
            return {key: one for key, one in rows.items() if not key.isdigit()}
        if name in ("start", "end", "span") and (not args or args[0] == 0):
            return begin if name == "start" else end if name == "end" else (begin, end)
        return Thing()

    # -- the functions of the language --------------------------------------------------------------------------------------

    def library(self, name: str, args: Any, named: Dict[str, Any]) -> Any:
        if getattr(args, "loose", False):
            return Thing()
        does = _DOES.get(name)
        try:
            if does is not None:
                self.charge(sum(len(one) for one in args if type(one) is str) >> 8)
                return does(self, args, named)
            if name in _ERRORS:
                return self.instance(self.of_error(name), args, {})
            given = [one.data if type(one) is Obj and one.data is not LACKS else one for one in args]
            head, _, last = name.rpartition(".")
            if head in _TYPES and given:                            # str.join("", row)
                return self.done_by(given[0], last, Args(given[1:]), named) if last not in ("fromhex", "maketrans", "from_bytes", "fromkeys") else self.of_type(name, given, named)
            real = jh_pytext._FUNCTIONS.get(name)
            if real is None:
                return Thing()
            if not self.plain(given) or not self.plain(list(named.values())):
                return Thing() if not any(type(one) in (Flow, Bag, View) for one in given) else self.library(name, Args(self.listed(one) if type(one) in (Flow, Bag, View) else one for one in given), named)
            got = real(*given, **named)
            if type(got) in (str, bytes, bytearray):
                return self.bounded(got)
            return got if self.plain(got) else Thing()
        except (Stop, Thrown, _NotKnown, StopIteration, RecursionError):
            raise
        except jh_pytext.Unknown:
            return Thing()
        except Exception as fault:                                  # (a wrong argument: the program would stop as well)
            kind = type(fault).__name__
            return self.wrong(kind if kind in _ERRORS else "ValueError", *(one for one in fault.args if type(one) in _SCALARS))

    def of_type(self, name: str, given: Rows[Any], named: Dict[str, Any]) -> Any:
        """str.maketrans(...), bytes.fromhex(...), dict.fromkeys(...)"""
        if name in ("dict.fromkeys", "collections.OrderedDict.fromkeys"):
            row = self.listed(given[0])
            return Thing() if row is None else dict.fromkeys(row, given[1] if len(given) > 1 else None)
        if name not in ("str.maketrans", "bytes.maketrans", "bytes.fromhex", "bytearray.fromhex", "int.from_bytes") or not self.plain(given):
            return Thing()
        head, _, last = name.rpartition(".")
        return getattr(_TYPES[head], last)(*given, **named)

    def counted(self, value: Any) -> Optional[Dict[Any, int]]:
        """Counter(value)"""
        table = self.table(value)
        if table is not None:
            return table
        row = self.listed(value)
        if row is None:
            return None
        out = Count()
        for one in row:
            out[one] = out.get(one, 0) + 1
        return out

    def next_of(self, args: Rows[Any]) -> Any:
        """next(it), next(it, other)"""
        one = args[0]
        if type(one) is Obj and one.cls.look("__next__") is not LACKS:
            if len(args) < 2:
                return self.call(Bound(one.cls.look("__next__"), one), Args())
            return next(self.by_next(one), args[1])
        if type(one) is not Flow:
            return Thing()
        try:
            return one.send(None)
        except StopIteration as end:
            return args[1] if len(args) > 1 else self.wrong("StopIteration", *(() if end.value is None else (end.value,)))

    def most_of(self, args: Any, named: Dict[str, Any], greatest: bool) -> Any:
        """max(...), min(...)"""
        row = self.listed(args[0]) if len(args) == 1 else list(args)
        if row is None:
            return Thing()
        if not row:
            return named["default"] if "default" in named else self.wrong("ValueError", Thing())
        order = self.in_order(row, named.get("key"), greatest)
        return Thing() if order is None else order[0]

    def deep_copy(self, value: Any, met: Dict[int, Any], deep: bool) -> Any:
        """copy.copy(x), copy.deepcopy(x)"""
        kind = type(value)
        if id(value) in met:
            return met[id(value)]
        self.charge(1)
        if kind is Obj:
            does = value.cls.look("__deepcopy__" if deep else "__copy__")
            if does is not LACKS:
                return self.call(Bound(does, value), Args([Thing()] if deep else []))
            made: Any = Obj(value.cls, value.data)
            met[id(value)] = made
            made.fields = {key: self.deep_copy(one, met, True) if deep else one for key, one in value.fields.items()}
            made.data = self.deep_copy(value.data, met, deep) if value.data is not LACKS else LACKS
        elif kind is list or kind is deque:
            made = met[id(value)] = kind()
            made.extend([self.deep_copy(one, met, True) for one in value] if deep else value)
        elif kind in _TABLES:
            made = met[id(value)] = copy.copy(value)
            for key in value if deep else ():
                made[key] = self.deep_copy(value[key], met, True)
        elif kind is tuple:
            made = tuple(self.deep_copy(one, met, True) for one in value) if deep else value
        elif kind is Bag:
            made = Bag(value.items, value.frozen)
        elif kind is bytearray:
            made = bytearray(value)
        else:
            made = value
        return made

    def type_of(self, args: Any, named: Dict[str, Any]) -> Any:
        if len(args) == 3:
            table = self.table(args[2])
            if type(args[0]) is not str or table is None or type(args[1]) is not tuple:
                return Thing()
            made = self.class_of(args[0], args[1], table, None)
            for one in table.values():
                if type(one) is Fn and one.owner is None:
                    one.owner = made
            return made
        value = args[0]
        if type(value) is Obj:
            return value.cls
        if type(value) is Class:
            return value.meta or Known("type")
        return Thing() if type(value) in (Thing, Flow, Method) else Known("function") if type(value) is Fn else self.find(value, "__class__")

    def as_dataclass(self, cls: Any, named: Optional[Dict[str, Any]] = None) -> Any:
        if type(cls) is Class:
            rows: Dict[str, Tuple[Any, str]] = {}
            for one in reversed(cls.mro):
                by_name = named is not None and named.get("kw_only") is True and one is cls
                for name, noted in one.fields.get("__annotations__", {}).items():
                    kind, value = _kind_noted(noted[0]) if type(noted) is tuple else "", one.fields.get(name, LACKS)
                    said = value.named if type(value) is Partial and type(value.fn) is Known and value.fn.name == "dataclasses.field" else {}
                    if kind == "KW_ONLY":
                        by_name = True
                    elif kind != "ClassVar":
                        rows[name] = value, "handed on" if kind == "InitVar" else "not" if said.get("init") is False else "named" if said.get("kw_only", by_name) is True else ""
            cls.rows = [(name, value) for name, (value, how) in rows.items() if how != "handed on"]
            cls.frozen = cls.frozen or named is not None and named.get("frozen") is True
            cls.asks = sorted([(name, value, how) for name, (value, how) in rows.items()], key=lambda row: row[2] == "named")
        return cls

    def named_tuple(self, args: Any, named: Dict[str, Any]) -> Any:
        """collections.namedtuple("P", "a b")"""
        names = args[1] if len(args) > 1 else named.get("field_names", ())
        row = names.replace(",", " ").split() if type(names) is str else self.listed(names)
        if row is None or type(args[0]) is not str:
            return Thing()
        made = Class(args[0], [], {})
        made.kind = "NamedTuple"
        given = self.listed(named.get("defaults", ())) or []
        made.rows = [(name, given[i - len(row) + len(given)] if i >= len(row) - len(given) else LACKS) for i, name in
                     enumerate(one if type(one) is str else self.listed(one)[0] if self.listed(one) else "" for one in row)]            # type: ignore[index]
        return made

    def sum_of(self, args: Any, named: Dict[str, Any]) -> Any:
        row = self.listed(args[0])
        if row is None:
            return Thing()
        got = args[1] if len(args) > 1 else named.get("start", 0)
        for one in row:
            got = self.reckon(ast.Add, got, one)
        return got

    def mapped(self, args: Any) -> Any:
        """map(f, x, y)"""
        rows = [self.each(one) for one in args[1:]]
        if any(one is None for one in rows):
            self.call(args[0], Args(Thing() for _ in rows))
            return Thing()
        return Flow(self.call(args[0], Args(one)) for one in zip(*rows))        # type: ignore[arg-type]

    def over(self, args: Any, do: Callable[..., Iterable[Any]]) -> Any:
        """do(...) of all of them, each as what can be gone through"""
        rows = [self.each(one) for one in args]
        return Thing() if any(one is None for one in rows) else Flow(iter(do(*rows)))

    def reduced(self, args: Any) -> Any:
        row = self.listed(args[1])
        if row is None:
            return Thing()
        if len(args) < 3 and not row:
            return self.wrong("TypeError", Thing())
        got, rest = (args[2], row) if len(args) > 2 else (row[0], row[1:])
        for one in rest:
            got = self.call(args[0], Args([got, one]))
        return got

    def by_dots(self, of: Any, names: str) -> Any:
        """operator.attrgetter("a.b")"""
        for name in names.split("."):
            of = self.attr(of, name)
        return of

    def from_dice(self, name: str, args: Any, named: Dict[str, Any]) -> Any:
        """random.choice(...): known when random.seed(5) was called before, or when there is only one"""
        if name == "seed":
            self.dice = random.Random(args[0]) if args and type(args[0]) in (int, str, bytes, bytearray) else None
            return None
        row = self.listed(args[0]) if args and name in ("choice", "choices", "sample", "shuffle") else None
        if self.dice is None or args and not self.plain(row if row is not None else args[0]) and name not in ("choice", "shuffle", "sample"):
            return row[0] if name == "choice" and row and len(row) == 1 else Thing()
        if name in ("choice", "shuffle", "sample", "choices"):
            if row is None:
                return Thing()
            order = list(range(len(row)))
            if name == "shuffle":
                self.dice.shuffle(order)
                if type(args[0]) is list:
                    args[0][:] = [row[i] for i in order]
                return None
            got = getattr(self.dice, name)(order, *args[1:], **named)
            return row[got] if name == "choice" else [row[i] for i in got]
        return getattr(self.dice, name)(*args, **named) if self.plain(list(args)) and name in ("random", "randint", "randrange", "uniform", "getrandbits", "randbytes") else Thing()


def _in_a_heap(name: str) -> Any:
    """heapq.heappush(heap, x), bisect.insort(names, x): these change the list that they are given"""
    def do(run: "PyRun", args: Any, named: Dict[str, Any]) -> Any:
        real = getattr(heapq if hasattr(heapq, name) else bisect, name)
        row = args[0] if args else None
        if type(row) is not list or named or not run.plain(row) or not run.plain(list(args[1:])):
            if type(row) is list:                                   # (in some order that nobody knows)
                row[:] = [Thing() for _ in range(len(row) + (name[:8] == "heappush" and len(name) == 8 or name[:6] == "insort") - (name == "heappop"))]
            return Thing()
        run.charge(len(row) // 8)
        return real(row, *args[1:])
    return do


def _of_a_heap(name: str) -> Any:
    def do(run: "PyRun", args: Any, named: Dict[str, Any]) -> Any:
        rows = run.listed(args[1])
        return getattr(heapq, name)(args[0], rows) if not named and run.plain(rows) else Thing()
    return do


def _packed_into(run: "PyRun", args: Any, named: Dict[str, Any]) -> Any:
    form, data, begin, *values = args
    if type(data) is not bytearray or type(begin) is not int or not run.plain([form, *values]):
        if type(data) is bytearray:
            raise _NotKnown()
        return Thing()
    struct.pack_into(form, data, begin, *values)
    return None


class Compared:
    """An object whose own functions say which of two comes first"""
    __slots__ = ("run", "one", "by")

    def __init__(self, run: PyRun, one: Any, by: Any) -> None:
        self.run, self.one, self.by = run, one, by

    def __lt__(self, other: "Compared") -> bool:
        if self.by is not None:
            got = self.run.call(self.by, Args([self.one, other.one]))
            return type(got) in _NUMBERS and got < 0
        return self.run.truth(self.run.compared(ast.Lt, self.one, other.one))


_SIGNS: Dict[type, str] = {ast.Add: "add", ast.Sub: "sub", ast.Mult: "mul", ast.Mod: "mod", ast.BitOr: "or", ast.BitAnd: "and", ast.BitXor: "xor", ast.RShift: "rshift",
                           ast.LShift: "lshift", ast.MatMult: "matmul", ast.Div: "truediv", ast.FloorDiv: "floordiv", ast.Pow: "pow"}
_ORDERS: Dict[type, Tuple[str, str, Callable[[Any, Any], Any]]] = {
    ast.Lt: ("__lt__", "__gt__", operator.lt), ast.LtE: ("__le__", "__ge__", operator.le), ast.Gt: ("__gt__", "__lt__", operator.gt), ast.GtE: ("__ge__", "__le__", operator.ge)}
_BY_SIGN: Dict[str, Optional[Tuple[type, bool]]] = {
    **{"__%s%s__" % (way, name): (sign, way == "r") for sign, name in _SIGNS.items() for way in ("", "r", "i")},
    "__lt__": (ast.Lt, False), "__le__": (ast.LtE, False), "__gt__": (ast.Gt, False), "__ge__": (ast.GtE, False), "__eq__": (ast.Eq, False), "__ne__": (ast.NotEq, False),
    **dict.fromkeys(("__len__", "__contains__", "__getitem__", "__setitem__", "__delitem__", "__iter__", "__reversed__", "__str__", "__repr__", "__format__", "__bool__", "__int__", "__index__",
                     "__float__", "__abs__"))}
_SAME = {"unicode": "str", "unichr": "chr", "xrange": "range", "reduce": "functools.reduce", "cPickle": "pickle", "_pickle": "pickle", "StringIO": "io", "io.StringIO.StringIO": "io.StringIO",
         "posix.system": "os.system", "posix.popen": "os.popen", "codecs.getdecoder": "codecs.getdecoder", "ntpath": "os.path", "posixpath": "os.path"}


def _text(run: PyRun, args: Any, named: Dict[str, Any]) -> Any:
    if not args:
        return "" if not named else Thing()
    if len(args) + len(named) > 1:
        return run.by_code(args[0], "decode", *args[1:], **named) if type(args[0]) in (bytes, bytearray) else run.wrong("TypeError", Thing())
    got = run.text_of(args[0])
    return Thing() if got is None else run.bounded(got)


def _raw(kind: type) -> Callable[[PyRun, Any, Dict[str, Any]], Any]:
    def one(run: PyRun, args: Any, named: Dict[str, Any]) -> Any:
        if not args:
            return kind()
        first = args[0].data if type(args[0]) is Obj and args[0].data is not LACKS else args[0]
        if type(first) is str:
            got = run.by_code(first, "encode", *args[1:], **named) if len(args) + len(named) > 1 else run.wrong("TypeError", Thing())
            return kind(got) if type(got) is bytes else got
        if type(first) in _NUMBERS:
            return kind(first) if first <= MOST_TEXT else Thing()
        row = first if type(first) in (bytes, bytearray) else run.listed(first)
        return Thing() if row is None or not run.plain(row if type(row) is list else []) else kind(row)
    return one


def _number(kind: Any) -> Callable[[PyRun, Any, Dict[str, Any]], Any]:
    def one(run: PyRun, args: Any, named: Dict[str, Any]) -> Any:
        if not args:
            return kind()
        first = args[0]
        if type(first) is Obj:
            does = first.cls.look("__int__" if kind is int else "__float__")
            if does is not LACKS:
                return run.call(Bound(does, first), Args())
            first = first.data
        given = [first, *args[1:]]
        got = kind(*given, **named) if run.plain(given) and run.plain(list(named.values())) else Thing()
        return got if type(got) is not float or math.isfinite(got) else Thing()
    return one


def _rows(kind: Any) -> Callable[[PyRun, Any, Dict[str, Any]], Any]:
    def one(run: PyRun, args: Any, named: Dict[str, Any]) -> Any:
        row = run.listed(args[0]) if args else []
        return Thing() if row is None else kind(row) if kind is not Bag else run.bag(row)
    return one


def _long_row(run: PyRun, args: Any, named: Dict[str, Any]) -> Any:
    """collections.deque(row, most)"""
    row = run.listed(args[0]) if args else run.listed(named["iterable"]) if "iterable" in named else []
    most = args[1] if len(args) > 1 else named.get("maxlen")
    return deque(row, most) if row is not None and (most is None or type(most) is int and most >= 0) else Thing()


def _table(run: PyRun, args: Any, named: Dict[str, Any]) -> Any:
    out: Dict[Any, Any] = {}
    if args:
        got = run.table(args[0])
        rows = run.listed(args[0]) if got is None else None
        if got is None and rows is None:
            return Thing()
        out = got if got is not None else dict(run.pair(row) for row in rows or ())
    out.update(named)
    return out


def _default(run: PyRun, args: Any, named: Dict[str, Any]) -> Any:
    out = Default()
    out.make = args[0] if args else None
    more = _table(run, args[1:], named)
    if type(more) is Thing:
        return more
    out.update(more)
    return out


def _get(run: PyRun, args: Any, named: Dict[str, Any]) -> Any:
    if type(args[1]) is Obj:
        args = [args[0], args[1].data, *args[2:]]
    if len(args) > 2:
        run.guarded += 1
        try:
            got = run.find(args[0], args[1])
        except Thrown as thrown:
            if type(thrown.value) is Obj and run.of_error("AttributeError") in thrown.value.cls.mro:
                return args[2]
            raise
        finally:
            run.guarded -= 1
        return args[2] if got is LACKS else got
    return run.attr(args[0], args[1]) if type(args[1]) is str else Thing()


def _has(run: PyRun, args: Any, named: Dict[str, Any]) -> Any:
    if type(args[0]) is Thing or type(args[1]) is not str:
        return Thing()
    run.guarded += 1
    try:
        return run.find(args[0], args[1]) is not LACKS
    except Thrown:
        return False
    finally:
        run.guarded -= 1


def _length(run: PyRun, args: Any, named: Dict[str, Any]) -> Any:
    one = args[0]
    if type(one) is Obj:
        does = one.cls.look("__len__")
        if does is not LACKS:
            return run.call(Bound(does, one), Args())
        one = tuple(one.fields.get(name) for name, _ in one.cls.rows or ()) if one.cls.kind == "NamedTuple" else one.data
    if type(one) is Bag or type(one) is View:
        return len(one.items if type(one) is Bag else one.row())
    if type(one) is Class and one.kind[:4] == "enum":
        return len(one.values)
    return len(one) if type(one) in (str, bytes, bytearray, range) or type(one) in _ROWS or type(one) in _TABLES else Thing() if type(one) in (Thing, Known, Names) else run.wrong("TypeError", Thing())


def _iter(run: PyRun, args: Any, named: Dict[str, Any]) -> Any:
    if len(args) > 1:
        def until() -> Iterator[Any]:
            for _ in range(MOST_ITEMS):
                got = run.call(args[0], Args())
                if run.equal(got, args[1]):
                    return
                yield got
        return Flow(until())
    if type(args[0]) is Obj and args[0].cls.look("__next__") is not LACKS and args[0].cls.look("__iter__") is not LACKS:
        return run.call(Bound(args[0].cls.look("__iter__"), args[0]), Args())
    row = run.each(args[0])
    return Thing() if row is None else row if type(row) is Flow else Flow(row)


def _turned(run: PyRun, args: Any, named: Dict[str, Any]) -> Any:
    one = args[0]
    if type(one) is Obj and one.cls.look("__reversed__") is not LACKS:
        return run.call(Bound(one.cls.look("__reversed__"), one), Args())
    row = run.listed(one)
    return Thing() if row is None else Flow(iter(row[::-1]))


def _sorted(run: PyRun, args: Any, named: Dict[str, Any]) -> Any:
    row = run.listed(args[0])
    got = None if row is None else run.in_order(row, named.get("key"), named.get("reverse", False))
    return Thing() if got is None else got


def _every(run: PyRun, args: Any, named: Dict[str, Any], want: bool) -> Any:
    row = run.each(args[0])
    if row is None:
        return Thing()
    for one in row:
        if run.truth(one) is not want:
            return not want
    return want


def _kept(run: PyRun, args: Any, named: Dict[str, Any], want: bool = True) -> Any:
    row = run.each(args[1])
    if row is None:
        run.call(args[0], Args([Thing()]))
        return Thing()
    return Flow(one for one in row if run.truth(one if args[0] is None else run.call(args[0], Args([one]))) is want)


def _set_field(run: PyRun, args: Any, named: Dict[str, Any]) -> None:
    run.set_attr(args[0], args[1].data if type(args[1]) is Obj else args[1], args[2])


def _brought(run: PyRun, args: Any, named: Dict[str, Any]) -> Any:
    """__import__("os"): the first part of the name, unless it is said what is wanted of it"""
    name = args[0] if args else named.get("name")
    name = name.data if type(name) is Obj else name
    if type(name) is not str:
        return Thing()
    return run.module(name if named.get("fromlist", args[3] if len(args) > 3 else None) else name.split(".")[0])


def _by_name(run: PyRun, args: Any, named: Dict[str, Any]) -> Any:
    """pydoc.locate("os.system"), pkgutil.resolve_name("os:system")"""
    if type(args[0]) is not str:
        return Thing()
    head, _, rest = args[0].replace(":", ".").partition(".")
    of = run.module(head) if head not in _BUILTINS else Known(head)
    return run.by_dots(of, rest) if rest else of


def _run_all(run: PyRun, args: Any, named: Dict[str, Any]) -> Any:
    return Done([run.plainly(one) for one in args])


def _items_of(run: PyRun, args: Any, named: Dict[str, Any]) -> Any:
    keys = list(args)
    return Does(lambda given, _: run.item(given[0], keys[0]) if len(keys) == 1 else tuple(run.item(given[0], key) for key in keys))


def _fields_of(run: PyRun, args: Any, named: Dict[str, Any]) -> Any:
    names = list(args)
    if not all(type(one) is str for one in names):
        return Thing()
    return Does(lambda given, _: run.by_dots(given[0], names[0]) if len(names) == 1 else tuple(run.by_dots(given[0], name) for name in names))


def _sign(sign: type) -> Callable[[PyRun, Any, Dict[str, Any]], Any]:
    return lambda run, args, named: run.compared(sign, args[0], args[1]) if sign in _ORDERS or sign in (ast.Eq, ast.NotEq, ast.Is, ast.IsNot) else run.reckon(sign, args[0], args[1])


def _re(name: str) -> Callable[[PyRun, Any, Dict[str, Any]], Any]:
    places = 4 if name in ("sub", "subn") else 3 if name == "split" else 2

    def one(run: PyRun, args: Any, named: Dict[str, Any]) -> Any:
        named = dict(named)
        flags = named.pop("flags", args[places] if len(args) > places else 0)
        rx = run.rx(args[0] if args else named.pop("pattern", None), flags)
        return run.by_pattern(rx, name, args[1:places], named) if type(rx) is Rx else Thing()
    return one


def _written(run: PyRun, args: Any, named: Dict[str, Any]) -> Any:
    """json.dumps(...)"""
    if not run.plain(args[0]) or not run.plain(list(named.values())) or set(named) - {"separators", "indent", "ensure_ascii", "sort_keys"} or named.get("indent") not in (None, 0, 1, 2, 4, 8):
        return Thing()
    return run.bounded(json.dumps(args[0], **named))


def _coded(way: str) -> Callable[[PyRun, Any, Dict[str, Any]], Any]:
    def one(run: PyRun, args: Any, named: Dict[str, Any]) -> Any:
        said = dict(zip(("encoding", "errors"), args[1:]), **named)
        if type(args[0]) not in (str, bytes, bytearray) or not all(type(value) is str for value in said.values()):
            return Thing()
        got = jh_pytext.function("codecs." + way, [jh_pytext.held(args[0]), *said.values()] if list(said) in (["encoding"], ["encoding", "errors"]) else [jh_pytext.held(args[0])])
        if got is ... or got is None or not isinstance(got, str):
            return Thing() if got is not None else run.wrong("ValueError", Thing())
        return jh_pytext.letters_of(got).encode("latin-1") if jh_pytext.is_bytes(got) else got
    return one


def _path(do: Callable[..., Any]) -> Callable[[PyRun, Any, Dict[str, Any]], Any]:
    return lambda run, args, named: do(*args) if all(type(one) is str for one in args) else Thing()


def _accumulated(run: PyRun, args: Any, named: Dict[str, Any]) -> Any:
    row = run.each(args[0])
    by = args[1] if len(args) > 1 else named.get("func")
    if row is None:
        return Thing()
    more = {"initial": named["initial"]} if named.get("initial") is not None else {}
    return Flow(itertools.accumulate(row, (lambda a, b: run.reckon(ast.Add, a, b)) if by is None else lambda a, b: run.call(by, Args([a, b])), **more))


def _some(run: PyRun, args: Any, named: Dict[str, Any]) -> Any:
    row = run.each(args[0])
    return Flow(itertools.islice(row, *args[1:])) if row is not None and all(one is None or type(one) is int for one in args[1:]) else Thing()


def _grouped(run: PyRun, args: Any, named: Dict[str, Any]) -> Any:
    row, by = run.listed(args[0]), args[1] if len(args) > 1 else named.get("key")
    if row is None:
        return Thing()
    out: Rows[Any] = []
    for one in row:
        key = one if by is None else run.call(by, Args([one]))
        if out and run.equal(out[-1][0], key):
            out[-1][1].append(one)
        else:
            out.append((key, [one]))
    return Flow(iter([(key, Flow(iter(inner))) for key, inner in out]))


def _same(run: PyRun, args: Any, named: Dict[str, Any]) -> Any:
    return args[0] if args else Thing()


def _clean(said: Any) -> Any:
    """inspect.cleandoc"""
    if type(said) is not str:
        return Thing()
    rows = said.expandtabs().split("\n")
    margin = min((len(row) - len(row.lstrip(" ")) for row in rows[1:] if row.strip()), default=0)
    rows = [rows[0].lstrip(" "), *(row[margin:] for row in rows[1:])]
    while rows and not rows[-1]:
        rows.pop()
    while rows and not rows[0]:
        rows.pop(0)
    return "\n".join(rows)


def _doc_of(run: PyRun, of: Any) -> Any:
    """inspect.getdoc"""
    said = run.of_function(of, "__doc__") if type(of) is Fn else of.fields.get("__doc__") if type(of) is Class else Thing()
    return _clean(said) if type(said) is str else Thing()


def _wrapper(run: PyRun, args: Any, named: Dict[str, Any]) -> Any:
    """functools.wraps(f), lru_cache(maxsize=5): what they give hands on the function that it is given"""
    return Does(lambda given, _: given[0] if given else Thing())


def _wraps(run: PyRun, args: Any, named: Dict[str, Any]) -> Any:
    of = args[0] if args else None

    def one(given: Any, _: Any) -> Any:
        fn = given[0]
        if type(fn) is Fn and type(of) in (Fn, Known):
            fn.name = of.name.rpartition(".")[2]
            fn.fields["__wrapped__"] = of
            if type(of) is Fn:
                fn.fields.update(of.fields)
        return fn
    return Does(one)


def _dataclass(run: PyRun, args: Any, named: Dict[str, Any]) -> Any:
    return run.as_dataclass(args[0], named) if args else Does(lambda given, _: run.as_dataclass(given[0], named))


def _namespace(run: PyRun, args: Any, named: Dict[str, Any]) -> Any:
    made = Obj(Class("SimpleNamespace", [], {}))
    made.fields = {**(run.table(args[0]) or {} if args else {}), **named}
    return made


def _bags(run: PyRun, args: Any, named: Dict[str, Any], frozen: bool = False) -> Any:
    row = run.listed(args[0]) if args else []
    return Thing() if row is None else run.bag(row, frozen)


def _part(run: PyRun, args: Any, named: Dict[str, Any]) -> Any:
    return Partial(args[0], list(args[1:]), dict(named))


def _started(run: PyRun, args: Any, named: Dict[str, Any]) -> Any:
    timer = len(args) > 1 and type(args[0]) in _NUMBERS
    fn = named.get("target", named.get("function", args[1] if len(args) > 1 else None))
    rest = named.get("args", args[2] if len(args) > 2 and timer else args[3] if len(args) > 3 else ())
    return Thread(fn, run.listed(rest) or [], run.table(named.get("kwargs", {})) or {}) if fn is not None else Thing()


def _count(run: PyRun, args: Any, named: Dict[str, Any]) -> Any:
    begin, step = args[0] if args else named.get("start", 0), args[1] if len(args) > 1 else named.get("step", 1)
    return Flow(itertools.count(begin, step)) if type(begin) in _NUMBERS and type(step) in _NUMBERS else Thing()


def _again(run: PyRun, args: Any, named: Dict[str, Any]) -> Any:
    """itertools.cycle(x)"""
    row = run.listed(args[0])
    return Thing() if row is None else Flow(itertools.cycle(row))


def _lent(run: PyRun, args: Any, named: Dict[str, Any]) -> Any:
    return Lent(args[0] if args else named.get("enter_result"), False)


def _closing(run: PyRun, args: Any, named: Dict[str, Any]) -> Any:
    return Lent(args[0], True) if args else run.wrong("TypeError")


def _suppressed(run: PyRun, args: Any, named: Dict[str, Any]) -> Any:
    kinds = tuple(args)
    return Does(lambda given, _: run.caught_by(given[0], kinds) if given else Thing())


def _printed(run: PyRun, args: Any, named: Dict[str, Any]) -> Any:
    if type(named.get("file")) is Buffer:
        said = [run.text_of(one) for one in args]
        run.of_buffer(named["file"], "write", [Thing() if None in said else str(named.get("sep", " ") or " ").join(map(str, said)) + str(named.get("end", "\n"))])


def _absolute(run: PyRun, args: Any, named: Dict[str, Any]) -> Any:
    one = args[0].data if type(args[0]) is Obj else args[0]
    return abs(one) if type(one) in _NUMBERS else Thing()


def _chained(run: PyRun, args: Any, named: Dict[str, Any]) -> Any:
    rows = run.each(args[0])
    if rows is None:
        return Thing()

    def all_of() -> Iterator[Any]:
        for row in rows:                                            # type: ignore[union-attr]
            items = run.each(row)
            if items is None:
                raise _NotKnown
            yield from items
    return Flow(all_of())


def _kind_of(run: PyRun, args: Any, named: Dict[str, Any]) -> Any:
    """issubclass(a, b)"""
    a, b = args
    row = b if type(b) is tuple else (b,)
    if type(a) is not Class or any(type(one) is Thing for one in row):
        return Thing()
    return any(type(one) is Class and one in a.mro or type(one) is Known and (one.name == "object" or one.name in _ERRORS and run.of_error(one.name) in a.mro or one.name == a.kind) for one in row)


def _seen(name: str) -> Callable[[PyRun, Any, Dict[str, Any]], Any]:
    return lambda run, args, named: run.from_dice(name, args, named)


_DOES: Dict[str, Callable[[PyRun, Any, Dict[str, Any]], Any]] = {
    "str": _text, "bytes": _raw(bytes), "bytearray": _raw(bytearray), "int": _number(int), "float": _number(float), "long": _number(int),
    "bool": lambda run, args, named: run.truth(args[0]) if args else False,
    "repr": lambda run, args, named: (lambda got: Thing() if got is None else got)(run.repr_of(args[0])),
    "ascii": lambda run, args, named: run.in_field(args[0], "a", ""),
    "format": lambda run, args, named: run.in_field(args[0], "", args[1] if len(args) > 1 else ""),
    "list": _rows(list), "tuple": _rows(tuple), "set": _bags, "frozenset": lambda run, args, named: _bags(run, args, named, True), "dict": _table,
    "object": lambda run, args, named: Obj(Class("object", [], {})),
    "getattr": _get, "setattr": _set_field, "hasattr": _has, "delattr": lambda run, args, named: getattr(args[0], "fields", {}).pop(args[1], None) and None,
    "len": _length, "iter": _iter, "next": lambda run, args, named: run.next_of(args),
    "range": lambda run, args, named: range(*args) if all(type(one) in (int, bool) and abs(one) < 1 << 60 for one in args) else Thing(),
    "enumerate": lambda run, args, named: run.over(args[:1], lambda row: enumerate(row, named.get("start", args[1] if len(args) > 1 else 0))),
    "zip": lambda run, args, named: run.over(args, zip), "map": lambda run, args, named: run.mapped(args),
    "filter": _kept, "itertools.filterfalse": lambda run, args, named: _kept(run, args, named, False),
    "reversed": _turned, "sorted": _sorted, "sum": lambda run, args, named: run.sum_of(args, named),
    "max": lambda run, args, named: run.most_of(args, named, True), "min": lambda run, args, named: run.most_of(args, named, False),
    "any": lambda run, args, named: _every(run, args, named, False), "all": lambda run, args, named: _every(run, args, named, True),
    "abs": _absolute, "slice": lambda run, args, named: slice(*args) if all(one is None or type(one) is int for one in args) else Thing(),
    "pow": lambda run, args, named: run.reckon(ast.Pow, args[0], args[1]) if len(args) < 3 else jh_pytext._power(*args) if run.plain(list(args)) else Thing(),
    "isinstance": lambda run, args, named: run.is_a(args[0], args[1]), "issubclass": _kind_of,
    "callable": lambda run, args, named: Thing() if type(args[0]) is Thing else type(args[0]) in (Fn, Bound, Known, Class, Method, Partial, Does, Dispatch) or
    type(args[0]) is Obj and args[0].cls.look("__call__") is not LACKS,
    "type": lambda run, args, named: run.type_of(args, named), "hash": lambda run, args, named: hash(args[0]) if type(args[0]) in (int, bool) else Thing(),
    "print": _printed, "property": lambda run, args, named: Property(args[0] if args else named.get("fget"), args[1] if len(args) > 1 else named.get("fset"),
                                                                                 cut=args[2] if len(args) > 2 else named.get("fdel")),
    "staticmethod": lambda run, args, named: Wrap(args[0], False), "classmethod": lambda run, args, named: Wrap(args[0], True),
    "eval": lambda run, args, named: Thing(), "exec": lambda run, args, named: Thing(), "compile": lambda run, args, named: Thing(), "input": lambda run, args, named: Thing(),
    "__import__": _brought, "importlib.__import__": _brought, "importlib.import_module": lambda run, args, named: run.module(args[0]) if type(args[0]) is str else Thing(),
    "pydoc.locate": _by_name, "pkgutil.resolve_name": _by_name,
    "functools.partial": _part, "functools.reduce": lambda run, args, named: run.reduced(args), "functools.wraps": _wraps, "functools.cache": _same,
    "functools.lru_cache": lambda run, args, named: args[0] if args and type(args[0]) is Fn else _wrapper(run, args, named), "functools.total_ordering": _same,
    "functools.singledispatch": lambda run, args, named: Dispatch(args[0]), "functools.singledispatchmethod": lambda run, args, named: Dispatch(args[0], 1),
    "functools.cached_property": lambda run, args, named: Property(args[0], None, True), "functools.partialmethod": _part,
    "functools.cmp_to_key": lambda run, args, named: Does(lambda given, _: Compared(run, given[0], args[0])),
    "contextlib.contextmanager": _same, "contextlib.asynccontextmanager": _same, "contextlib.suppress": _suppressed, "contextlib.nullcontext": _lent,
    "contextlib.closing": _closing, "abc.abstractmethod": _same,
    "inspect.getdoc": lambda run, args, named: _doc_of(run, args[0]), "inspect.cleandoc": lambda run, args, named: _clean(args[0]),
    "typing.cast": lambda run, args, named: args[1], "typing.overload": _same, "typing.final": _same, "typing.TypeVar": lambda run, args, named: Thing(),
    "dataclasses.dataclass": _dataclass, "dataclasses.field": lambda run, args, named: Partial(Known("dataclasses.field"), [], dict(named)),
    "dataclasses.replace": lambda run, args, named: run.replaced(args[0], named) if type(args[0]) is Obj else Thing(),
    "dataclasses.asdict": lambda run, args, named: {name: args[0].fields.get(name) for name, _ in args[0].cls.rows or ()} if type(args[0]) is Obj else Thing(),
    "collections.namedtuple": lambda run, args, named: run.named_tuple(args, named), "collections.OrderedDict": _table, "collections.defaultdict": _default,
    "collections.deque": _long_row, "collections.Counter": lambda run, args, named: Thing() if (args and run.counted(args[0]) is None) else Count(run.counted(args[0]) if args else named),
    "collections.ChainMap": lambda run, args, named: Thing() if any(run.table(one) is None for one in args) else Joined({key: value for one in reversed(args) for key, value in (run.table(one) or {}).items()}),
    "types.SimpleNamespace": _namespace, "argparse.Namespace": _namespace, "types.MappingProxyType": _same, "types.MethodType": lambda run, args, named: Bound(args[0], args[1]),
    "copy.copy": lambda run, args, named: run.deep_copy(args[0], {}, False), "copy.deepcopy": lambda run, args, named: run.deep_copy(args[0], {}, True),
    "string.Template": lambda run, args, named: Shape(args[0]) if args and type(args[0]) is str else Thing(),
    "io.StringIO": lambda run, args, named: Buffer(args[0] if args and type(args[0]) is str else "") if not args or type(args[0]) is str else Thing(),
    "io.BytesIO": lambda run, args, named: Buffer(bytes(args[0]) if args else b"") if not args or type(args[0]) in (bytes, bytearray) else Thing(),
    "itertools.chain": lambda run, args, named: _chained(run, [list(args)], named), "itertools.chain.from_iterable": _chained, "itertools.islice": _some,
    "itertools.zip_longest": lambda run, args, named: run.over(args, lambda *rows: itertools.zip_longest(*rows, fillvalue=named.get("fillvalue"))), "itertools.accumulate": _accumulated,
    "itertools.repeat": lambda run, args, named: Flow(itertools.repeat(args[0], *args[1:]) if all(type(one) is int for one in args[1:]) else iter(())), "itertools.cycle": _again, "itertools.count": _count,
    "itertools.starmap": lambda run, args, named: run.over(args[1:], lambda row: (run.call(args[0], Args(run.listed(one) or ())) for one in row)),
    "itertools.takewhile": lambda run, args, named: run.over(args[1:], lambda row: itertools.takewhile(lambda one: run.truth(run.call(args[0], Args([one]))), row)),
    "itertools.dropwhile": lambda run, args, named: run.over(args[1:], lambda row: itertools.dropwhile(lambda one: run.truth(run.call(args[0], Args([one]))), row)),
    "itertools.compress": lambda run, args, named: run.over(args, lambda a, b: (one for one, want in zip(a, b) if run.truth(want))),
    "itertools.product": lambda run, args, named: Thing() if any(run.listed(one) is None for one in args) or named and type(named.get("repeat")) is not int or
    math.prod(len(run.listed(one) or ()) for one in args) ** (named.get("repeat", 1) or 1) > MOST_ITEMS else Flow(itertools.product(*[run.listed(one) or () for one in args], **named)),
    "itertools.permutations": lambda run, args, named: run.over(args[:1], lambda row: itertools.permutations(row, *args[1:])),
    "itertools.combinations": lambda run, args, named: run.over(args[:1], lambda row: itertools.combinations(row, *args[1:])), "itertools.groupby": _grouped,
    "itertools.pairwise": lambda run, args, named: run.over(args, lambda row: (lambda items: zip(items, items[1:]))(list(itertools.islice(row, MOST_ITEMS)))),
    "itertools.tee": lambda run, args, named: Thing() if run.listed(args[0]) is None else Thing(),
    "operator.itemgetter": _items_of, "operator.attrgetter": _fields_of,
    "operator.methodcaller": lambda run, args, named: Does(lambda given, _: run.call(run.attr(given[0], args[0]), Args(args[1:]), dict(named))) if type(args[0]) is str else Thing(),
    "operator.getitem": lambda run, args, named: run.item(args[0], args[1]), "operator.setitem": lambda run, args, named: run.set_item(args[0], args[1], args[2]),
    "operator.contains": lambda run, args, named: run.compared(ast.In, args[1], args[0]), "operator.not_": lambda run, args, named: not run.truth(args[0]),
    "operator.truth": lambda run, args, named: run.truth(args[0]), "operator.call": lambda run, args, named: run.call(args[0], Args(args[1:]), named),
    **{"operator." + name.rstrip("_") + end: _sign(sign) for sign, name in _SIGNS.items() for end in (("_",) if name in ("or", "and") else ("",))},
    **{"operator." + name: _sign(sign) for name, sign in (("concat", ast.Add), ("lt", ast.Lt), ("le", ast.LtE), ("gt", ast.Gt), ("ge", ast.GtE), ("eq", ast.Eq), ("ne", ast.NotEq),
                                                          ("is_", ast.Is), ("is_not", ast.IsNot))},
    **{"operator." + name: (lambda sign: lambda run, args, named: run.grown(sign, args[0], args[1]))(sign) for name, sign in (("iadd", ast.Add), ("iconcat", ast.Add), ("ior", ast.BitOr),
                                                                                                                              ("imul", ast.Mult), ("ixor", ast.BitXor))},
    "re.compile": lambda run, args, named: run.rx(args[0], args[1] if len(args) > 1 else named.get("flags", 0)),
    "re.escape": lambda run, args, named: re.escape(args[0]) if type(args[0]) in (str, bytes) else Thing(),
    **{"re." + name: _re(name) for name in ("sub", "subn", "split", "findall", "finditer", "match", "search", "fullmatch")},
    "json.dumps": _written, "codecs.decode": _coded("decode"), "codecs.encode": _coded("encode"),
    **{"os.path." + name: _path(getattr(posixpath, name)) for name in ("join", "basename", "dirname", "splitext", "split", "normpath")},
    "threading.Thread": _started, "threading.Timer": _started, "asyncio.run": lambda run, args, named: run.plainly(args[0]),
    "asyncio.gather": _run_all, "asyncio.create_task": _same, "asyncio.ensure_future": _same, "asyncio.wait_for": _same, "asyncio.shield": _same, "asyncio.sleep": lambda run, args, named: Done(None),
    "asyncio.to_thread": lambda run, args, named: Done(run.call(args[0], Args(args[1:]), named)), "weakref.ref": lambda run, args, named: Does(lambda given, _: args[0]), "weakref.proxy": _same,
    "contextvars.ContextVar": lambda run, args, named: Thing(), "enum.unique": _same,
    **{("bisect." if name[0] == "i" else "heapq.") + name: _in_a_heap(name) for name in ("heapify", "heappush", "heappop", "heappushpop", "heapreplace", "insort", "insort_left",
                                                                                              "insort_right")},
    "struct.pack_into": _packed_into,
    **{"heapq." + name: _of_a_heap(name) for name in ("nsmallest", "nlargest")},
    "heapq.merge": lambda run, args, named: Thing() if named or not run.plain(rows := [run.listed(one) for one in args]) else list(heapq.merge(*rows)),
    **{"random." + name: _seen(name) for name in ("seed", "choice", "choices", "sample", "shuffle", "random", "randint", "randrange", "uniform", "getrandbits", "randbytes")},
    **{name: lambda run, args, named: None for name in _NOTHING - {"print"}}}
_DOES["enum.auto"] = lambda run, args, named: Known("enum.auto")
for _name in ("enum.Enum", "enum.IntEnum", "enum.StrEnum", "enum.Flag", "enum.IntFlag", "typing.NamedTuple", "abc.ABC", "typing.Generic", "typing.Protocol", "typing.Any", "typing.Optional"):
    _DOES[_name] = lambda run, args, named: Thing()
