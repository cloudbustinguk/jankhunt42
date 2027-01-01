"""What a Ruby file does with the values it holds itself: jh_run, for Ruby. Blocks, loops, texts and lists that are changed where they stand,
classes, modules, exceptions and patterns are worked out in their order, as far as everything about them is known.

Nothing of the file is run. The tree of the small parser (jh_wordparse) is gone through with own functions on texts, numbers and lists; no road
leads from here to a file, a process or the network, and a text that would be code is not looked into. Where the tree is simpler than what is
written, a node has that too (`run`), and that is what counts here. A text is held as jh_rubytext holds it. What comes from elsewhere is a
Thing, of which nothing is known but what the file itself puts into it."""
from __future__ import annotations

import functools
import itertools
import json
import math
import re
from typing import Any, Callable, Dict, FrozenSet, Iterable, Iterator, List as Rows, Optional, Tuple

import jh_jsparse
import jh_rubytext
from jh_run import MANY_ITEMS, MOST_ASKED, MOST_ITEMS, MOST_TEXT, Known, Run, Stop, Thing, Thrown

_FUNCTIONS = frozenset(("FunctionDeclaration", "FunctionExpression", "ArrowFunctionExpression"))
_MOST_YIELDS = 1000

# the exceptions of the language, each below the one it is made from
_ERRORS: Dict[str, str] = {name: above for above, names in (
    ("Object", "Exception"), ("Exception", "NoMemoryError ScriptError SecurityError SignalException StandardError SystemExit SystemStackError"),
    ("ScriptError", "LoadError NotImplementedError SyntaxError"), ("SignalException", "Interrupt"),
    ("StandardError", "ArgumentError EncodingError FiberError IOError IndexError LocalJumpError NameError RangeError RegexpError RuntimeError SystemCallError ThreadError "
                      "TypeError ZeroDivisionError NoMatchingPatternError JSON::ParserError Timeout::Error"),
    ("ArgumentError", "UncaughtThrowError"), ("IOError", "EOFError"), ("IndexError", "KeyError StopIteration"), ("NameError", "NoMethodError"), ("RangeError", "FloatDomainError"),
    ("RuntimeError", "FrozenError"), ("NoMatchingPatternError", "NoMatchingPatternKeyError"), ("StopIteration", "ClosedQueueError")) for name in names.split()}
# what stands above a class
_ABOVE: Dict[str, Tuple[str, ...]] = {
    "String": ("Comparable", "Object"), "Symbol": ("Comparable", "Object"), "Numeric": ("Comparable", "Object"), "Integer": ("Numeric",), "Float": ("Numeric",),
    "Array": ("Enumerable", "Object"), "Hash": ("Enumerable", "Object"), "Range": ("Enumerable", "Object"), "Set": ("Enumerable", "Object"), "Struct": ("Enumerable", "Object"),
    "Enumerator": ("Enumerable", "Object"), "Enumerator::Lazy": ("Enumerator",), "StringIO": ("Enumerable", "Object"), "Class": ("Module",), "Object": ("Kernel", "BasicObject"),
    "BasicObject": (), "Kernel": (), "Comparable": (), "Enumerable": (), **{name: (above,) for name, above in _ERRORS.items()}}
_CLASSES = frozenset(_ABOVE) | frozenset(("Module", "Proc", "Method", "UnboundMethod", "NilClass", "TrueClass", "FalseClass", "Regexp", "MatchData", "Data", "Random", "Time", "Thread",
                                          "Queue", "Mutex", "Monitor", "Fiber", "OpenStruct", "Rational", "Complex", "Binding", "Encoding", "Date", "DateTime", "Pathname", "Tempfile", "IO",
                                          "File", "Dir", "Logger", "ERB", "CGI", "SizedQueue", "Thread::Queue", "Thread::Mutex", "SimpleDelegator", "Delegator"))
_MODULES = frozenset(("Kernel", "Comparable", "Enumerable", "Math", "Marshal", "Base64", "JSON", "URI", "Process", "ObjectSpace", "GC", "Signal", "Zlib", "Digest", "OpenSSL", "SecureRandom",
                      "Shellwords", "Open3", "Benchmark", "Etc", "YAML", "Psych", "Timeout", "FileUtils", "RbConfig", "ENV", "ARGF", "Singleton", "Forwardable", "Observable", "Zlib::Inflate",
                      "Warning", "RubyVM", "CGI::Util", "Zlib::GzipReader"))
# of these all methods are written down here
_ALL_TOLD = frozenset(("Object", "BasicObject", "Module", "Class", "Comparable", "Enumerable", "Math", "String", "Symbol", "Numeric", "Integer", "Float", "Array", "Hash", "Range", "Set", "Struct", "Data",
                       "Proc", "Regexp", "MatchData", "Enumerator", "Enumerator::Lazy", "StringIO", "NilClass", "TrueClass", "FalseClass", *_ERRORS))
_VALUES = {"Float::INFINITY": math.inf, "Float::NAN": math.nan, "Float::MAX": 1.7976931348623157e308, "Float::MIN": 2.2250738585072014e-308, "Float::EPSILON": 2.0 ** -52,
           "Float::DIG": 15, "Math::PI": math.pi, "Math::E": math.e}
_ENCODINGS = {"utf_8": "UTF-8", "ascii_8bit": "ASCII-8BIT", "binary": "ASCII-8BIT", "us_ascii": "US-ASCII", "ascii": "US-ASCII", "iso_8859_1": "ISO-8859-1", "utf_16le": "UTF-16LE", "utf_16be": "UTF-16BE",
              "utf_16": "UTF-16", "utf_32": "UTF-32", "windows_1252": "Windows-1252", "cp1252": "Windows-1252", "shift_jis": "Shift_JIS", "euc_jp": "EUC-JP"}


@functools.lru_cache(maxsize=None)
def above(name: str) -> Tuple[str, ...]:
    """This class of the language and all that stand above it"""
    out = [name]
    for one in _ABOVE.get(name, ("Object",) if name in _CLASSES else ()):
        out += [more for more in above(one) if more not in out]
    return tuple(out)


class _Nothing:
    __slots__ = ()


LACKS = _Nothing()                                                  # there is no such name


class _Unsure(Exception):
    """That is not worked out here"""


class _Odd(Exception):
    """The program stops here with this error"""

    def __init__(self, name: str, said: Optional[str] = None, more: Optional[Dict[str, Any]] = None) -> None:
        super().__init__(name)
        self.name, self.said, self.more = name, said, more


class Leave(Exception):
    """A block, a loop or a function is left"""

    def __init__(self, frame: Any, value: Any = None) -> None:
        super().__init__()
        self.frame, self.value = frame, value


class _Next(Leave):
    pass


class _Break(Leave):
    pass


class _Return(Leave):
    pass


class _Redo(Leave):
    pass


class _Retry(Leave):
    pass


class _Caught(Leave):
    """throw :a, 1 (frame: what is thrown)"""


class _Enough(Leave):
    """More than anybody will ask for"""


# -- values -----------------------------------------------------------------------------------------------------------------
# nil, true, false and numbers are what they are in Python


class Sym(str):
    """:name"""
    __slots__ = ()


class Str:
    """A text, which can be changed where it stands. None: nobody knows what it says by now. hard: it is frozen"""
    __slots__ = ("text", "hard")

    def __init__(self, text: Optional[str], hard: bool = False) -> None:
        self.text, self.hard = text, hard


class Row:
    """An array. loose: there is more in it, or it stands otherwise, than this file says"""
    __slots__ = ("items", "loose", "hard")

    def __init__(self, items: Optional[Rows[Any]] = None, loose: bool = False) -> None:
        self.items: Rows[Any] = [] if items is None else items
        self.loose, self.hard = loose, False


class Table:
    """A hash. items: for what a key counts as, the key and what stands there. other: what is given when there is no such key; make: who is asked"""
    __slots__ = ("items", "other", "make", "loose", "hard", "busy")

    def __init__(self, items: Optional[Dict[Any, Tuple[Any, Any]]] = None) -> None:
        self.items: Dict[Any, Tuple[Any, Any]] = {} if items is None else items
        self.other: Any = None
        self.make: Any = None
        self.loose = self.hard = False
        self.busy = 0                                               # how many go through it: no new key comes in then


class Reach:
    """a..b"""
    __slots__ = ("begin", "end", "open")

    def __init__(self, begin: Any, end: Any, open_: bool) -> None:
        self.begin, self.end, self.open = begin, end, open_


class Rx:
    """/a/i"""
    __slots__ = ("raw",)

    def __init__(self, raw: str) -> None:
        self.raw = raw

    @property
    def source(self) -> str:
        return self.raw[1:self.raw.rindex("/")]

    @property
    def flags(self) -> str:
        return "".join(sorted(set(self.raw[self.raw.rindex("/") + 1:]) & set("mix")))


class Match:
    __slots__ = ("m", "text", "names")

    def __init__(self, m: Any, text: str, names: Dict[str, int]) -> None:
        self.m, self.text, self.names = m, text, names


class Flow:
    """An enumerator: this method of this thing, which waits for its block"""
    __slots__ = ("of", "name", "args", "rows", "more", "at")

    def __init__(self, of: Any, name: str, args: Rows[Any]) -> None:
        self.of, self.name, self.args = of, name, args
        self.rows: Optional[Rows[Any]] = None                       # what it gives
        self.more = False                                           # and then still more
        self.at = 0


class Lazy:
    """One item after the other, and none before somebody asks"""
    __slots__ = ("begin", "flow")

    def __init__(self, begin: Callable[[], Iterator[Any]]) -> None:
        self.begin = begin
        self.flow: Any = None


class Bag:
    """A set"""
    __slots__ = ("items", "hard", "loose")

    def __init__(self, items: Optional[Dict[Any, Any]] = None) -> None:
        self.items: Dict[Any, Any] = {} if items is None else items
        self.hard = self.loose = False


_HOLDS = frozenset((Row, Table, Bag))


class Buf:
    """StringIO"""
    __slots__ = ("said", "at", "shut")

    def __init__(self, said: Str) -> None:
        self.said, self.at, self.shut = said, 0, False


class Class:
    """A class or a module of the file. of: whose own methods these are (class << of). base: the class of the language it is made from"""
    __slots__ = ("name", "parent", "base", "module", "methods", "consts", "shared", "fields", "mixed", "before", "eigen", "loose", "outer", "members", "last", "of", "hard", "named",
                 "known", "alone")

    def __init__(self, name: Optional[str], parent: Optional["Class"] = None, base: str = "Object", module: bool = False) -> None:
        self.name, self.parent, self.module = name, parent, module
        self.base = parent.base if parent is not None else base
        self.methods: Dict[str, Any] = {}
        self.consts: Dict[str, Any] = {}
        self.shared: Dict[str, Any] = {}                            # @@a
        self.fields: Dict[str, Any] = {}                            # @a of the class itself
        self.mixed: Rows[Any] = []
        self.before: Rows[Any] = []
        self.eigen: Optional[Class] = None
        self.outer: Optional[Class] = None
        self.members: Optional[Rows[str]] = parent.members if parent is not None else None          # of a struct
        self.named = parent.named if parent is not None else False                                    # keyword_init
        self.last: Any = None
        self.of: Any = None
        self.loose = parent is not None and parent.loose
        self.hard = self.known = self.alone = False                 # known: the language's own; alone: after a mere  module_function


class Obj:
    __slots__ = ("cls", "fields", "data", "eigen", "hard")

    def __init__(self, cls: Class, data: Any = None) -> None:
        self.cls, self.data = cls, data
        self.fields: Dict[str, Any] = {}
        self.eigen: Optional[Class] = None
        self.hard = False


class Fn:
    """A function, a block, a lambda. up: the call in which it was made, for who sees the names there; lam: it is left by its own return"""
    __slots__ = ("node", "up", "this", "cls", "lex", "lam", "name", "owner")

    def __init__(self, node: Any, up: Any, this: Any, cls: Any, lex: Tuple[Any, ...], lam: bool) -> None:
        self.node, self.up, self.this, self.cls, self.lex, self.lam = node, up, this, cls, lex, lam
        self.name = ""
        self.owner: Any = None


class SymProc:
    """&:upcase"""
    __slots__ = ("name",)

    def __init__(self, name: str) -> None:
        self.name = name


class Native:
    """A block that we hand over ourselves"""
    __slots__ = ("do",)

    def __init__(self, do: Callable[[Rows[Any]], Any]) -> None:
        self.do = do


class Chain:
    """f >> g, and  f.curry[a]  (how: "curry": `first` is the function, `args` what it has got, `many` how many it waits for)"""
    __slots__ = ("how", "first", "then", "args", "many")

    def __init__(self, how: str, first: Any, then: Any = None, args: Any = (), many: int = 0) -> None:
        self.how, self.first, self.then, self.args, self.many = how, first, then, list(args), many


class Meth:
    """x.method(:a). fn: the file's own function, or None for one of the language; of: LACKS for one that is not bound"""
    __slots__ = ("of", "name", "fn", "at", "kind")

    def __init__(self, of: Any, name: str, fn: Any = None, at: Any = None, kind: str = "") -> None:
        self.of, self.name, self.fn, self.at, self.kind = of, name, fn, at, kind


class Getter:
    __slots__ = ("name",)

    def __init__(self, name: str) -> None:
        self.name = name


class Setter:
    __slots__ = ("name",)

    def __init__(self, name: str) -> None:
        self.name = name


class Old:
    """alias a b, and b is a method of the language"""
    __slots__ = ("name",)

    def __init__(self, name: str) -> None:
        self.name = name


class Gone:
    """undef a"""
    __slots__ = ()


class Dump:
    """Marshal.dump(x)"""
    __slots__ = ("value",)

    def __init__(self, value: Any) -> None:
        self.value = value


class Frame:
    """One call. home: that of the function in which this block stands; back: the one that `return` leaves"""
    __slots__ = ("vars", "own", "up", "home", "back", "this", "fn", "cls", "lex", "args", "named", "block", "match", "name")

    def __init__(self, this: Any, cls: Any, lex: Tuple[Any, ...], up: Optional["Frame"] = None) -> None:
        self.vars: Dict[Any, Any] = {}
        self.own: FrozenSet[Any] = frozenset()
        self.up = up
        self.home: Frame = up.home if up is not None else self
        self.back: Frame = up.back if up is not None else self
        self.this, self.cls, self.lex = this, cls, lex
        self.fn: Any = None
        self.args: Rows[Any] = []
        self.named: Optional[Table] = None
        self.block: Any = None
        self.match: Any = None
        self.name = ""


_KIND: Dict[Any, str] = {Str: "String", Sym: "Symbol", int: "Integer", float: "Float", Row: "Array", Table: "Hash", Reach: "Range", Rx: "Regexp", Match: "MatchData", Flow: "Enumerator",
                         Lazy: "Enumerator::Lazy", Bag: "Set", Buf: "StringIO", Fn: "Proc", SymProc: "Proc", Native: "Proc", Chain: "Proc", Meth: "Method", type(None): "NilClass"}
_CALLED = (Fn, SymProc, Native, Chain, Meth, Known)


def in_figures(x: float) -> str:
    """1.5.to_s"""
    if x != x:
        return "NaN"
    if x in (math.inf, -math.inf):
        return "Infinity" if x > 0 else "-Infinity"
    if not x:
        return "-0.0" if math.copysign(1, x) < 0 else "0.0"
    said, _, power = repr(abs(x)).partition("e")
    front, _, behind = said.partition(".")
    digits = (front + ("" if behind == "0" else behind)).lstrip("0")
    at = len(front) + int(power or 0) if front.strip("0") else int(power or 0) - (len(behind) - len(behind.lstrip("0")))
    digits = digits.rstrip("0")
    if -4 < at <= 15:
        said = "0." + "0" * -at + digits if at <= 0 else digits + "0" * (at - len(digits)) + ".0" if at >= len(digits) else digits[:at] + "." + digits[at:]
    else:
        said = "%s.%se%s%02d" % (digits[0], digits[1:] or "0", "+" if at > 0 else "-", abs(at - 1))
    return "-" + said if x < 0 else said


_SHOWN = {"\n": "\\n", "\t": "\\t", "\r": "\\r", "\x1b": "\\e", "\a": "\\a", "\b": "\\b", "\f": "\\f", "\v": "\\v", '"': '\\"', "\\": "\\\\"}


def quoted(text: str) -> str:
    """What inspect gives for a text"""
    if not text.isprintable() and re.search(r"[^\x20-\x7e\n\t\r\x1b\a\b\f\v]", text) or not text.isascii():
        raise _Unsure
    return '"' + re.sub(r'[\n\t\r\x1b\a\b\f\v"\\]|#(?=[{$@])', lambda m: _SHOWN.get(m.group(), "\\#"), text) + '"'


_NAME_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*[?!=]?|\[\]=?|[-+~!]@?|\*\*?|[/%&|^<>]|<=|>=|<=>|===?|=~|!=|!~|<<|>>|@@?[A-Za-z_]\w*|\$[A-Za-z_]\w*")


def whole_steps(begin: Any, end: Any, open_: bool) -> Iterator[Any]:
    """The whole numbers of a..b"""
    if type(begin) is not int:
        raise _Odd("TypeError", "can't iterate from " + _KIND.get(type(begin), "Object"))
    if end is None or end == math.inf:
        return itertools.count(begin)
    if type(end) not in (int, float):
        raise _Unsure
    last = math.floor(end)
    return iter(range(begin, last + (not open_ or type(end) is float and last != end)))


class RubyRun(Run):
    """`names`: those of functions that a rule asks for"""

    def __init__(self, tree: Any, names: Any, looked_for: Iterable[str] = ()) -> None:
        super().__init__(tree, looked_for)
        self.names = names
        self.not_done: Rows[Any] = []                               # (what the library here could not do: for its own tests)

    def begin(self) -> None:
        self.opened: Dict[str, Class] = {}                          # what the file adds to the classes of the language
        self.known: Dict[str, Any] = {}
        self.consts: Dict[str, Any] = {}                            # those of nobody in this file
        self.globals: Dict[str, Any] = {}
        self.own_names: Dict[str, None] = {}                        # methods that the file itself defines
        self.lines: Dict[Any, Any] = {}
        self.made: Rows[Fn] = []
        self.entered: Dict[Any, None] = {}
        self.active: Dict[Any, int] = {}
        self.unasked: Dict[Any, int] = {}
        self.since: Dict[Any, int] = {}
        self.guarded = self.looping = 0
        self.missed: Optional[Tuple[str, Rows[Any]]] = None         # the method that was asked for last and that nobody knows
        self.switched: Dict[Any, None] = {}                         # ranges as conditions that are on
        self.showing: Rows[int] = []
        self.error: Any = None                                      # $!
        self.fibers: Rows[Any] = []
        self.catching: Rows[Any] = []
        self.object = self.open("Object")
        self.main = Obj(self.object)
        self.top = self.now = Frame(self.main, self.object, ())

    def go(self) -> None:
        for one in self.tree.body:
            self.one_of_many(lambda one=one: self.apart(lambda: self.ev(one, self.top)))
        done = 0
        while done < len(self.made):                                # what nobody calls in this file is called from elsewhere
            fresh = self.made[done:]
            done = len(self.made)
            for fn in fresh if self.pattern % 2 == 0 else reversed(fresh):
                if fn.node not in self.entered:
                    self.share(4, 2000, lambda fn=fn: self.apart(lambda: self.from_outside(fn)))

    def apart(self, do: Callable[[], Any]) -> Any:
        """What goes wrong in here does not take the rest with it"""
        try:
            return do()
        except (Thrown, RecursionError, Leave, _Unsure):
            return None
        except Stop:
            raise
        except Exception:
            self.faulty = True
            return None
        finally:
            self.guarded = 0

    def from_outside(self, fn: Fn) -> None:
        this = fn.this
        if fn.owner is not None:
            this = fn.owner.of if fn.owner.of is not None else self.some_object(fn.owner)
        self.enter(fn, self.strangers(fn.node), self.strange_names(fn.node), None, this)

    def some_object(self, cls: Class) -> Any:
        """An object of this class, as somebody else would make it"""
        if cls is self.object:
            return self.main
        if cls.last is None:
            if cls.known or cls.base != "Object":
                return Thing()
            made = cls.last = Obj(cls)
            build = self.find(made, "initialize")
            if type(build) is Fn:
                self.share(2, 1000, lambda: self.quietly(lambda: self.enter(build, self.strangers(build.node), self.strange_names(build.node), None, made)))
        return cls.last

    def quietly(self, do: Callable[[], Any]) -> Any:
        try:
            return do()
        except (Thrown, Leave):
            return Thing()

    @staticmethod
    def strangers(node: Any) -> Rows[Any]:
        return [Thing() for one in node._fields.get("own_params", node.params) if one.kind not in ("RestElement", "ObjectPattern")]

    @staticmethod
    def strange_names(node: Any) -> Optional[Table]:
        """What stands in the names that it must be given"""
        keys = [one for row in node._fields.get("own_params", ()) if row.kind == "ObjectPattern" for one in row.properties if one.value.kind != "AssignmentPattern"]
        return Table({Sym(one.key.name): (Sym(one.key.name), Thing()) for one in keys}) if keys else None

    # -- what goes wrong ------------------------------------------------------------------------------------------------------

    def error_of(self, name: str, said: Optional[str] = None) -> Obj:
        return Obj(self.open(name), Str(said))

    def wrong(self, name: str, said: Optional[str] = None, more: Optional[Dict[str, Any]] = None) -> Any:
        """The program would stop here. Where nobody asks what went wrong, the rest is looked at all the same"""
        if self.guarded or name == "StopIteration" and self.looping:
            error = self.error_of(name, said)
            error.fields.update(more or {})
            raise Thrown(error)
        return Thing()

    # -- classes --------------------------------------------------------------------------------------------------------------

    def open(self, name: str) -> Class:
        """What the file adds to this class of the language"""
        cls = self.opened.get(name)
        if cls is None:
            cls = self.opened[name] = Class(name, None, name, name in _MODULES or name in ("Comparable", "Enumerable"))
            cls.known = True
            self.lines.clear()
        return cls

    def named_known(self, name: str) -> Any:
        """A class, a module or a function of the language"""
        one = self.known.get(name)
        if one is None:
            one = self.known[name] = Known(name)
        return one

    def held_by(self, value: Any) -> Optional[Class]:
        """The class that this value is"""
        return value if type(value) is Class else self.open(value.name) if type(value) is Known and (value.name in _CLASSES or value.name in _MODULES) else None

    def value_of(self, cls: Class) -> Any:
        """What stands for this class in the program"""
        return cls if not cls.known else self.named_known(cls.name or "")

    def eigen_of(self, value: Any) -> Class:
        """The methods that this thing alone has"""
        holder: Any = self.held_by(value) or (value if type(value) is Obj else None)
        if holder is None:
            return Class(None)
        if holder.eigen is None:
            holder.eigen = Class(None)
            holder.eigen.of = value
            self.lines.clear()
        return holder.eigen

    def with_mixed(self, cls: Class, out: Dict[Any, None]) -> None:
        """This class with the modules in front of it and behind it"""
        for one in reversed(cls.before):
            self.of_module(one, out)
        out.setdefault(cls)
        for one in reversed(cls.mixed):
            self.of_module(one, out)

    def of_module(self, one: Any, out: Dict[Any, None]) -> None:
        if type(one) is Class:
            if one not in out:
                self.with_mixed(one, out)
        elif type(one) is Known:
            if one.name in self.opened:
                out.setdefault(self.opened[one.name])
            out.setdefault(one.name)

    def line(self, cls: Class) -> Rows[Any]:
        """Where a method of an object of this class is looked for, one after the other: classes of the file, and names of those of the language"""
        got = self.lines.get(cls)
        if got is None:
            out: Dict[Any, None] = {}
            one: Optional[Class] = cls
            while one is not None and len(out) < 200:
                if not one.known:
                    self.with_mixed(one, out)
                one = one.parent
            for name in above(cls.base):
                if name in self.opened:
                    self.with_mixed(self.opened[name], out)
                out.setdefault(name)
            got = self.lines[cls] = self.in_a_line(out)
        return got

    def in_a_line(self, out: Dict[Any, None]) -> Rows[Any]:
        """(each module that is taken in makes all of it anew)"""
        if len(out) > MANY_ITEMS:
            self.charge(len(out) >> 4)
        return list(out)

    def chain(self, value: Any) -> Rows[Any]:
        """The same for what this value has"""
        kind = type(value)
        if kind is Obj:
            if value.eigen is None:
                return self.line(value.cls)
            out: Dict[Any, None] = {}
            self.with_mixed(value.eigen, out)
            return [*out, *(one for one in self.line(value.cls) if one not in out)]
        cls = self.held_by(value)
        if cls is None:
            return self.line_of(_KIND.get(kind, "TrueClass" if value is True else "FalseClass" if value is False else "Object"))
        out = {}
        for one in self.line(cls):
            if type(one) is Class and one.eigen is not None and (one is cls or not one.module):
                self.with_mixed(one.eigen, out)
        return [*out, *(one for one in self.line_of("Module" if cls.module else "Class") if one not in out)]

    def line_of(self, name: str) -> Rows[Any]:
        """Of a value that is no object of the file"""
        got = self.lines.get(name)
        if got is None:
            out: Dict[Any, None] = {}
            for one in above(name):
                if one in self.opened:
                    self.with_mixed(self.opened[one], out)
                out.setdefault(one)
            got = self.lines[name] = self.in_a_line(out)
        return got

    def find(self, value: Any, name: str, after: Any = None) -> Any:
        """The method of the file that this value has under this name (after: the next one behind this class)"""
        if name not in self.own_names:
            return None
        begun = after is None
        for one in self.chain(value):
            if begun and type(one) is Class:
                fn = one.methods.get(name)
                if fn is not None:
                    return None if type(fn) is Gone else fn
            begun = begun or one is after
        return None

    def is_strange(self, value: Any) -> bool:
        """Is there more to it than this file says?"""
        kind = type(value)
        if kind is Thing:
            return True
        cls = value.cls if kind is Obj else self.held_by(value)
        return cls is not None and any(one.loose for one in self.line(cls) if type(one) is Class) or kind is Obj and value.eigen is not None and value.eigen.loose

    def put_method(self, cls: Class, name: str, fn: Any) -> None:
        cls.methods[name] = fn
        self.own_names[name] = None
        if cls.alone:                                               # after a mere  module_function
            self.eigen_of(self.value_of(cls)).methods[name] = fn
        self.hear(cls, "method_undefined" if type(fn) is Gone else "method_added", name)

    def hear(self, cls: Class, what: str, name: str) -> None:
        """def self.method_added(name): the class hears of each method that it gets"""
        what = "singleton_" + what if cls.of is not None and what[:6] == "method" else what
        if what in self.own_names:
            owner = cls.of if cls.of is not None else self.value_of(cls)
            if self.find(owner, what) is not None:
                self.send(owner, what, [Sym(name)])

    # -- names ------------------------------------------------------------------------------------------------------------------

    def const(self, name: str, f: Frame) -> Any:
        for one in f.lex:
            if name in one.consts:
                return one.consts[name]
        cls = f.lex[0] if f.lex else self.object
        for one in self.line(cls.of if type(cls.of) is Class else cls):
            if type(one) is Class and name in one.consts:
                return one.consts[name]
        got = self.known_const(name)
        if got is not LACKS:
            return got
        asked = self.find(self.value_of(cls), "const_missing")
        if asked is not None:
            return self.enter_method(asked, [Sym(name)], None, None, self.value_of(cls))
        return self.elsewhere(name)

    def elsewhere(self, name: str) -> Any:
        """A name of which this file says nothing: the same one each time"""
        if name not in self.consts:
            self.consts[name] = Thing()
        return self.consts[name]

    def known_const(self, name: str) -> Any:
        if name[:10] == "Encoding::" and name[10:].lower() in _ENCODINGS:
            if name not in self.consts:
                self.consts[name] = Obj(self.open("Encoding"), Str(_ENCODINGS[name[10:].lower()], True))
            return self.consts[name]
        return _VALUES[name] if name in _VALUES else self.named_known(name) if name in _CLASSES or name in _MODULES else LACKS

    def const_in(self, cls: Any, name: str) -> Any:
        """A::B"""
        holder = self.held_by(cls)
        if holder is None:
            return Thing()
        for one in self.line(holder):
            if type(one) is Class and name in one.consts:
                return one.consts[name]
        got = self.known_const((holder.name + "::" if holder.known and holder.name != "Object" else "") + name) if holder.known else LACKS
        if got is not LACKS:
            return got
        asked = self.find(cls, "const_missing")
        if asked is not None:
            return self.enter_method(asked, [Sym(name)], None, None, cls)
        return self.elsewhere((holder.name or "") + "::" + name) if holder.known or holder.loose else self.wrong("NameError", "uninitialized constant %s::%s" % (holder.name, name), {"name": Sym(name)})

    def set_const(self, cls: Class, name: str, value: Any) -> None:
        cls.consts[name] = value
        if type(value) is Class and value.name is None:
            value.name = name if cls is self.object or cls.name is None else cls.name + "::" + name
        self.hear(cls, "const_added", name)

    @staticmethod
    def place_of(bind: Any, f: Frame) -> Optional[Frame]:
        """The call in which this name stands"""
        at: Optional[Frame] = f
        while at is not None:
            if bind in at.vars:
                return at
            at = at.up
        return None

    def set_name(self, bind: Any, value: Any, f: Frame) -> None:
        at: Frame = f
        while bind not in at.own and at.up is not None:
            at = at.up
        at.vars[bind] = value

    def shared_place(self, name: str, f: Frame) -> Optional[Class]:
        """Which class has this @@name"""
        cls = next((one for one in f.lex if one.of is None), None) or (self.held_by(f.lex[0].of) if f.lex and f.lex[0].of is not None else None)
        if cls is None:
            return None
        found = [one for one in self.line(cls) if type(one) is Class and name in one.shared]
        return found[-1] if found else cls

    def fields_of(self, this: Any) -> Dict[str, Any]:
        if type(this) is Obj:
            return this.fields
        cls = self.held_by(this)
        if cls is not None:
            return cls.fields
        if type(this) is Thing:
            this.fields = this.fields if this.fields is not None else {}
            return this.fields
        return {}

    # -- expressions ----------------------------------------------------------------------------------------------------------

    def ev(self, node: Any, f: Any) -> Any:
        self.left -= 1
        if self.left < self.floor:
            raise Stop
        written = node._fields.get("run")
        kind = node.kind
        if written is not None:
            value = self.ev(written[0], f)
        else:
            do = self.how.get(kind)
            if do is None:
                do = self.how[kind] = getattr(self, "e_" + kind, self.other)
            value = do(node, f)
        of = type(value)
        if of is Str:
            if value.text is not None:
                if len(value.text) > MOST_TEXT and kind != "Literal":
                    value.text = None
                else:
                    self.note(node, value.text)
        elif of in _HOLDS:
            if len(value.items) > MOST_ITEMS:                       # (x = [*x, *x] in a loop: more than are followed)
                value.items, value.loose = type(value.items)(), True
            elif len(value.items) > MANY_ITEMS:
                self.pay(value, len(value.items))
        elif of is Sym:
            self.note(node, str(value))
        elif of is Known:
            self.paths.setdefault(node, {})[value.name] = None
        return value

    def made_text(self, text: Any) -> Any:
        """A text that was made"""
        if type(text) is not str:
            return Thing()
        if len(text) > MOST_TEXT:
            return Thing()
        self.left -= len(text) >> 8
        return Str(text)

    def e_Literal(self, node: Any, f: Frame) -> Any:
        value = node.value
        if type(value) is str:
            return Sym(value) if node._fields.get("symbol") else Str(value, self.tree._fields.get("hard", False) or node._fields.get("hard", False))
        if value is None:
            raw = node.raw
            if raw == "redo":
                raise _Redo(f)
            if raw == "retry":
                raise _Retry(f)
            return True if raw == "true" else False if raw == "false" else None
        return value

    def e_RegExpLiteral(self, node: Any, f: Frame) -> Any:
        return Rx(node.raw)

    def e_Joined(self, node: Any, f: Frame) -> Any:
        text = self.put_side_by_side(self.said(self.ev(one, f)) for one in node.parts)
        if text is None:
            return Thing() if node._fields.get("symbol") else Str(None)
        return self.made_text(text) if not node._fields.get("symbol") else Sym(text) if len(text) < MOST_TEXT else Thing()

    def e_Unknown(self, node: Any, f: Frame) -> Any:
        said = node._fields.get("said")
        if said is not None and "flags" in node._fields:            # /a#{b}/
            out = []
            for one in said.parts if said.kind == "Joined" else [said]:
                value = self.ev(one, f)
                out.append("(?%s-%s:%s)" % (value.flags, "".join(c for c in "mix" if c not in value.flags), value.source) if type(value) is Rx else self.said(value))
                if value is None:
                    out[-1] = ""
            return Thing() if None in out else Rx("/" + "".join(out) + "/" + node.flags)
        if said is not None:
            self.ev(said, f)
        for one in node._fields.get("parts") or ():
            self.ev(one, f)
        return Thing()

    def e_ThisExpression(self, node: Any, f: Frame) -> Any:
        return f.this

    def e_ParenthesizedExpression(self, node: Any, f: Frame) -> Any:
        value = self.ev(node.expression, f)
        return Str(value.text) if node._fields.get("copied") and type(value) is Str else value

    def e_Valued(self, node: Any, f: Frame) -> Any:
        return self.block(node.body, f)

    def e_SpreadElement(self, node: Any, f: Frame) -> Any:
        return self.spread(self.ev(node.argument, f))                # a = *nil: an empty list

    def e_Identifier(self, node: Any, f: Frame) -> Any:
        name = node.name
        if name[:1] == "$":
            return self.global_(name, f)
        if name[:1].isupper():
            return self.const(name, f)
        at = self.place_of(node.bind, f)
        return at.vars[node.bind] if at is not None else None

    def global_(self, name: str, f: Frame) -> Any:
        if name[1:].isdigit() or name in ("$~", "$&", "$`", "$'", "$+"):
            m = f.home.match
            if type(m) is not Match:
                return m
            if name == "$~":
                return m
            if name == "$&" or name[1:].isdigit():
                i = int(name[1:]) if name != "$&" else 0
                got = m.m.groups[i] if i < len(m.m.groups) else None
            elif name == "$+":
                got = next((one for one in reversed(m.m.groups[1:]) if one is not None), None)
            else:
                got = m.text[:m.m.begin] if name == "$`" else m.text[m.m.end:]
            return Str(got) if got is not None else None
        if name == "$!":
            return self.error
        if name in self.globals:
            return self.globals[name]
        return self.elsewhere(name) if name in ("$0", "$PROGRAM_NAME", "$*", "$:", "$LOAD_PATH", "$stdin", "$stdout", "$stderr", "$DEBUG", "$VERBOSE", "$;", "$,", "$/", "$_", "$$", "$@", "$?") else \
            None if name in self.names.root.names and name in self.assigned() else self.elsewhere(name)

    def assigned(self) -> Dict[str, None]:
        """The $names that the file itself sets somewhere"""
        got = self.lines.get("$")
        if got is None:
            got = {}
            for one in jh_jsparse.walk(self.tree):
                if one.kind == "AssignmentExpression":
                    left = one.left
                    for x in left.elements if left.kind == "ArrayPattern" else [left]:
                        if x is not None and x.kind == "Identifier" and x.name[:1] == "$":
                            got[x.name] = None
            self.lines["$"] = got
        return got

    def e_MemberExpression(self, node: Any, f: Frame) -> Any:
        held = node._fields.get("constant")
        if held is not None:
            return self.const_in(self.ev(node.object, f), held.name)
        if node.computed:
            of = self.ev(node.object, f)
            value = self.ev(node.property, f)
            self.now = f
            return self.send(of, "[]", [value])
        name = node.property.name
        if node._fields.get("by_name"):
            return self.send(self.ev(node.object, f), name[1:], [])
        if node._fields.get("of_class"):
            cls = self.shared_place(name, f)
            if cls is None or name not in cls.shared:
                return Thing() if cls is None or self.is_strange(self.value_of(cls)) else self.wrong("NameError", None, {"name": Sym(name)})
            return cls.shared[name]
        this = f.this if node.object.kind == "ThisExpression" else self.ev(node.object, f)
        fields = self.fields_of(this)
        if name in fields:
            return fields[name]
        if self.is_strange(this) and type(this) is not Thing:
            fields[name] = Thing()
            return fields[name]
        return None if type(this) is not Thing else fields.setdefault(name, Thing())

    # -- what is set --------------------------------------------------------------------------------------------------------------

    def place(self, target: Any, f: Frame) -> Tuple[Callable[[], Any], Callable[[Any], Any]]:
        """How the value that stands there is read, and how another one is put there; what leads to it is worked out once"""
        kind = target.kind
        if kind == "MemberExpression" and target._fields.get("constant") is None:
            if target.computed:
                of, key = self.ev(target.object, f), self.ev(target.property, f)
                return lambda: self.send(of, "[]", [key]), lambda value: self.send(of, "[]=", [key, value])
            if target._fields.get("by_name"):
                of, name = self.ev(target.object, f), target.property.name[1:]
                return lambda: self.send(of, name, []), lambda value: self.send(of, name + "=", [value])
        return lambda: self.held(target, f), lambda value: self.assign(target, value, f)

    def held(self, target: Any, f: Frame) -> Any:
        """a ||= 1: nothing yet is nil"""
        kind = target.kind
        if kind == "Identifier" and target.name[:1].isupper():
            return next((one.consts[target.name] for one in [*f.lex, self.object] if target.name in one.consts), None)
        if kind == "MemberExpression" and target._fields.get("of_class"):
            cls = self.shared_place(target.property.name, f)
            return cls.shared.get(target.property.name) if cls is not None else None
        return self.ev(target, f)

    def assign(self, target: Any, value: Any, f: Frame) -> Any:
        kind = target.kind
        if kind == "Identifier":
            name = target.name
            if name[:1] == "$":
                if name == "$~":
                    f.home.match = value
                self.globals[name] = value
            elif name[:1].isupper():
                self.set_const(f.cls if f.lex else self.object, name, value)
            else:
                self.set_name(target.bind, value, f)
        elif kind == "MemberExpression":
            held = target._fields.get("constant")
            if held is not None:
                cls = self.held_by(self.ev(target.object, f))
                if cls is not None:
                    self.set_const(cls, held.name, value)
            elif target.computed or target._fields.get("by_name"):
                self.place(target, f)[1](value)
            elif target._fields.get("of_class"):
                cls = self.shared_place(target.property.name, f)
                if cls is not None:
                    cls.shared[target.property.name] = value
            else:
                this = f.this if target.object.kind == "ThisExpression" else self.ev(target.object, f)
                if type(this) is Obj and this.hard:
                    return self.wrong("FrozenError")
                self.fields_of(this)[target.property.name] = value
        elif kind == "ArrayPattern":
            self.take_apart(target.elements, value, f)
        elif kind == "RestElement":
            self.assign(target.argument, value, f)
        elif kind == "AssignmentPattern":
            self.assign(target.left, value, f)
        elif kind == "Valued":
            for one in target.body[-1:]:
                self.assign(one.expression, value, f)
        return value

    def take_apart(self, targets: Any, value: Any, f: Frame) -> None:
        """a, (b, *c) = value"""
        rows = self.as_rows(value)
        loose = type(value) is Thing or type(value) is Row and value.loose
        n, stop = len(targets), next((i for i, one in enumerate(targets) if one is not None and one.kind == "RestElement"), None)
        for i, one in enumerate(targets):
            if one is None:
                continue
            if stop is None or i < stop:
                got = rows[i] if i < len(rows) else Thing() if loose else None
            elif i == stop:
                got = Row(rows[i:max(i, len(rows) - (n - i - 1))], loose)
            else:
                at = max(len(rows) - (n - i), i - 1)
                got = rows[at] if at < len(rows) and not loose else Thing() if loose else None
            self.assign(one, got, f)

    def as_rows(self, value: Any) -> Rows[Any]:
        """What a, b = value takes apart"""
        if type(value) is Row:
            return list(value.items)
        if type(value) is Obj and self.answers(value, "to_ary"):
            got = self.send(value, "to_ary", [])
            return list(got.items) if type(got) is Row else [value]
        return [value] if type(value) is not Thing else []

    def e_AssignmentExpression(self, node: Any, f: Frame) -> Any:
        left, how = node.left, node.operator
        if how == "=":
            if left.kind == "MemberExpression" and left._fields.get("constant") is None and (left.computed or left._fields.get("by_name")):
                put = self.place(left, f)[1]
                value = self.ev(node.right, f)
                self.now = f
                put(value)
                return value
            value = self.ev(node.right, f)
            self.assign(left, value, f)
            return value
        get, put = self.place(left, f)
        now = get()
        if how in ("||=", "&&="):
            if self.sure(now) == (how == "||="):
                return now
            value = self.ev(node.right, f)
        else:
            right = self.ev(node.right, f)
            self.now = f
            value = self.send(now, how[:-1], [right])
        put(value)
        return value

    def e_Append(self, node: Any, f: Frame) -> Any:
        if node._fields.get("sets"):
            get, put = self.place(node.left, f)
            now, right = get(), self.ev(node.right, f)
            self.now = f
            value = self.send(now, "<<", [right])
            put(value)
            return value
        left, right = self.ev(node.left, f), self.ev(node.right, f)
        self.now = f
        return self.send(left, "<<", [right])

    # -- what is put together ------------------------------------------------------------------------------------------------------

    def e_ArrayExpression(self, node: Any, f: Frame) -> Any:
        out = Row([])
        for one in node.elements:
            if one is None:
                continue
            value = self.ev(one, f)
            if one.kind == "SpreadElement":
                more = self.spread(value)
                out.items += more.items
                out.loose = out.loose or more.loose
            else:
                out.items.append(value)
        return out

    def spread(self, value: Any) -> Row:
        """*value"""
        kind = type(value)
        if kind is Row:
            return value
        if value is None:
            return Row([])
        if kind is Thing:
            return Row([], True)
        if kind in (Table, Reach, Bag, Flow, Lazy) or kind is Obj and self.answers(value, "to_a"):
            got = self.send(value, "to_a", [])
            return got if type(got) is Row else Row([], True)
        return Row([value])

    def e_ObjectExpression(self, node: Any, f: Frame) -> Any:
        out = Table()
        written: Dict[Any, Any] = {}                                # a name that is written twice stands where it is written last
        for one in node.properties:
            if one.kind == "SpreadElement":
                value = self.ev(one.argument, f)
                if type(value) is Table:
                    out.items.update(value.items)
                    out.loose = out.loose or value.loose
                elif value is not None:
                    out.loose = True
                continue
            key = self.ev(one.key, f)
            value = self.ev(one.value, f)
            if one.key.kind == "Literal" and key is not None and type(key) is not bool:
                said = (type(key), key.text if type(key) is Str else key)
                if said in written:
                    out.items.pop(self.key_of(key), None)
                written[said] = one
            self.put(out, key, value)
        return out

    def e_Range(self, node: Any, f: Frame) -> Any:
        begin = self.ev(node.begin, f) if node.begin is not None else None
        end = self.ev(node.end_, f) if node.end_ is not None else None
        return Reach(begin, end, node.how == "...")

    def e_Cut(self, node: Any, f: Frame) -> Any:
        of = self.ev(node.object, f)
        if node.how == ",":
            args = [self.ev(node.begin, f), self.ev(node.end_, f)]
        else:
            args = [self.e_Range(node, f)]
        self.now = f
        return self.send(of, "[]", args)

    # -- what is reckoned ------------------------------------------------------------------------------------------------------------

    def e_BinaryExpression(self, node: Any, f: Frame) -> Any:
        a = self.ev(node.left, f)
        b = self.ev(node.right, f)
        self.now = f
        got = self.reckon(node._fields.get("said") or node.operator, a, b)
        for name, bind in node._fields.get("names", ()):            # /(?<a>.)/ =~ b
            m = f.home.match
            self.set_name(bind, Thing() if type(got) is Thing else self.from_text(m.m.groups[m.names[name]]) if type(m) is Match else None, f)
        return got

    def reckon(self, sign: str, a: Any, b: Any) -> Any:
        if sign in ("!=", "!~"):
            if type(a) is Obj and self.find(a, sign) is not None:
                return self.send(a, sign, [b])
            got = self.reckon("==" if sign == "!=" else "=~", a, b)
            return Thing() if type(got) is Thing else not self.sure(got)
        return self.send(a, sign, [b])

    def e_UnaryExpression(self, node: Any, f: Frame) -> Any:
        sign, bare = node.operator, node.argument
        if sign == "!" and bare.kind in ("Range", "ParenthesizedExpression", "LogicalExpression") and self.holds_range(bare):
            return not self.tested(bare, f)
        value = self.ev(node.argument, f)
        if sign == "!":
            if type(value) is Obj and self.find(value, "!") is not None:
                return self.send(value, "!", [])
            return not self.sure(value)
        if type(value) is int or type(value) is float and sign != "~":
            return -value if sign == "-" else ~value if sign == "~" else value
        self.now = f
        return self.send(value, sign if sign == "~" else sign + "@", [])

    def holds_range(self, node: Any) -> bool:
        while node.kind == "ParenthesizedExpression" and not node._fields.get("run"):
            node = node.expression
        return node.kind == "Range" or node.kind == "LogicalExpression" and (self.holds_range(node.left) or self.holds_range(node.right))

    def e_LogicalExpression(self, node: Any, f: Frame) -> Any:
        left = self.ev(node.left, f)
        return self.ev(node.right, f) if self.sure(left) == (node.operator == "&&") else left

    def e_ConditionalExpression(self, node: Any, f: Frame) -> Any:
        test = node.test
        if test.kind == "Unknown" and not test._fields:             # (<<~ is read otherwise by an older Ruby)
            return self.ev(node.consequent, f)
        return self.ev(node.consequent if self.tested(test, f) else node.alternate, f)

    def sure(self, value: Any) -> bool:
        return self.choose(value) if type(value) is Thing else value is not None and value is not False

    def tested(self, node: Any, f: Frame) -> bool:
        """The condition of an if, a while, a ? b : c.  A range that is written there is a switch: x if (i == 3)..(i == 5)"""
        while node.kind == "ParenthesizedExpression" and not node._fields.get("run"):
            node = node.expression
        if node.kind == "LogicalExpression":
            left = self.tested(node.left, f)
            return self.tested(node.right, f) if left == (node.operator == "&&") else left
        if node.kind != "Range":
            return self.sure(self.ev(node, f))
        begin, end = node.begin, node.end_
        if any(one is not None and one.kind == "Literal" and type(one.value) is int for one in (begin, end)):
            return self.sure(Thing())                               # (it asks for the number of the line that was read last)
        at = (f.home, node)
        was = at in self.switched
        if not was and not (begin is not None and self.tested(begin, f)):
            return False
        self.switched[at] = None
        if (was or node.how == "..") and end is not None and self.tested(end, f):
            self.switched.pop(at, None)
        return True

    # -- statements -----------------------------------------------------------------------------------------------------------------

    def block(self, body: Any, f: Frame) -> Any:
        """The statements one after the other: the value of the last one"""
        value: Any = None
        for one in body:
            try:
                value = self.ev(one, f)
            except (Thrown, Leave):
                raise
            except Stop:
                self.go_on()
                value = Thing()
            except RecursionError:
                self.whole = False
                value = Thing()
            except _Unsure:
                value = Thing()
            except _Odd as e:
                value = self.wrong(e.name, e.said, e.more)
            except Exception:                                       # (one statement that went wrong here does not take the rest with it)
                self.faulty = True
                value = Thing()
        return value

    def e_BlockStatement(self, node: Any, f: Frame) -> Any:
        return self.block(node.body, f)

    def e_ExpressionStatement(self, node: Any, f: Frame) -> Any:
        return self.ev(node.expression, f)

    def e_IfStatement(self, node: Any, f: Frame) -> Any:
        if self.tested(node.test, f):
            return self.ev(node.consequent, f)
        return self.ev(node.alternate, f) if node.alternate is not None else None

    def e_ReturnStatement(self, node: Any, f: Frame) -> Any:
        value = self.ev(node.argument, f) if node.argument is not None else None
        how = node._fields.get("how")
        if how is None:                                             # (the last value of a function)
            return value
        raise _Next(f, value) if how == "next" else _Break(f, value) if how == "break" else _Return(f.back, value)

    def e_ContinueStatement(self, node: Any, f: Frame) -> Any:
        raise _Next(f)

    def e_BreakStatement(self, node: Any, f: Frame) -> Any:
        raise _Break(f)

    def rounds(self, body: Callable[[], Any], f: Frame, goes_on: Callable[[bool], bool]) -> Any:
        """A loop: goes_on says whether there is another round, and makes it ready"""
        least = self.left - max(4000, self.left // 3)
        asked, unsure, first = self.asked, 0, True
        try:
            while goes_on(first):
                first = False
                try:
                    body()
                except _Next as e:
                    if e.frame is not f:
                        raise
                if self.asked != asked:
                    asked, unsure = self.asked, unsure + 1
                    if unsure > MOST_ASKED:
                        return Thing()
                if self.left < least:                               # it would go on for ever, or nearly so
                    self.whole = False
                    return Thing()
        except _Break as e:
            if e.frame is not f:
                raise
            return e.value
        return None

    def e_WhileStatement(self, node: Any, f: Frame) -> Any:
        until, later = bool(node._fields.get("until")), node._fields.get("later")

        def goes_on(first: bool) -> bool:
            return bool(first and later) or node.test is None or self.tested(node.test, f) != until
        return self.rounds(lambda: self.ev(node.body, f), f, goes_on)

    def e_For(self, node: Any, f: Frame) -> Any:
        """for a, b in x"""
        row, names = self.ev(node.row, f), node.names
        one = names.elements[0] if len(names.elements) == 1 else names

        def each(value: Any) -> None:
            self.assign(one, value, f)
            try:
                self.ev(node.body, f)
            except _Next as e:
                if e.frame is not f:
                    raise
        try:
            try:
                self.walk(row, each)
            except _Unsure:                                         # (1..n)
                if self.decide():
                    each(Thing())
        except _Break as e:
            if e.frame is not f:
                raise
            return e.value
        return row

    def e_Begin(self, node: Any, f: Frame) -> Any:
        """begin ... rescue X => e ... else ... ensure ... end"""
        def once() -> Any:
            for _ in range(1000):
                try:
                    return self.tried(node, f)
                except _Retry as e:
                    if e.frame is not f:
                        raise
                    self.charge(20)
            self.whole = False
            return Thing()
        if node.ensure is None:
            return once()
        try:
            value = once()
        except (Stop, RecursionError):
            raise
        except (Thrown, Leave):
            self.ev(node.ensure, f)
            raise
        self.ev(node.ensure, f)
        return value

    def tried(self, node: Any, f: Frame) -> Any:
        if not node.caught:
            value = self.ev(node.main, f)
            return self.ev(node.otherwise, f) if node.otherwise is not None else value
        guarded, held = self.guarded, self.error
        self.missed = None
        try:
            self.guarded = guarded + 1
            try:
                value = self.ev(node.main, f)
            finally:
                self.guarded = guarded
        except Thrown as thrown:
            for kinds, target, block in node.caught:
                if self.fits(thrown.value, kinds, f):
                    self.entered[block] = None
                    self.error = thrown.value
                    try:
                        if target is not None:
                            self.assign(target, thrown.value, f)
                        return self.ev(block, f)
                    finally:
                        self.error = held
            raise
        if node.otherwise is not None:
            value = self.ev(node.otherwise, f)
        self.unneeded = self.unneeded or not self.pattern
        for kinds, target, block in node.caught if self.pattern % 2 else ():                     # (and once as if something had gone wrong)
            if block not in self.entered:
                self.entered[block] = None
                if target is not None:
                    self.assign(target, self.might_be(kinds), f)
                self.quietly(lambda block=block: self.ev(block, f))
        return value

    def might_be(self, kinds: Any) -> Any:
        """rescue NameError => e: it says what nobody knows"""
        if self.missed is None or len(kinds) != 1 or getattr(kinds[0], "kind", "") != "Identifier" or kinds[0].name not in ("NameError", "NoMethodError"):
            return Thing()
        error = self.error_of("NoMethodError", None)
        error.fields.update(name=Sym(self.missed[0]), args=Row(list(self.missed[1])))
        return error

    def fits(self, error: Any, kinds: Any, f: Frame) -> bool:
        """Is this one of the errors that are caught here?"""
        if not kinds:
            return self.sure(self.is_a(error, self.named_known("StandardError")))
        for one in kinds:
            value = self.ev(one, f)
            for cls in value.items if one.kind == "SpreadElement" and type(value) is Row else [value]:
                if self.sure(self.is_a(error, cls) if self.held_by(cls) is not None else self.send(cls, "===", [error])):
                    return True
        return False

    def e_Rescued(self, node: Any, f: Frame) -> Any:
        """x rescue y"""
        guarded, held = self.guarded, self.error
        try:
            self.guarded = guarded + 1
            try:
                value = self.ev(node.main, f)
            finally:
                self.guarded = guarded
        except Thrown as thrown:
            if not self.sure(self.is_a(thrown.value, self.named_known("StandardError"))):
                raise
            self.entered[node] = None
            self.error = thrown.value
            try:
                return self.ev(node.other, f)
            finally:
                self.error = held
        self.unneeded = self.unneeded or not self.pattern
        if self.pattern % 2 and node not in self.entered:
            self.entered[node] = None
            self.quietly(lambda: self.ev(node.other, f))
        return value

    def raised(self, args: Rows[Any], named: Optional[Table]) -> Any:
        """raise X, "said" """
        if not args:
            raise Thrown(self.error if self.error is not None else self.error_of("RuntimeError", "unhandled exception"))
        first = args[0]
        if type(first) is Str:
            raise Thrown(self.error_of("RuntimeError", first.text))
        if self.held_by(first) is not None:
            first = self.new(first, args[1:2], named, None)
        elif type(first) is Obj and len(args) > 1:
            made = Obj(first.cls, Str(self.said(args[1])))
            made.fields.update(first.fields)
            first = made
        raise Thrown(first)

    # -- case ------------------------------------------------------------------------------------------------------------------------

    def e_Case(self, node: Any, f: Frame) -> Any:
        subject = self.ev(node.subject, f) if node.subject is not None else None
        for how, what, guard, block in node.rows:
            if how == "else":
                return self.ev(block, f)
            if how == "when":
                if any(self.asked_for(one, subject, node.subject is not None, f) for one in what):
                    return self.ev(block, f)
                continue
            if self.like(what._fields["run"][0].like, subject, f) and (guard is None or self.sure(self.ev(guard[1], f)) == (guard[0] == "if")):
                return self.ev(block, f)
        if any(how == "in" for how, *_ in node.rows):
            return self.wrong("NoMatchingPatternError")
        return None

    def asked_for(self, one: Any, subject: Any, there: bool, f: Frame) -> bool:
        """when one"""
        value = self.ev(one, f)
        for x in self.spread(value).items if one.kind == "SpreadElement" else [value]:
            self.now = f
            if self.sure(self.fit(x, subject) if there else x):
                return True
        return False

    def fit(self, what: Any, value: Any) -> Any:
        """what === value"""
        return self.send(what, "===", [value])

    def e_Matched(self, node: Any, f: Frame) -> Any:
        """v => pattern, v in pattern"""
        got = self.like(node.like, self.ev(node.value, f), f)
        if node._fields.get("asks"):
            return got
        return None if got else self.wrong("NoMatchingPatternError")

    def like(self, how: Any, value: Any, f: Frame) -> bool:
        """Does the value look like this? Its parts get the names that stand in the pattern"""
        self.charge(1)
        kind = how[0]
        if kind == "name":
            if how[1] is not None:
                self.assign(how[1], value, f)
            return True
        if kind == "value":
            self.now = f
            return self.sure(self.fit(self.ev(how[1], f), value))
        if kind == "or":
            return self.like(how[1], value, f) or self.like(how[2], value, f)
        if kind == "as":
            return self.like(how[1], value, f) and self.like(how[2], value, f)
        if kind == "range":
            begin, end = (self.ev(one, f) if one is not None else None for one in how[1:3])
            return self.sure(self.fit(Reach(begin, end, how[3] == "..."), value))
        if kind == "is":
            cls = self.at_path(how[1], f) if how[1] else None
            if how[1] and not self.sure(self.fit(cls, value)):
                return False
            return how[2] is None or self.like(how[2], value, f)
        if kind == "row":
            return self.like_row(how[1], value, f)
        if kind == "table":
            return self.like_table(how, value, f)
        return False

    def at_path(self, path: str, f: Frame) -> Any:
        """A::B"""
        names = [one for one in path.split("::") if one]
        value = self.const(names[0], f) if path[:2] != "::" else self.const_in(self.named_known("Object"), names[0])
        for one in names[1:]:
            value = self.const_in(value, one)
        return value

    def like_row(self, likes: Any, value: Any, f: Frame) -> bool:
        if type(value) is Obj and self.answers(value, "deconstruct"):
            value = self.send(value, "deconstruct", [])
        if type(value) is Thing:
            for one in likes:
                self.like(one if one[0] != "rest" else ("name", one[1]), Thing(), f)
            return self.sure(value)
        if type(value) is not Row:
            return False
        items, n = list(value.items), len(likes)
        stops = [i for i, one in enumerate(likes) if one[0] == "rest"]
        if len(stops) == 2 and stops[0] == 0 and stops[1] == n - 1:                              # [*, x, *]
            inner = likes[1:-1]
            for at in range(len(items) - len(inner) + 1):
                if all(self.like(one, items[at + i], f) for i, one in enumerate(inner)):
                    self.like(("name", likes[0][1]), Row(items[:at]), f)
                    self.like(("name", likes[-1][1]), Row(items[at + len(inner):]), f)
                    return True
            return False
        if value.loose:
            return self.decide()
        stop = stops[0] if stops else None
        if len(items) != n if stop is None else len(items) < n - 1:
            return False
        for i, one in enumerate(likes):
            if i == stop:
                self.like(("name", one[1]), Row(items[i:len(items) - (n - i - 1)]), f)
            elif not self.like(one, items[i if stop is None or i < stop else len(items) - (n - i)], f):
                return False
        return True

    def like_table(self, how: Any, value: Any, f: Frame) -> bool:
        if type(value) is Obj and self.answers(value, "deconstruct_keys"):
            value = self.send(value, "deconstruct_keys", [Row([Sym(name) for name, _ in how[1]]) if how[2] is None else None])
        if type(value) is Thing:
            for _, one in how[1]:
                self.like(one, Thing(), f)
            return self.sure(value)
        if type(value) is not Table:
            return False
        if not how[1] and how[2] is None:
            return not value.items
        for name, one in how[1]:
            if Sym(name) not in value.items:
                if value.loose and self.decide():
                    self.like(one, Thing(), f)
                    continue
                return False
            if not self.like(one, value.items[Sym(name)][1], f):
                return False
        if how[2] is not None:
            rest = Table({key: pair for key, pair in value.items.items() if key not in {Sym(name) for name, _ in how[1]}})
            if how[2][0] == "value":                                # **nil
                return not rest.items
            self.like(("name", how[2][1]), rest, f)
        return True

    # -- calls -------------------------------------------------------------------------------------------------------------------------

    def handed(self, node: Any, f: Frame) -> Tuple[Rows[Any], Optional[Table], Any, bool]:
        """What a call is given: things, things with a name, and a block (which stands there itself?)"""
        args: Rows[Any] = []
        named: Optional[Table] = None
        for one in node.arguments:
            if one.kind == "ObjectExpression" and one._fields.get("named"):
                named = self.ev(one, f)
                if not named.items and not named.loose:
                    named = None
                continue
            value = self.ev(one, f)
            if one.kind == "SpreadElement":
                more = self.spread(value)
                args += more.items
                if more.loose:
                    args.append(Thing())
            else:
                args.append(value)
        block = node._fields.get("block")
        if block is None:
            return args, named, None, False
        there = block.kind in _FUNCTIONS and block._fields.get("own_names") is not None and "run" not in block._fields and block._fields.get("is_block", False)
        return args, named, self.function(block, f, False) if there else self.as_block(self.ev(block, f)), there

    def as_block(self, value: Any) -> Any:
        """&value"""
        if type(value) is Sym:
            return SymProc(value)
        if type(value) is Table:
            return _by_table(self, value, [], None, None)
        if type(value) is Obj and self.answers(value, "to_proc"):
            return self.send(value, "to_proc", [])
        return value

    def function(self, node: Any, f: Frame, lam: bool) -> Fn:
        fn = Fn(node, f, f.this, f.cls, f.lex, lam)
        self.made.append(fn)
        return fn

    def e_ArrowFunctionExpression(self, node: Any, f: Frame) -> Any:
        if "defines" in node._fields:
            return self.define(node, f)
        if "of_name" in node._fields:
            return SymProc(node.of_name)
        return self.function(node, f, not node._fields.get("is_block"))

    e_FunctionExpression = e_FunctionDeclaration = e_ArrowFunctionExpression

    def e_MethodDefinition(self, node: Any, f: Frame) -> Any:
        return None if node._fields.get("made") else self.ev(node.value, f)

    def define(self, node: Any, f: Frame) -> Any:
        """def name"""
        name, cls = node.defines, f.cls
        if node._fields.get("closure"):
            fn = Fn(node, f, None, cls, f.lex, True)
        else:
            fn = Fn(node, None, None, cls, f.lex, True)
        if node.whose if "whose" in node._fields else ():
            cls = self.eigen_of(self.ev(node.whose[0], f))
        elif node._fields.get("eigen") and cls.of is None:
            cls = self.eigen_of(f.this)
        fn.name, fn.owner, fn.cls = name, cls, cls
        self.put_method(cls, name, fn)
        self.made.append(fn)
        return Sym(name)

    def e_Send(self, node: Any, f: Frame) -> Any:
        name = node.name
        of = self.ev(node.object, f) if node.object is not None else f.this
        if of is None and node._fields.get("safe"):
            return None
        args, named, block, there = self.handed(node, f)
        if name == "[cut]=":
            how = node.how
            key = args[:2] if how == "," else [Reach(args[0], args[1], how == "...")]
            self.now = f
            self.send(of, "[]=", [*key, args[2]])
            return args[2]
        if node._fields.get("in_place") and name[-1] != "!":
            name += "!"
        if name.endswith("_with_index") and (name != "each_with_index" or args):
            of, name = Flow(of, name[:-11], []), "with_index"
        self.now = f
        if not there:
            return self.send(of, name, args, named, block)
        try:
            return self.send(of, name, args, named, block)
        except _Break as e:
            if e.frame.fn is None or e.frame.fn.node is not block.node:
                raise
            return e.value

    def e_CallExpression(self, node: Any, f: Frame) -> Any:
        if node.callee.kind != "Identifier":
            of = self.ev(node.callee, f)
            args, named, block, _ = self.handed(node, f)
            return self.call(of, args, named, block)
        name = node.callee.name
        if name == "defined?":
            return self.is_defined(node.arguments[0] if node.arguments else None, f)
        if node._fields.get("eigen") and f.cls.of is None and self.held_by(f.this) is not None:
            f = self.inside(self.eigen_of(f.this), f)
        args, named, block, there = self.handed(node, f)
        self.now = f
        try:
            if name == "&":
                block = f.home.block
                return self.call(block, args, named) if block is not None else self.wrong("LocalJumpError", "no block given (yield)")
            if name == "super":
                return self.above_it(node, f, args, named, block)
            if name == "lambda" and type(block) is Fn:
                return block
            return self.call_by_name(name, args, named, block, f, bool(node._fields.get("bare")))
        except _Break as e:
            if not there or e.frame.fn is None or e.frame.fn.node is not node.block:
                raise
            return e.value

    def inside(self, cls: Class, f: Frame) -> Frame:
        """class X ... end: a place of its own"""
        made = Frame(cls.of if cls.of is not None else self.value_of(cls), cls, (cls, *f.lex))
        return made

    def call_by_name(self, name: str, args: Rows[Any], named: Optional[Table], block: Any, f: Frame, bare: bool = False) -> Any:
        """run(x), and nobody says of whom"""
        fn = self.find(f.this, name)
        if fn is not None:
            return self.enter_method(fn, args, named, block, f.this)
        do = _KERNEL.get(name)
        if do is not None:
            return self.by_library(name, do, f.this, args, named, block)
        return self.send(f.this, name, args, named, block, own=True)

    def above_it(self, node: Any, f: Frame, args: Rows[Any], named: Optional[Table], block: Any) -> Any:
        """super"""
        fn, home = f.home.fn, f.home
        here: Optional[Frame] = f
        while here is not None and not (here.fn is not None and here.fn.owner is not None):
            here = here.up
        if here is not None:
            fn, home = here.fn, here
        if fn is None or fn.owner is None:
            return Thing()
        if node._fields.get("bare"):
            args, named = self.given_again(home)
        block = block if block is not None else home.block
        got = self.find(f.this, fn.name, fn.owner)
        if got is not None:
            return self.enter_method(got, args, named, block, f.this)
        return self.native(f.this, fn.name, args, named, block, fn.owner)

    def given_again(self, home: Frame) -> Tuple[Rows[Any], Optional[Table]]:
        """What this function was given, as its names stand by now"""
        args: Rows[Any] = []
        named: Optional[Table] = Table()
        for one in home.fn.node._fields.get("own_params", ()):
            inner = one.left if one.kind == "AssignmentPattern" else one.argument if one.kind == "RestElement" else one
            if one.kind == "ObjectPattern":
                for prop in one.properties:
                    target = prop.value.left if prop.value.kind == "AssignmentPattern" else prop.value
                    assert named is not None
                    named.items[Sym(prop.key.name)] = (Sym(prop.key.name), home.vars.get(target.bind))
            elif inner.kind == "Identifier":
                value = home.vars.get(inner.bind)
                args += value.items if one.kind == "RestElement" and type(value) is Row else [value]
        rest = home.fn.node._fields.get("own_rest")
        if rest is not None and type(home.vars.get(rest)) is Table and named is not None:
            named.items.update(home.vars[rest].items)
        return args, named if named is not None and named.items else None

    def enter_method(self, fn: Any, args: Rows[Any], named: Optional[Table], block: Any, this: Any) -> Any:
        kind = type(fn)
        if kind is Fn:
            return self.enter(fn, args, named, block, this)
        if kind is Getter:
            return self.fields_of(this).get("@" + fn.name)
        if kind is Setter:
            if type(this) is Obj and this.hard:
                return self.wrong("FrozenError")
            self.fields_of(this)["@" + fn.name] = args[0] if args else None
            return args[0] if args else None
        if kind is Old:
            return self.native(this, fn.name, args, named, block)
        return self.call(fn, args, named, block, this)

    def enter(self, fn: Fn, args: Rows[Any], named: Optional[Table], block: Any, this: Any = LACKS) -> Any:
        node = fn.node
        self.entered[node] = None
        strange = bool(args) and all(type(one) is Thing for one in args)
        deep = self.active.get(node, 0)
        if deep and strange or deep > 120:                          # (it calls itself with something of which nothing is known)
            if deep > 120:
                self.whole = False
            return Thing()
        if strange:
            seen = self.unasked[node] = self.unasked.get(node, 0) + 1
            if seen > 24:
                return Thing()
        asked = self.asked
        if deep > 2 and self.since.get(node, asked) != asked:       # something unknown decided whether it goes on
            return Thing()
        self.left -= 1
        f = Frame(fn.this if this is LACKS else this, fn.cls, fn.lex, fn.up)
        f.fn, f.own = fn, node._fields.get("own_names", frozenset())
        if fn.up is None or fn.owner is not None and this is not LACKS:
            f.back = f
            if fn.up is None:
                f.args, f.named, f.block = args, named, block
        elif fn.lam:
            f.back = f
        self.active[node], before = deep + 1, self.since.get(node)
        self.since[node] = asked
        try:
            told = self.hand_over(fn, args, named, block, f)
            if told is not None:
                return self.wrong("ArgumentError", told)
            for _ in range(1000):
                try:
                    return self.ev(node.body, f)
                except _Redo as e:
                    if e.frame is not f:
                        raise
                    self.charge(20)
            return Thing()
        except (_Return, _Next) as e:
            if e.frame is not f:
                raise
            return e.value
        except _Break as e:
            if e.frame is not f or not fn.lam:
                raise
            return e.value
        finally:
            self.active[node] = deep
            if before is None:
                self.since.pop(node, None)
            else:
                self.since[node] = before

    def hand_over(self, fn: Fn, args: Rows[Any], named: Optional[Table], block: Any, f: Frame) -> Optional[str]:
        """The names of a function get their values. What it gives: why that cannot be done"""
        fields = fn.node._fields
        for sign in fields.get("refuses") or ():
            if (named if sign == "**" else block) is not None:
                return "no keywords accepted" if sign == "**" else "no block accepted"
        params, rest_names = fields.get("own_params", ()), fields.get("own_rest")
        by_name = [one for row in params if row.kind == "ObjectPattern" for one in row.properties]
        rows = [one for one in params if one.kind != "ObjectPattern"]
        if named is not None and not by_name and rest_names is None:
            args, named = [*args, named], None
        must = sum(one.kind not in ("AssignmentPattern", "RestElement") for one in rows)
        stop = next((i for i, one in enumerate(rows) if one.kind == "RestElement"), None)
        n, may = len(args), len(rows) - must - (stop is not None)
        strict = fn.lam or fn.up is None
        if not strict:
            if n == 1 and (len(rows) > 1 or fields.get("own_open") and rows) and type(args[0]) in (Row, Obj, Thing):         # { |a, b| } takes a list apart
                if type(args[0]) is Thing:
                    args = [Thing() for _ in range(must + may)]
                elif type(args[0]) is Row and args[0].loose:
                    args = [*args[0].items, *(Thing() for _ in range(max(0, must + may - len(args[0].items))))]
                else:
                    args = self.as_rows(args[0])
            args = args[:must + may] if stop is None else args
            args = [*args, *[None] * (must - len(args))]
        elif n < must or n > must + may and stop is None:
            if type(args[-1] if args else None) is Thing or not self.guarded:                     # (*x, and nobody knows how many that are)
                args = [*args[:must + may], *(Thing() for _ in range(must - n))]
            else:
                return "wrong number of arguments (given %d, expected %s%s)" % (n, str(must) + ("+" if stop is not None else ".." + str(must + may) if may else ""),
                                                                                "; required keyword" + "s" * (len(by_name) > 1) + ": " + ", ".join(
                                                                                    one.key.name for one in by_name) if by_name and named is None and any(
                                                                                        one.value.kind != "AssignmentPattern" for one in by_name) else "")
        n = len(args)
        behind = 0
        for one in reversed(rows):                                  # those behind the last one that may be left out
            if one.kind in ("AssignmentPattern", "RestElement"):
                break
            behind += 1
        behind = behind if len(rows) != behind else 0
        extra = n - must
        at = 0
        for i, one in enumerate(rows):
            if one.kind == "AssignmentPattern":
                if extra > 0:
                    self.assign_new(one.left, args[at], f)
                    at, extra = at + 1, extra - 1
                else:
                    self.assign_new(one.left, None, f)
                    self.assign_new(one.left, self.ev(one.right, f), f)
            elif one.kind == "RestElement":
                many = max(0, n - at - behind)
                self.assign_new(one.argument, Row(list(args[at:at + many])), f)
                at, extra = at + many, 0
            else:
                self.assign_new(one, args[at] if at < n else None, f)
                at += 1
        if by_name or rest_names is not None:
            told = self.hand_names(by_name, rest_names, named, f)
            if told is not None:
                return told
        whose = fields.get("block")
        if whose is not None and fn.up is None:
            f.vars[whose.bind] = block
        inner = fields.get("own_block")
        if inner is not None:
            f.vars[inner] = block
        return None

    def hand_names(self, by_name: Rows[Any], rest: Any, named: Optional[Table], f: Frame) -> Optional[str]:
        """def f(a:, b: 1, **c)"""
        given = dict(named.items) if named is not None else {}
        missing = []
        for one in by_name:
            key = Sym(one.key.name)
            may = one.value.kind == "AssignmentPattern"
            target = one.value.left if may else one.value
            if key in given:
                self.assign_new(target, given.pop(key)[1], f)
            elif may:
                self.assign_new(target, self.ev(one.value.right, f), f)
            else:
                missing.append(":" + one.key.name)
                self.assign_new(target, Thing(), f)
        if missing and self.guarded and not (named is not None and named.loose):
            return "missing keyword%s: %s" % ("s" * (len(missing) > 1), ", ".join(missing))
        if rest is not None:
            f.vars[rest] = Table(given)
            f.vars[rest].loose = named is not None and named.loose
        elif given and self.guarded:
            try:
                return "unknown keyword%s: %s" % ("s" * (len(given) > 1), ", ".join(self.shown(key) for key, _ in given.values()))
            except _Unsure:
                return ""
        return None

    def assign_new(self, target: Any, value: Any, f: Frame) -> None:
        """A name of this call itself"""
        if target.kind == "Identifier":
            f.vars[target.bind] = value
        elif target.kind == "ArrayPattern":
            for one in target.elements:
                inner = one.argument if one is not None and one.kind == "RestElement" else one.left if one is not None and one.kind == "AssignmentPattern" else one
                if inner is not None and inner.kind == "Identifier":
                    f.vars[inner.bind] = None                       # (it is a name of this call, not of the one around it)
            self.take_apart(target.elements, value, f)

    def call(self, what: Any, args: Rows[Any], named: Optional[Table] = None, block: Any = None, this: Any = LACKS) -> Any:
        """what.call(args), and a block that gets something"""
        kind = type(what)
        if kind is Fn:
            return self.enter(what, args, named, block, this)
        if kind is Native:
            return what.do(args if named is None else [*args, named])
        if kind is SymProc:
            return self.send(args[0], what.name, args[1:], named, block) if args else self.wrong("ArgumentError", "no receiver given")
        if kind is Meth:
            if what.of is LACKS:
                return self.wrong("NoMethodError")
            return self.enter_method(what.fn, args, named, block, what.of) if what.fn is not None else self.native(what.of, what.name, args, named, block, what.at, what.kind == "own")
        if kind is Chain:
            if what.how == "curry":
                got = [*what.args, *args]
                return self.call(what.first, got, named, block) if len(got) >= what.many else Chain("curry", what.first, None, got, what.many)
            return self.call(what.then, [self.call(what.first, args, named, block)])
        if kind is Known:
            return self.known_call(what.name, args, named, block)
        if kind is Thing or what is None:
            for one in args:
                self.handed_out(one)
            return Thing()
        return self.send(what, "call", args, named, block)

    def give(self, block: Any, value: Any) -> Any:
        """The block gets this one thing"""
        return self.call(block, [value])

    def handed_out(self, value: Any) -> None:
        """What somebody else gets may be something else afterwards: we take it that it is not (most functions leave alone what they are given)"""

    def with_strangers(self, block: Any, this: Any = LACKS) -> None:
        """Somebody of whom nothing is known gets this block: he calls it with something"""
        if type(block) is Fn and block.node not in self.entered:
            self.share(4, 1000, lambda: self.quietly(lambda: self.enter(block, self.strangers(block.node), self.strange_names(block.node), None, this)))

    # -- a method is asked for -------------------------------------------------------------------------------------------------------

    def answers(self, value: Any, name: str) -> bool:
        """Does it have a method of this name? (of the file, or one that its class of the language has)"""
        if self.find(value, name) is not None:
            return True
        return self.has_native(value, name)

    def send(self, of: Any, name: str, args: Rows[Any], named: Optional[Table] = None, block: Any = None, own: bool = False) -> Any:
        """of.name(args)"""
        self.left -= 1
        if name in self.own_names:
            fn = self.find(of, name)
            if fn is not None:
                return self.enter_method(fn, args, named, block, of)
        return self.native(of, name, args, named, block, None, own)

    def native(self, of: Any, name: str, args: Rows[Any], named: Optional[Table], block: Any, at: Any = None, own: bool = False) -> Any:
        """A method that the language has itself (at: called by super out of this class)"""
        kind = type(of)
        if kind is Thing:
            return self.of_thing(of, name, args, named, block)
        if kind is Known and not (of.name in _CLASSES or of.name in _MODULES):                    # a function of the language
            return self.of_function(of, name, args, named, block)
        for table, value in self.tables(of):
            do = table.get(name)
            if do is not None:
                if (name in _TAKES or block is not None and name in _TAKES_WITH_BLOCK) and kind is not Known and kind is not Class:
                    wrong = self.another_number(value, name, args, named, block)
                    if wrong is not None:
                        return self.wrong("ArgumentError", wrong)
                return self.by_library(name, do, value, args, named, block)
        if block is None and name in _FLOWING and self.flows(of, name):
            return Flow(of, name, args)
        if own and name in _KERNEL:
            return self.by_library(name, _KERNEL[name], of, args, named, block)
        if at is not None and name in ("initialize", "inherited", "included", "extended", "prepended", "respond_to_missing?", "const_added") or \
                at is not None and re.fullmatch(r"(?:singleton_)?method_(?:added|removed|undefined)", name):
            return self.begun(of, name, args, named)
        missing = self.find(of, "method_missing") if at is None or name != "method_missing" else None
        if missing is not None:
            return self.enter_method(missing, [Sym(name), *args], named, block, of)
        base = of.name if kind is Known else of.base if kind is Class else of.cls.base if kind is Obj else "Object"
        if self.is_strange(of) or name not in _ALL_NAMES and (kind is not Obj or of is self.main) or type(of) is Class and name not in _ALL_NAMES and of.base != "Object" or base not in _ALL_TOLD:
            self.missed = name, args
            self.with_strangers(block)
            return Thing()
        if name == "method_missing" and args and type(args[0]) is Sym:
            return self.wrong_name(args[0], of, args[1:])
        return self.wrong_name(name, of, args)

    def another_number(self, of: Any, name: str, args: Rows[Any], named: Optional[Table], block: Any) -> Optional[str]:
        """What the language says when its own method gets another number of arguments than it takes"""
        kind = "NilClass" if of is None else (_TABLES.get(type(of)) or ("",))[0]
        if not kind and type(of) is Obj:
            kind = "Exception" if "Exception" in above(of.cls.base) else of.cls.base
        least, most = _TAKES_THERE.get((kind, name)) or _TAKES.get(name, (0, 99))
        given = len(args)
        if named is not None and name not in _KEYWORDS:
            given += 1
        if block is not None:
            least, most = _TAKES_WITH_BLOCK.get(name, (least, most)) if kind != "StringIO" else (0, 99)
        if least <= given <= most or any(type(one) is Thing for one in args) or named is not None and named.loose:
            return None
        if name == "match" or kind != "Array" and name in ("count", "find_index") or kind == "Range" and name in ("first", "last", "min"):
            least, most = (1, 2) if name == "match" else (1, 1)     # (that is what it says)
        return "wrong number of arguments (given %d, expected %s)" % (given, str(least) if least == most else "%d+" % least if most == 99 else "%d..%d" % (least, most))

    def wrong_name(self, name: str, of: Any, args: Rows[Any] = ()) -> Any:
        """There is no such method"""
        if not self.guarded:
            return Thing()
        error = self.error_of("NoMethodError", None)
        error.fields.update(name=Sym(name), receiver=of, args=Row(list(args)))
        raise Thrown(error)

    def begun(self, of: Any, name: str, args: Rows[Any], named: Optional[Table]) -> Any:
        """super in initialize, and there is none above it in this file"""
        if name == "respond_to_missing?":
            return False
        if name != "initialize" or type(of) is not Obj:
            return None
        self.build(of, args, named)
        return None

    def of_thing(self, of: Thing, name: str, args: Rows[Any], named: Optional[Table], block: Any) -> Any:
        """Something from elsewhere is asked"""
        if name in _SAYS_ITSELF:
            return of
        if name in ("==", "!=", "equal?", "eql?", "===") and args and args[0] is of:
            return name != "!="
        if name in ("send", "__send__", "public_send") and args:
            return Thing()
        if name in ("tap", "then", "yield_self") and block is not None:
            got = self.give(block, of)
            return of if name == "tap" else got
        if block is not None:
            self.with_strangers(block)
        fields = of.fields = of.fields if of.fields is not None else {}
        if name[-1:] == "=" and name[:1].isalpha() and len(args) == 1:
            fields[name[:-1]] = args[0]
            return args[0]
        if args or named is not None or block is not None or not (name[:1].isalpha() or name[:1] == "_") or name in ("gets", "read", "readline", "next", "shift", "pop", "getc"):
            return Thing()
        if name not in fields:
            fields[name] = Thing()
        return fields[name]

    def by_library(self, name: str, do: Any, of: Any, args: Rows[Any], named: Optional[Table], block: Any) -> Any:
        """A function of the language: what it gives, or Thing when that is not worked out here"""
        do, lazy = do
        if block is None and name in _FLOWING and self.flows(of, name) and not (args and name in _WITH_ARGS):
            return Flow(of, name, args if named is None or name != "step" else [*args, *[named_as(named, "to")][len(args):], named_as(named, "by", 1)][:2])
        if not lazy and (any(type(one) is Thing or type(one) is Str and one.text is None for one in args)):
            self.with_strangers(block)
            self.not_known(of, name)
            return Thing() if name[-1:] != "!" else of
        guarded = self.guarded
        try:
            return do(self, of, args, named, block)
        except _Odd as e:
            return self.wrong(e.name, e.said, e.more)
        except _Unsure:
            pass
        except (TypeError, ValueError, IndexError, KeyError, OverflowError, AttributeError, UnicodeError) as e:
            self.not_done.append((name, type(of).__name__, repr(e)[:100]))
        self.guarded = guarded
        self.not_known(of, name)
        return Thing()

    def not_known(self, of: Any, name: str) -> None:
        """Something happened to it, and what is not worked out here"""
        if name not in _CHANGING:
            return
        kind = type(of)
        if kind is Str:
            of.text = None
        elif kind in (Row, Table, Bag):
            of.loose = True

    def new(self, cls: Any, args: Rows[Any], named: Optional[Table], block: Any) -> Any:
        """cls.new(args)"""
        if type(cls) is Known:
            do = _NEW.get(cls.name) or (_NEW["Exception"] if "Exception" in above(cls.name) else None)
            if do is not None and self.find(Obj(self.open(cls.name)), "initialize") is None:
                return self.by_library("new", (do, True), cls, args, named, block)
            if cls.name != "Object":
                self.with_strangers(block)
                return Thing()
            cls = self.object
        made = Obj(cls)
        cls.last = made
        base = cls.base
        if base != "Object":
            made.data = self.empty_of(base, cls)
        build = self.find(made, "initialize")
        if build is not None:
            self.enter_method(build, args, named, block, made)
        elif base == "Object" and not cls.loose:
            if args and self.guarded:
                return self.wrong("ArgumentError", "wrong number of arguments (given %d, expected 0)" % len(args))
        else:
            self.build(made, args, named, block)
        return made

    @staticmethod
    def empty_of(base: str, cls: Class) -> Any:
        """What an object of a class that is made from one of the language holds"""
        kind = next((one for one in above(base) if one in ("String", "Array", "Hash", "Set", "Exception")), None)
        return Str("") if kind == "String" else Row([]) if kind == "Array" else Table() if kind == "Hash" else Bag() if kind == "Set" else \
            Str(cls.name) if kind == "Exception" else None

    def build(self, made: Obj, args: Rows[Any], named: Optional[Table], block: Any = None) -> None:
        """What the class of the language does with what new gets"""
        cls = made.cls
        if cls.members is not None:
            if named is not None and (cls.base == "Data" or cls.named or not args):
                for key, value in named.items.values():
                    made.fields["@" + str(key)] = value
                strange = [str(key) for key, _ in named.items.values() if str(key) not in cls.members]
                missing = [one for one in cls.members if Sym(one) not in named.items] if cls.base == "Data" else []
                if self.guarded and (missing or strange):
                    raise Thrown(self.error_of("ArgumentError", "missing keyword%s: %s" % ("s" * (len(missing) > 1), ", ".join(":" + one for one in missing)) if missing else
                                               "unknown keywords: " + ", ".join(strange) if cls.base != "Data" else "unknown keyword%s: %s" % ("s" * (len(strange) > 1), ", ".join(":" + one for one in strange))))
                rows = cls.members if cls.base != "Data" else ()
            else:
                if named is not None:
                    args = [*args, named]
                if self.guarded and cls.named and args:
                    raise Thrown(self.error_of("ArgumentError", "wrong number of arguments (given %d, expected 0)" % len(args)))
                if self.guarded and (len(args) > len(cls.members) or cls.base == "Data" and len(args) < len(cls.members)):
                    missing = cls.members[len(args):]
                    raise Thrown(self.error_of("ArgumentError", "struct size differs" if cls.base != "Data" else "missing keyword%s: %s" % (
                        "s" * (len(missing) > 1), ", ".join(":" + one for one in missing)) if missing else None))
                for name, value in zip(cls.members, args):
                    made.fields["@" + name] = value
                rows = cls.members
            for name in rows:
                made.fields.setdefault("@" + name, None)
            made.hard = cls.base == "Data"
            return
        kind = type(made.data)
        if "Exception" in above(cls.base):
            made.data = args[0] if args and type(args[0]) is Str else Str(self.said(args[0]) if args else cls.name)
        elif kind is not type(None):
            got = _NEW[_KIND[kind]](self, self.named_known(_KIND[kind]), args, named, block)
            made.data = got if type(got) is kind else made.data

    # -- classes are declared --------------------------------------------------------------------------------------------------------------

    def e_ClassDeclaration(self, node: Any, f: Frame) -> Any:
        """class A < B, module C, class A::B"""
        module = node.begins == "module"
        above_ = self.ev(node.parent, f) if node._fields.get("parent") is not None else None
        path = node.path
        around: Class = f.cls if f.lex else self.object
        if len(path) > 1:
            held = self.held_by(self.at_path("::".join(path[:-1]), f))
            around = held if held is not None else Class(None)
        name = path[-1]
        cls = around.consts.get(name)
        if type(cls) is not Class:
            known = self.known_const(name) if around is self.object else self.known_const((around.name or "") + "::" + name) if around.known else LACKS
            if type(cls) is Known or type(known) is Known and cls is None:
                cls = self.held_by(cls or known)
            if type(cls) is not Class:
                full = name if around is self.object or around.name is None else around.name + "::" + name
                cls = self.made_class(full, above_, module)
                self.set_const(around, name, cls)
                self.told_above(cls, above_)
        elif above_ is not None and cls.parent is None and type(above_) is Class:
            cls.parent = above_
            self.lines.clear()
        return self.in_class(cls, node.body.body, f)

    def made_class(self, name: Optional[str], parent: Any, module: bool = False) -> Class:
        kind = type(parent)
        if kind is Class:
            return Class(name, parent, "Object", module)
        cls = Class(name, None, parent.name if kind is Known and parent.name in _CLASSES else "Object", module)
        cls.loose = parent is not None and kind is not Known or kind is Known and parent.name not in _OWN_BASES and parent.name != "Object"
        return cls

    def told_above(self, cls: Class, parent: Any) -> None:
        """The class above it hears of it"""
        if parent is not None and self.find(parent, "inherited") is not None:
            self.send(parent, "inherited", [cls])

    def in_class(self, cls: Class, body: Any, f: Frame) -> Any:
        inner = self.inside(cls, f)
        held, cls.alone = cls.alone, False
        try:
            return self.block(body, inner)
        finally:
            cls.alone = held

    def e_Eigen(self, node: Any, f: Frame) -> Any:
        """class << self"""
        return self.in_class(self.eigen_of(self.ev(node.whose, f)), node.body, f)

    def e_Alias(self, node: Any, f: Frame) -> Any:
        cls = self.eigen_of(f.this) if node.eigen and f.cls.of is None else f.cls
        self.named_again(cls, node.new, node.old)
        return Sym(node.new)

    def named_again(self, cls: Class, new: str, old: str) -> None:
        """alias new old"""
        if new[:1] == "$":
            self.globals[new] = self.globals.get(old, self.elsewhere(old))
            return
        fn = None
        if old in self.own_names:
            whole = self.chain(cls.of) if cls.of is not None else self.line(cls)
            if self.object not in whole:
                whole = [*whole, self.object]
            fn = next((one.methods[old] for one in whole if type(one) is Class and old in one.methods), None)
        if fn is None and (cls is self.object or cls.of is not None) and old in _KERNEL and self.known_function(old) is not None:
            fn = self.known_function(old)
        self.put_method(cls, new, fn if fn is not None else Old(old))

    def known_function(self, name: str) -> Any:
        """method(:eval): a function of the language that has a name of its own here"""
        return self.named_known(name) if name in _KERNEL else None

    # -- defined?(x) ------------------------------------------------------------------------------------------------------------------------

    def says_it_has(self, of: Any, name: str) -> bool:
        """respond_to_missing? of the file's own"""
        asked = self.find(of, "respond_to_missing?")
        return asked is not None and self.sure(self.enter_method(asked, [Sym(name), True], None, None, of))

    def is_defined(self, node: Any, f: Frame) -> Any:
        while node is not None and node.kind == "ParenthesizedExpression":
            if node._fields.get("copied"):                          # String.new
                return Str("method")
            node = node.expression
        if node is None:
            return None
        kind = node.kind
        said: Optional[str] = "expression"
        if kind == "Identifier":
            name = node.name
            if name[:1] == "$":
                said = "global-variable" if name in self.globals or name in ("$0", "$stdout", "$stderr", "$stdin", "$~", "$!", "$,", "$/", "$:", "$_") or name[1:].isdigit() and self.global_(name, f) is not None else None
            elif name[:1].isupper():
                got = self.const(name, f)
                if type(got) is Thing:
                    return got
                said = "constant"
            else:
                said = "local-variable" if node.bind.name != "&" else "expression"
        elif kind == "MemberExpression":
            if node._fields.get("constant") is not None:
                got = self.quietly(lambda: self.ev(node, f))
                return got if type(got) is Thing else Str("constant")
            if node.computed or node._fields.get("by_name"):
                said = "method"
            elif node._fields.get("of_class"):
                cls = self.shared_place(node.property.name, f)
                said = "class variable" if cls is not None and node.property.name in cls.shared else None
            else:
                said = "instance-variable" if node.property.name in self.fields_of(f.this) else None
        elif kind in ("AssignmentExpression", "Append") and (kind != "Append" or node._fields.get("sets")):
            said = "assignment"
        elif kind == "ThisExpression":
            said = "self"
        elif kind == "Literal" and node.value is None:
            said = node.raw
        elif kind == "CallExpression" and node.callee.kind == "Identifier":
            name = node.callee.name
            if name == "&":
                said = "yield" if f.home.block is not None else None
            elif name == "super":
                fn = f.home.fn
                said = "super" if fn is not None and fn.owner is not None and self.find(f.this, fn.name, fn.owner) is not None else None
            else:
                said = "method" if self.find(f.this, name) is not None or name in _KERNEL or self.says_it_has(f.this, name) else None
        elif kind in ("Send", "BinaryExpression"):
            if kind == "Send":
                of = self.quietly(lambda: self.ev(node.object, f))
                if type(of) is Thing:
                    return of
                said = "method" if self.answers(of, node.name) or self.says_it_has(of, node.name) else None
            else:
                said = "method"
        elif kind == "UnaryExpression" or kind == "Append":
            said = "method"
        return Str(said) if said is not None else None

    # -- what the values are ------------------------------------------------------------------------------------------------------------------

    def class_of(self, value: Any) -> Any:
        if type(value) is Obj:
            return self.value_of(value.cls)
        cls = self.held_by(value)
        if cls is not None:
            return self.named_known("Module" if cls.module else "Class")
        if type(value) is Meth and value.of is LACKS:
            return self.named_known("UnboundMethod")
        kind = type(value)
        return self.named_known("TrueClass" if value is True else "FalseClass" if value is False else _KIND.get(kind, "Object")) if kind not in (Thing, Bunch, Fib, Done, Known) else Thing()

    def is_a(self, value: Any, cls: Any) -> Any:
        """value.is_a?(cls): True, False, or a Thing"""
        what = self.held_by(cls)
        if type(value) is Thing or what is None:
            return Thing()
        line = self.chain(value)
        if what in line or what.known and what.name in line:
            return True
        return Thing() if self.is_strange(value) or type(value) in (Bunch, Fib, Done) else False

    def text(self, value: Any) -> str:
        """Where the language wants a text"""
        if type(value) is Obj and type(value.data) is Str:
            value = value.data
        if type(value) is Str:
            if value.text is None:
                raise _Unsure
            return value.text
        if type(value) is Thing:
            raise _Unsure
        if type(value) is Obj and self.find(value, "to_str") is not None:
            return self.text(self.send(value, "to_str", []))
        raise _Odd("TypeError", "no implicit conversion of %s into String" % self.kind_said(value))

    def name_in(self, value: Any) -> str:
        """Where it wants a name: :a or "a" """
        return str(value) if type(value) is Sym else self.text(value)

    def int_of(self, value: Any) -> int:
        """Where it wants a whole number"""
        if type(value) is int:
            return value
        if type(value) is float:
            if value != value or value in (math.inf, -math.inf):
                raise _Odd("FloatDomainError", in_figures(value))
            return int(value)
        if type(value) is Thing:
            raise _Unsure
        if type(value) is Obj and self.find(value, "to_int") is not None:
            return self.int_of(self.send(value, "to_int", []))
        raise _Odd("TypeError", "no implicit conversion %s %s Integer" % (("from nil", "to") if value is None else ("of " + self.kind_said(value), "into")) if value is not None else
                   "no implicit conversion from nil to integer")

    def kind_said(self, value: Any) -> str:
        if value is None or value is True or value is False:
            return "nil" if value is None else "true" if value else "false"
        cls = self.class_of(value)
        name = getattr(cls, "name", None)
        if name is None:
            raise _Unsure
        return str(name)

    def said(self, value: Any) -> Optional[str]:
        """value.to_s; None: nobody knows"""
        kind = type(value)
        if kind is Str:
            return value.text
        if kind is Sym:
            return str(value)
        if value is None:
            return ""
        if kind is int:
            return str(value) if abs(value) < 1 << 12000 else None
        if kind is Thing:
            return None
        if kind is Obj and self.find(value, "to_s") is not None:
            got = self.send(value, "to_s", [])
            return got.text if type(got) is Str else None
        try:
            return self.plain_said(value)
        except (_Unsure, _Odd):
            return None

    def plain_said(self, value: Any) -> str:
        kind = type(value)
        if kind is Obj:
            if value is self.main:
                return "main"
            if type(value.data) is Str:
                if value.data.text is None:
                    raise _Unsure
                return value.data.text
            if value.data is not None:
                return self.plain_said(value.data)
            if value.cls.members is None:
                raise _Unsure
        if kind is Rx:
            return "(?%s-%s:%s)" % (value.flags, "".join(c for c in "mix" if c not in value.flags), value.source) if value.flags != "imx" else "(?mix:%s)" % value.source
        if kind is Match:
            return str(value.m.groups[0])
        if kind is Reach:
            begin, end = self.said(value.begin), self.said(value.end)
            if begin is None or end is None:
                raise _Unsure
            return begin + ("..." if value.open else "..") + end
        return self.shown(value)

    def with_shown(self, said: str, value: Any) -> Optional[str]:
        """The text of an error that shows this value (None: how it is shown depends on more than the file)"""
        try:
            return said + self.shown(value)
        except _Unsure:
            return None

    def shown(self, value: Any) -> str:
        """value.inspect"""
        kind = type(value)
        if value is None or value is True or value is False:
            return "nil" if value is None else "true" if value else "false"
        if kind is int:
            return str(value)
        if kind is float:
            return in_figures(value)
        if kind is Str:
            if value.text is None:
                raise _Unsure
            self.charge(len(value.text) >> 8)
            return quoted(value.text)
        if kind is Sym:
            return ":" + (value if _NAME_RE.fullmatch(value) else quoted(value))
        if kind in (Class, Known):
            if value.name is None or self.held_by(value) is None:
                raise _Unsure
            return str(value.name)
        if kind is Obj and self.find(value, "inspect") is not None:
            return self.text(self.send(value, "inspect", []))
        if kind is Rx:
            return "/" + value.source + "/" + value.flags.replace("im", "mi")
        if len(self.showing) > 20 or id(value) in self.showing or getattr(value, "loose", False):
            raise _Unsure
        self.showing.append(id(value))
        try:
            self.charge(1)
            if kind is Row:
                self.charge(len(value.items))
                return "[" + ", ".join(self.shown(one) for one in value.items) + "]"
            if kind is Reach:
                both = value.begin is None and value.end is None
                return ("" if value.begin is None and not both else self.shown(value.begin)) + ("..." if value.open else "..") + ("" if value.end is None and not both else self.shown(value.end))
            if kind is Table and not value.items:
                return "{}"
            if kind is Obj and value.cls.members is not None:
                name = "" if value.cls.name is None else value.cls.name + " "
                return "#<%s %s%s>" % ("data" if value.cls.base == "Data" else "struct", name, ", ".join(
                    one + "=" + self.shown(value.fields.get("@" + one)) for one in value.cls.members))
            if kind is Obj and value.data is not None:
                if "Exception" in above(value.cls.base):
                    said, name = self.message(value), self.kind_said(value)
                    return "#<%s: %s>" % (name, said) if said and "\n" not in said else name if not said else self.no_way()
                return self.shown(value.data)
        finally:
            self.showing.pop()
        raise _Unsure

    @staticmethod
    def no_way() -> str:
        raise _Unsure

    def message(self, error: Obj) -> str:
        """error.message"""
        for name in ("message", "to_s"):
            if self.find(error, name) is not None:
                return self.text(self.send(error, name, []))
        return self.text(error.data) if type(error.data) is Str else self.no_way()

    # -- tables ---------------------------------------------------------------------------------------------------------------------------------

    def key_of(self, value: Any) -> Any:
        """What a key counts as: 1 and 1.0, "a" and :a are not the same"""
        kind = type(value)
        if kind is Sym or kind is int or value is None:
            return value
        if kind is Str:
            return ("s", value.text) if value.text is not None else ("#", id(value))
        if kind is bool or kind is float:
            return kind.__name__, value
        if kind in _HOLDS or kind is Obj or kind is Reach:
            self.charge(1 + (0 if kind is Obj or kind is Reach else len(value.items)))      # (x = {1 => x, 2 => x} in a loop: each is gone through)
        if kind is Row and not value.loose:
            return ("a", *(self.key_of(one) for one in value.items))
        if kind is Table:
            return "h", frozenset((key, self.key_of(one)) for key, (_, one) in value.items.items())
        if kind is Obj:
            if value.cls.members is not None:
                return ("o", id(value.cls), *(self.key_of(value.fields.get("@" + one)) for one in value.cls.members))
            if type(value.data) in (Str, Row):
                return self.key_of(value.data)
            if self.find(value, "hash") is not None and self.find(value, "eql?") is not None:
                return "hash", self.key_of(self.send(value, "hash", []))
        if kind is Reach:
            return "r", self.key_of(value.begin), self.key_of(value.end), value.open
        if kind is Rx:
            return "x", value.source, value.flags
        return "#", id(value)

    def put(self, table: Table, key: Any, value: Any) -> None:
        if type(key) is Str and not key.hard:
            key = Str(key.text, True)
        what = self.key_of(key)
        if type(key) is Thing or type(key) is Str and key.text is None:                          # (it can be any of them)
            table.loose = True
        held = table.items.get(what)
        if held is None and table.busy:
            raise _Odd("RuntimeError", _NO_NEW_KEY)
        table.items[what] = (held[0] if held is not None else key, value)
        if len(table.items) > MOST_ITEMS:
            raise _Unsure

    def at_key(self, table: Table, key: Any) -> Any:
        """table[key]"""
        held = table.items.get(self.key_of(key))
        if held is not None:
            return held[1]
        unknown = type(key) is Thing or type(key) is Str and key.text is None
        if unknown and table.make is not None and not table.busy:   # (it can put something there)
            self.call(table.make, [table, key])
        if unknown or table.loose:
            return Thing()
        if table.make is not None:
            return self.call(table.make, [table, key])
        return table.other

    # -- alike, and which comes first ----------------------------------------------------------------------------------------------------------------

    def equal(self, a: Any, b: Any) -> Optional[bool]:
        """a == b; None: nobody knows"""
        if a is b:
            return a == a if type(a) is float else True
        x, y = type(a), type(b)
        if x is Obj and self.find(a, "==") is not None:
            got = self.send(a, "==", [b])
            return None if type(got) is Thing else self.sure(got)
        if x is Thing or y is Thing:
            return None
        if x in (int, float) and y in (int, float):
            return bool(a == b)
        if x is Obj and a.data is not None and "Exception" not in above(a.cls.base):
            return self.equal(a.data, b)
        if y is Obj and b.data is not None and x is type(b.data):
            return self.equal(a, b.data)
        if x is not y:
            return self.sure(self.send(b, "==", [a])) if y is Obj and x in (int, float) and self.find(b, "==") is not None else None if Bunch in (x, y) else False
        if x is Str:
            return a.text == b.text if a.text is not None and b.text is not None else None
        if x is Sym:
            return str(a) == str(b)
        if x is Row:
            self.charge(1 + len(a.items))
            if a.loose or b.loose:
                return None
            if len(a.items) != len(b.items):
                return False
            return self.all_equal(zip(list(a.items), list(b.items)))
        if x is Table:
            self.charge(1 + len(a.items))
            if a.loose or b.loose:
                return None
            if a.items.keys() != b.items.keys():
                return False if len(a.items) != len(b.items) or not any(type(key) is tuple and key[0] == "#" for key in (*a.items, *b.items)) else None
            return self.all_equal((pair[1], b.items[key][1]) for key, pair in list(a.items.items()))
        if x is Reach:
            return self.all_equal(((a.begin, b.begin), (a.end, b.end))) if a.open == b.open else False
        if x is Bag:
            return a.items.keys() == b.items.keys() if not a.loose and not b.loose else None
        if x is Rx:
            return a.source == b.source and a.flags == b.flags
        if x is Obj:
            if a.cls.members is not None and a.cls is b.cls:
                return self.all_equal((a.fields.get("@" + one), b.fields.get("@" + one)) for one in a.cls.members)
            if type(a.data) is Str and a.cls is b.cls:
                return self.equal(a.data, b.data)
            return False
        if x is Meth:
            return self.equal(a.of, b.of) if a.name == b.name and a.fn is b.fn else False
        return False if x in (Class, Known, Fn, SymProc, Flow, bool) else None

    def all_equal(self, pairs: Iterable[Tuple[Any, Any]]) -> Optional[bool]:
        out: Optional[bool] = True
        for a, b in pairs:
            got = self.equal(a, b)
            if got is False:
                return False
            out = out if got else None
        return out

    def alike(self, a: Any, b: Any) -> bool:
        """a == b, as a test"""
        got = self.equal(a, b)
        return got if got is not None else self.decide()

    def order(self, a: Any, b: Any) -> Optional[int]:
        """a <=> b; None: they cannot be compared"""
        x, y = type(a), type(b)
        if x is Thing or y is Thing:
            raise _Unsure
        if x in (int, float) and y in (int, float):
            return None if a != a or b != b else (a > b) - (a < b)
        if x is Obj and self.find(a, "<=>") is not None:
            return self.sign_of(self.send(a, "<=>", [b]))
        if x is Obj and a.data is not None:
            return self.order(a.data, b)
        if y is Obj and b.data is not None:
            return self.order(a, b.data)
        if x is not y:
            return None
        if x is Str:
            if a.text is None or b.text is None:
                raise _Unsure
            return (a.text > b.text) - (a.text < b.text) if a.text.isascii() or b.text.isascii() or not (jh_rubytext.is_binary(a.text) or jh_rubytext.is_binary(b.text)) else self.no_order()
        if x is Sym:
            return (str(a) > str(b)) - (str(a) < str(b))
        if x is Row:
            if a.loose or b.loose:
                raise _Unsure
            for one, other in zip(list(a.items), list(b.items)):
                self.charge(1)
                got = self.order(one, other)
                if got != 0:
                    return got
            return (len(a.items) > len(b.items)) - (len(a.items) < len(b.items))
        if x is Class or x is Known:
            return 0 if a is b else -1 if self.below(a, b) else 1 if self.below(b, a) else None
        return 0 if self.equal(a, b) else None

    @staticmethod
    def no_order() -> int:
        raise _Unsure

    def sign_of(self, value: Any) -> Optional[int]:
        """What a comparison gave"""
        if type(value) is Thing:
            raise _Unsure
        if value is None:
            return None
        got = self.order(value, 0)
        if got is None:
            raise _Odd("ArgumentError", "comparison of %s with 0 failed" % self.kind_said(value))
        return got

    def compared(self, a: Any, b: Any) -> int:
        """Which comes first: they must be comparable"""
        got = self.order(a, b)
        if got is None:
            raise _Odd("ArgumentError", "comparison of %s with %s failed" % (self.kind_said(a), self.shown(b) if type(b) in (int, float, type(None), bool) else self.kind_said(b)))
        return got

    def below(self, a: Any, b: Any) -> bool:
        """class a < class b"""
        one, other = self.held_by(a), self.held_by(b)
        if one is None or other is None:
            raise _Unsure
        line = self.line(one)
        return other in line or other.known and other.name in line

    def in_order(self, items: Rows[Any], block: Any = None, keys: Optional[Rows[Any]] = None) -> Rows[Any]:
        """sort, sort_by: both halves first, and then the two put together (a block sees them in this order)"""
        self.charge(len(items))

        def by_block(a: Any, b: Any) -> int:
            got = self.sign_of(self.call(block, [a, b]))
            if got is None:
                raise _Odd("ArgumentError", "comparison of %s with %s failed" % (self.kind_said(a), self.kind_said(b)))
            return got
        compare = by_block if block is not None else self.compared
        held = keys if keys is not None else items

        def halves(rows: Rows[int]) -> Rows[int]:
            if len(rows) < 2:
                return rows
            a, b = halves(rows[:len(rows) // 2]), halves(rows[len(rows) // 2:])
            out: Rows[int] = []
            i = j = 0
            while i < len(a) and j < len(b):
                if compare(held[a[i]], held[b[j]]) <= 0:
                    out.append(a[i])
                    i += 1
                else:
                    out.append(b[j])
                    j += 1
            return out + a[i:] + b[j:]
        return [items[i] for i in halves(list(range(len(items))))]

    # -- one after the other -------------------------------------------------------------------------------------------------------------------------------

    def is_row(self, of: Any) -> bool:
        kind = type(of)
        return kind in (Row, Table, Reach, Bag, Flow, Lazy, Buf, Str, int, float) or kind is Obj and (of.data is not None or of.cls.members is not None or "Enumerable" in self.line(of.cls))

    def flows(self, of: Any, name: str) -> bool:
        """Does this method give an enumerator when there is no block?"""
        return name in _FLOWING_ALONE if type(of) in (Str, int, float) else self.is_row(of)

    def walk(self, of: Any, do: Callable[[Any], Any]) -> None:
        """Each of them, one after the other"""
        self.yields(of, lambda got: do(packed(got)))

    def yields(self, of: Any, do: Callable[[Rows[Any]], Any]) -> None:
        """The same, and what is handed over together ( y.yield 1, 2 ) comes as it is"""
        kind = type(of)
        if kind is Obj:
            if self.find(of, "each") is not None:
                self.send(of, "each", [], None, Native(do))
                return
            if of.cls.members is not None:
                of, kind = Row([of.fields.get("@" + one) for one in of.cls.members]), Row
            else:
                of, kind = of.data, type(of.data)
        if kind is Flow:
            self.flow_into(of, do)
            return
        if kind is Thing or kind not in (Row, Table, Reach, Bag, Lazy, Buf, Bunch):
            if kind is not Thing:
                raise _Odd("NoMethodError")
            if self.decide():
                do([Thing()])
            return
        least = self.left - max(4000, self.left // 3)
        asked, unsure = self.asked, 0
        if kind is Table:
            of.busy += 1
        try:
            for one in self.pull(of):
                self.charge(1)
                do([one])
                if self.asked != asked:
                    asked, unsure = self.asked, unsure + 1
                    if unsure > MOST_ASKED:
                        return
                if self.left < least:                               # it would go on for ever, or nearly so
                    self.whole = False
                    raise _Unsure
        finally:
            if kind is Table:
                of.busy -= 1
        if kind is Table and of.loose:
            do([Row([Thing(), Thing()])])
        elif kind in (Row, Bag) and of.loose:
            do([Thing()])

    def pull(self, of: Any) -> Iterator[Any]:
        """The same, when nobody else has a say in it"""
        kind = type(of)
        if kind is Row:
            i = 0
            while i < len(of.items):                                # (what is put behind it meanwhile comes too)
                yield of.items[i]
                i += 1
        elif kind is Table or kind is Bunch:
            for key in list(of.items):
                pair = of.items.get(key)
                if pair is not None:
                    yield Row([pair[0], pair[1]])
        elif kind is Reach:
            yield from self.steps(of)
        elif kind is Bag:
            yield from list(of.items.values())
        elif kind is Lazy:
            yield from of.begin()
        elif kind is Buf:
            said = self.text(of.said)[of.at:]
            of.at += len(said)
            yield from (Str(one) for one in said.splitlines(True))
        else:
            rows, more = self.rows_of(of)
            yield from list(rows)
            if more:
                raise _Unsure

    def steps(self, of: Reach) -> Iterator[Any]:
        """The items of a..b"""
        if type(of.begin) is Str:
            begin = self.text(of.begin)
            if of.end is None:
                raise _Unsure
            for one in between(begin, self.text(of.end), of.open):
                yield Str(one)
            return
        if type(of.begin) in (Obj, Thing) or type(of.end) is Thing:
            raise _Unsure
        yield from whole_steps(of.begin, of.end, of.open)

    def flow_into(self, flow: Flow, do: Callable[[Rows[Any]], Any]) -> Any:
        """An enumerator goes through what it is made of, and gives what the method gives"""
        if flow.name == "%block":                                   # Enumerator.new { |y| y << 1 }
            return self.call(flow.of, [Giver(do)])
        return self.send(flow.of, flow.name, flow.args, None, Native(do))

    def rows_of(self, of: Any) -> Tuple[Rows[Any], bool]:
        """All that it gives; and is there more?"""
        kind = type(of)
        if kind is Row and not of.loose:
            return of.items, False
        if kind is Flow and of.rows is not None:
            return of.rows, of.more
        rows: Rows[Any] = []
        end = _Enough(None)

        def take(value: Any) -> None:
            if len(rows) >= (_MOST_YIELDS if kind is Flow else MOST_ITEMS):
                raise end
            rows.append(value)
        more: Any = False
        try:
            if kind is Flow:
                got = self.flow_into(of, lambda got: take(packed(got)))
                of.args = of.args if of.name != "%block" else [got]
            else:
                self.walk(of, take)
        except _Enough as e:
            if e is not end:
                raise
            more = True
        except Thrown as e:                                         # (told to him who asks for more than what came before that)
            if kind is not Flow or not rows:
                raise
            more = e
        if kind is Flow:
            of.rows, of.more = rows, more
        elif getattr(of, "loose", False) and kind is not Obj:
            rows.pop()
            more = True
        return rows, more

    def listed(self, of: Any) -> Rows[Any]:
        """All of them, when it is known which they are"""
        rows, more = self.rows_of(of)
        if type(more) is Thrown:
            raise more
        if more:
            raise _Unsure
        return rows

    def to_row(self, of: Any) -> Row:
        rows, more = self.rows_of(of)
        return Row(list(rows), more)

    def pulled(self, of: Any, many: int) -> Rows[Any]:
        """At most so many of them"""
        out: Rows[Any] = []

        def take(value: Any) -> bool:
            out.append(value)
            return len(out) >= many
        if many:
            self.until(of, take)
        if len(out) < many and getattr(of, "loose", False):
            raise _Unsure
        return out

    def until(self, of: Any, do: Callable[[Any], bool], apart: bool = False) -> bool:
        """Each of them, until one is what is looked for (apart: as `yields` has it)"""
        end = _Enough(None)

        def each(got: Rows[Any]) -> None:
            if do(got if apart else packed(got)):
                raise end
        try:
            self.yields(of, each)
        except _Enough as e:
            if e is not end:
                raise
            return True
        return False

    def asks(self, block: Any, args: Rows[Any], got: Rows[Any]) -> bool:
        """any? { |x| ... }, any?(Integer), any?"""
        return self.sure(self.fit(args[0], packed(got)) if args else self.call(block, got) if block is not None else packed(got))

    # -- patterns ----------------------------------------------------------------------------------------------------------------------------------------------

    def in_rx(self, what: Any, text: str) -> Any:
        said = ("x", what.raw) if type(what) is Rx else self.text(what)
        got = jh_rubytext.pattern_of(said, text)
        if got is None:
            self.now.home.match = Thing()                           # nobody knows what $~ is then
            raise _Unsure
        self.left -= len(text) >> 4
        return got

    def first_find(self, what: Any, text: str, at: int = 0) -> Any:
        """The first place where this is found, and $~ says so"""
        pattern = self.in_rx(what, text)
        for m in pattern.each(text):
            if m.begin >= at:
                return self.found(Match(m, text, pattern.names))
        return self.found(None)

    def found(self, m: Any) -> Any:
        self.now.home.match = m
        return m

    # -- one of the language's own functions ----------------------------------------------------------------------------------------------------------------------

    def tables(self, of: Any) -> Rows[Tuple[Any, Any]]:
        """Where a method of this value is described, and as what it is looked at there"""
        kind = type(of)
        if kind is Obj:
            out: Rows[Tuple[Any, Any]] = []
            cls = of.cls
            if cls.members is not None:
                out += [(_DOES["Data" if cls.base == "Data" else "Struct"], of)] + ([(_DOES["Enumerable"], of)] if cls.base != "Data" else [])
            elif cls.base != "Object":
                if "Exception" in above(cls.base):
                    out.append((_DOES["Exception"], of))
                elif of.data is not None:
                    out += self.tables(of.data)[:-1]
            line = self.chain(of)
            if "Enumerable" in line and cls.members is None and of.data is None:
                out.append((_DOES["Enumerable"], of))
            if "Comparable" in line:
                out.append((_DOES["Comparable"], of))
            if of is self.main:
                out.append((_DOES["Main"], of))
            return out + [(_DOES["Object"], of)]
        if self.held_by(of) is not None:
            out = [(_DOES["Class"], of), (_DOES["Object"], of)]
            if kind is Known:
                if of.name == "Kernel":
                    out.insert(0, (_KERNEL, of))
                if of.name in _OF:
                    out.insert(0, (_OF[of.name], of))
            elif of.members is not None:
                out.insert(0, (_OF["Struct"], of))
            return out
        names = _TABLES.get(kind) or ("NilClass" if of is None else "Boolean" if kind is bool else "Object",)
        return [(_DOES[one], of) for one in names] + ([(_DOES["Object"], of)] if names[-1] != "Object" else [])

    def has_native(self, value: Any, name: str) -> bool:
        return type(value) is not Thing and any(name in table for table, _ in self.tables(value))

    def of_function(self, of: Known, name: str, args: Rows[Any], named: Optional[Table], block: Any) -> Any:
        """method(:eval).call(x)"""
        if name in ("call", "()", "[]", "===", "yield"):
            return self.known_call(of.name, args, named, block)
        if name in _SAYS_ITSELF or name in ("to_proc", "unbind", "bind", "owner"):
            return of
        do = _DOES["Proc"].get(name) or _DOES["Object"].get(name)
        return self.by_library(name, do, of, args, named, block) if do is not None else Thing()

    def known_call(self, path: str, args: Rows[Any], named: Optional[Table], block: Any) -> Any:
        """A function of the language that somebody holds in a name"""
        if path in _KERNEL:
            return self.by_library(path, _KERNEL[path], self.main, args, named, block)
        owner, _, name = path.rpartition(".")
        return self.send(self.named_known(owner), name, args, named, block) if owner and name not in _WANTED_OF.get(owner, ()) else Thing()

    def method_at(self, of: Any, name: str) -> Any:
        """of.method(:name)"""
        fn = self.find(of, name)
        if type(fn) is Known:
            return fn
        if fn is not None:
            return Meth(of, name, fn)
        if type(of) is Known and of.name != "Kernel" and (of.name in _OF and name in _OF[of.name] or name in _WANTED_OF.get(of.name, ())):
            return self.named_known(of.name + "." + name) if name in _WANTED_OF.get(of.name, ()) else Meth(of, name)
        if name in _KERNEL and not self.has_native(of, name) or type(of) is Known and of.name == "Kernel" and name in _KERNEL:
            return self.named_known(name) if not name[:1].isupper() else Meth(self.main, name, None, None, "own")
        if self.has_native(of, name) or type(of) is not Thing and self.find(of, "respond_to_missing?") is not None and self.sure(self.send(of, "respond_to_missing?", [Sym(name), True])):
            return Meth(of, name)
        if type(of) is Thing or self.is_strange(of):
            return Thing()
        error = self.error_of("NameError", None)
        error.fields["name"] = Sym(name)
        if not self.guarded:
            return Thing()
        raise Thrown(error)

    def in_text(self, text: str, name: str, args: Rows[Any]) -> Any:
        """What jh_rubytext says of it"""
        given: Rows[Any] = []
        if name in ("casecmp", "casecmp?") and args and type(args[0]) in (Sym, int, float, bool, type(None), Row, Table, Rx):
            return None
        for one in args:
            kind = type(one)
            if kind is float and name != "%":
                one = self.int_of(one)
            elif kind is Table:
                one = {self.said(key) if type(key) is Sym else self.text(key): self.said(value) for key, value in one.items.values()}
            elif kind is Rx:
                one = ("x", one.raw)
            elif kind is Sym and name == "unicode_normalize":
                one = str(one)
            elif kind not in (int, float, type(None)):
                one = self.text(one) if kind is not Reach else self.no_way()
            given.append(one)
        self.left -= len(text) >> 6
        self.charge(sum(len(one) for one in given if type(one) is str) >> 8)
        got = jh_rubytext.method(text, name, given)
        if got is ...:
            raise _Unsure
        if got is None and name not in _MAY_BE_NIL:
            raise _Odd("ArgumentError" if all(type(one) is Str for one in args) else "TypeError")
        return self.from_text(got)

    def from_text(self, got: Any) -> Any:
        if got is ...:
            return Thing()
        if type(got) is str:
            return self.made_text(got)
        if type(got) in (list, tuple):
            return Row([self.from_text(one) for one in got])
        return got

    def in_place(self, of: Any, got: Any) -> Any:
        """x.upcase!: nil when nothing changed"""
        text = self.text(got)
        if of.hard:
            raise _Odd("FrozenError")
        if of.text == text:
            return None
        of.text = text
        return of

    def copy_of(self, value: Any, deep: bool = False, memo: Optional[Dict[int, Any]] = None) -> Any:
        """dup; deep: Marshal.load(Marshal.dump(x))"""
        kind = type(value)
        memo = {} if memo is None else memo
        if id(value) in memo:
            return memo[id(value)]
        self.charge(1)

        def inner(one: Any) -> Any:
            return self.copy_of(one, True, memo) if deep else one
        made: Any = value
        if kind is Str:
            made = memo[id(value)] = Str(value.text)
        elif kind is Row:
            made = memo[id(value)] = Row([], value.loose)
            made.items += [inner(one) for one in value.items]
        elif kind is Table or kind is Bunch:
            made = memo[id(value)] = kind()
            made.other, made.make, made.loose = value.other, value.make, value.loose
            made.items.update({key: (inner(one), inner(two)) for key, (one, two) in value.items.items()} if deep else value.items)
        elif kind is Bag:
            made = memo[id(value)] = Bag({key: inner(one) for key, one in value.items.items()})
        elif kind is Buf:
            made = Buf(value.said)
            made.at = value.at
        elif kind is Flow:
            made = Flow(value.of, value.name, value.args)
        elif kind is Obj:
            made = memo[id(value)] = Obj(value.cls, inner(value.data) if deep else self.copy_of(value.data) if value.data is not None else None)
            made.fields.update({name: inner(one) for name, one in value.fields.items()})
            if not deep and self.find(made, "initialize_copy") is not None:
                self.send(made, "initialize_copy", [value])
        elif kind is Class:
            made = Class(None, value.parent, value.base, value.module)
            for held in ("methods", "consts", "shared", "fields"):
                getattr(made, held).update(getattr(value, held))
            made.mixed, made.before, made.members = list(value.mixed), list(value.before), value.members
        return made

    # -- texts that are put together ------------------------------------------------------------------------------------------------------------------------------------

    def in_form(self, form: str, args: Rows[Any], named: Optional[Table]) -> str:
        """format("%05d %s", 1, "a")"""
        out: Rows[str] = []
        at = i = 0
        table = args[0] if args and type(args[0]) is Table else named
        for m in _FORMAT_RE.finditer(form):
            if m.start() < at:
                continue
            out.append(form[at:m.start()])
            at = m.end()
            which, how, plain, wide, exact = m.group(1), m.group(9), m.group(10), m.group(5), m.group(7)
            name = m.group(3) or m.group(8) or plain
            if how == "%":
                out.append("%")
                continue
            if how is None and plain is None:
                raise _Odd("ArgumentError", "incomplete format specifier; use %% (double %) instead")
            if wide == "*":
                wide, i = str(self.int_of(args[i])), i + 1
            if name is not None:
                if type(table) is not Table:
                    raise _Odd("ArgumentError", "one hash required")
                held = table.items.get(Sym(name))
                if held is None:
                    raise _Odd("KeyError", "key<%s> not found" % name) if table.other is None and table.make is None and not table.loose else _Unsure
                value = held[1]
            else:
                at_ = int(which) - 1 if which else i
                i += which is None
                if at_ >= len(args):
                    raise _Odd("ArgumentError", "too few arguments")
                value = args[at_]
            if abs(int(wide or 0)) > 5000 or int(exact or 0) > 5000:
                raise _Unsure
            out.append(self.one_form(m.group(2) + m.group(4), wide, exact, "s" if plain is not None else how, value, m.group(6) is not None))
        if "%" in form[at:]:
            raise _Odd("ArgumentError", "incomplete format specifier; use %% (double %) instead")
        return "".join(out) + form[at:]

    def one_form(self, marks: str, wide: Optional[str], exact: Optional[str], how: str, value: Any, dotted: bool) -> str:
        flags = "".join(c for c in "-+ 0#" if c in marks)
        size = int(wide or 0)
        if type(value) is Thing:
            raise _Unsure
        if how in "sp":
            said = self.said(value) if how == "s" else self.shown(value)
            if said is None:
                raise _Unsure
            said = said[:int(exact or 0)] if dotted else said
            return said.ljust(size) if "-" in flags else said.rjust(size)
        if how == "c":
            said = self.text(value)[:1] if type(value) is Str else chr(self.int_of(value))
            return said.ljust(size) if "-" in flags else said.rjust(size)
        if how in "diuxXobB":
            if type(value) is Str:
                got = jh_rubytext.integer([self.text(value)])
                if got is None:
                    raise _Odd("ArgumentError", self.with_shown("invalid value for Integer(): ", value))
                value = got if type(got) is int else self.no_way()
            if value is None:
                raise _Odd("TypeError", "can't convert nil into Integer")
            number = math.floor(value) if type(value) is float else self.int_of(value)
            if number < 0 and how in "xXobB" and "+" not in flags and " " not in flags:
                raise _Unsure                                       # (..f)
            digits = {"x": "%x", "X": "%X", "o": "%o"}.get(how, "%d") % abs(number) if how not in "bB" else bin(abs(number))[2:]
            digits = digits.rjust(int(exact or 0), "0") if dotted else digits
            front = ("-" if number < 0 else "+" if "+" in flags else " " if " " in flags else "") + ({"x": "0x", "X": "0X", "b": "0b", "B": "0B", "o": "0"}.get(how, "") if "#" in flags and number else "")
            if "-" in flags:
                return (front + digits).ljust(size)
            return front + digits.rjust(size - len(front), "0") if "0" in flags and not dotted else (front + digits).rjust(size)
        if how in "feEgGaA":
            if type(value) is Str:
                value = to_float(self.text(value), True)
            if type(value) not in (int, float) or how in "aA":
                raise _Unsure if value is not None else _Odd("TypeError", "can't convert nil into Float")
            if value != value or value in (math.inf, -math.inf):
                said = ("-" if value < 0 else "+" if "+" in flags else " " if " " in flags else "") + ("NaN" if value != value else "Inf")
                return said.ljust(size) if "-" in flags else said.rjust(size)
            return ("%" + flags + (wide or "") + ("." + (exact or "0") if dotted else "") + how) % float(value)
        raise _Odd("ArgumentError", "malformed format string - %" + how)

    # -- a class of its own -----------------------------------------------------------------------------------------------------------------------------------------------------

    def eval_in(self, block: Any, this: Any, args: Rows[Any], cls: Any) -> Any:
        """instance_eval, class_eval: the block with another self"""
        if type(block) is not Fn:
            return self.call(block, args) if block is not None else Thing()
        return self.enter(Fn(block.node, block.up, this, cls, block.lex, block.lam), args, None, None, this)

    def struct(self, base: str, args: Rows[Any], named: Optional[Table], block: Any) -> Class:
        """Struct.new(:a, :b), Data.define(:a)"""
        cls = Class(None, None, base)
        if args and type(args[0]) is Str and base == "Struct":
            cls.name = "Struct::" + self.text(args[0])
            args = args[1:]
        cls.members = [self.name_in(one) for one in args]
        cls.named = named is not None and Sym("keyword_init") in named.items and self.sure(named.items[Sym("keyword_init")][1])
        for name in cls.members:
            self.put_method(cls, name, Getter(name))
            if base == "Struct":
                self.put_method(cls, name + "=", Setter(name))
        if block is not None:
            self.eval_in(block, cls, [cls], cls)
        return cls

    def new_class(self, args: Rows[Any], block: Any, module: bool) -> Class:
        cls = self.made_class(None, args[0] if args else None, module)
        self.told_above(cls, args[0] if args else None)
        if block is not None:
            self.eval_in(block, cls, [cls], cls)
        return cls

    def add_modules(self, of: Class, modules: Rows[Any], how: str) -> None:
        """include, prepend, extend"""
        row = of.before if how == "prepend" else of.mixed
        for one in reversed(modules):
            if type(one) is Thing or self.held_by(one) is None:
                of.loose = True
            elif one not in row:
                row.append(one)
            self.lines.clear()
            hook = {"include": "included", "prepend": "prepended", "extend": "extended"}[how]
            if self.find(one, hook) is not None:
                self.send(one, hook, [self.value_of(of) if how != "extend" else of.of])


class Giver:
    """The y of  Enumerator.new { |y| y << 1 }"""
    __slots__ = ("do",)

    def __init__(self, do: Callable[[Rows[Any]], Any]) -> None:
        self.do = do


class Bunch(Table):
    """OpenStruct"""
    __slots__ = ()


class Fib:
    """A fiber: what it gives one after the other, and what its block gives in the end"""
    __slots__ = ("block", "rows", "at", "last")

    def __init__(self, block: Any) -> None:
        self.block, self.rows, self.at, self.last = block, None, 0, None


class Done:
    """A thread that has come to its end, and other things around a value"""
    __slots__ = ("kind", "value", "fields")

    def __init__(self, kind: str, value: Any) -> None:
        self.kind, self.value, self.fields = kind, value, Table()


_FORMAT_RE = re.compile(r"%(?:([0-9]+)\$)?([-+ 0#]*)(?:<(\w+)>)?([-+ 0#]*)(\*|[1-9][0-9]*)?(?:(\.)([0-9]*))?(?:<(\w+)>)?(?:([a-zA-Z%])|\{(\w+)\})?")


def packed(got: Rows[Any]) -> Any:
    """What a yield gives, as one thing"""
    return got[0] if len(got) == 1 else Row(list(got)) if got else None


def between(begin: str, end: str, open_: bool) -> Iterator[str]:
    """The texts of "a".."e" """
    if len(begin) == len(end) == 1 and begin.isascii() and end.isascii():
        yield from (chr(one) for one in range(ord(begin), ord(end) + (not open_)))
        return
    if begin.isdigit() and end.isdigit() and begin.isascii() and end.isascii():
        yield from (str(one).rjust(len(begin), "0") for one in range(int(begin), int(end) + (not open_)))
        return
    if begin > end:
        return
    at: Any = begin
    for _ in range(MOST_ITEMS):
        if at == end:
            if not open_:
                yield at
            return
        yield at
        at = jh_rubytext.after(at)
        if type(at) is not str:
            raise _Unsure
        if len(at) > len(end) or not at:
            return
    raise _Unsure


_FLOAT_RE = re.compile(r"\s*([-+]?[0-9]+(?:_[0-9]+)*(?:\.[0-9]+(?:_[0-9]+)*)?(?:[eE][-+]?[0-9]+(?:_[0-9]+)*)?)")


def to_float(text: str, strict: bool = False) -> float:
    m = _FLOAT_RE.match(text)
    if strict and (m is None or text[m.end():].strip()):
        if re.match(r"\s*[-+]?0[xX]", text):
            raise _Unsure
        raise _Odd("ArgumentError", "invalid value for Float(): " + quoted(text) if text.isascii() else None)
    return float(m.group(1).replace("_", "")) if m is not None else 0.0


# ---------------------------------------------------------------------------------------------------------------------------
# What the language itself does: (the run, what it is a method of, what it is given, what it is given by name, the block)
# ---------------------------------------------------------------------------------------------------------------------------

_Does = Tuple[Callable[[RubyRun, Any, Rows[Any], Optional[Table], Any], Any], bool]


def table(strict: Dict[str, Any], lazy: Optional[Dict[str, Any]] = None) -> Dict[str, _Does]:
    """lazy: what can do with things of which nothing is known"""
    return {name: (do, how) for rows, how in ((strict, False), (lazy or {}, True)) for names, do in rows.items() for name in names.split()}


def loose(of: Any) -> bool:
    return bool(getattr(of, "loose", False))


_NO_NEW_KEY = "can't add a new key into hash during iteration"


def while_walked(o: Any, do: Callable[[], Any]) -> Any:
    """It is gone through meanwhile"""
    o.busy += 1
    try:
        return do()
    finally:
        o.busy -= 1


def open_to(of: Any) -> None:
    """It is to be changed"""
    if of.hard:
        raise _Odd("FrozenError")


def named_as(named: Optional[Table], name: str, other: Any = None) -> Any:
    held = named.items.get(Sym(name)) if named is not None else None
    return held[1] if held is not None else other


# -- what goes through all of them -----------------------------------------------------------------------------------------------

def _each(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    r.walk(o, lambda x: r.give(b, x))
    return o


def _map(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    out = Row([], loose(o))
    r.yields(o, lambda x: out.items.append(r.call(b, x)))
    return out


def _flat_map(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    out = Row([], loose(o))

    def each(x: Any) -> None:
        got = r.call(b, x)
        out.items.extend(got.items if type(got) is Row else [got])
        out.loose = out.loose or type(got) is Thing or loose(got) and type(got) is Row
    r.yields(o, each)
    return out


def _kept(want: bool) -> Any:
    def do(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
        out = Row([], loose(o))
        r.walk(o, lambda x: out.items.append(x) if r.sure(r.give(b, x)) == want else None)
        return out
    return do


def _filter_map(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    out = Row([], loose(o))

    def each(x: Any) -> None:
        got = r.call(b, x)
        if r.sure(got):
            out.items.append(got)
    r.yields(o, each)
    return out


def _partition(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    both = Row([], loose(o)), Row([], loose(o))
    r.walk(o, lambda x: both[not r.sure(r.give(b, x))].items.append(x))
    return Row(list(both))


def _group_by(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    out = Table()
    out.loose = loose(o)

    def each(x: Any) -> None:
        key = r.give(b, x)
        held = out.items.get(r.key_of(key))
        if held is None:
            r.put(out, key, Row([x], out.loose))
        else:
            held[1].items.append(x)
    r.walk(o, each)
    return out


def _tally(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    out = Table()
    out.loose = loose(o)
    if a:                                                           # [1, 2].tally(a table that goes on)
        if type(a[0]) is not Table:
            raise _Odd("TypeError")
        out = a[0]
    for x in r.listed(o):
        held = out.items.get(r.key_of(x))
        r.put(out, x, held[1] + 1 if held is not None else 1)
    return out


def _inject(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    a = list(a)
    name = r.name_in(a.pop()) if a and (b is None or len(a) > 1) else None
    held = [a[0]] if a else []

    def each(x: Any) -> None:
        if not held:
            held.append(x)
        else:
            held[0] = r.reckon(name, held[0], x) if name is not None else r.call(b, [held[0], x])
    r.walk(o, each)
    return held[0] if held else None


def _sum(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    held = [a[0] if a else 0, None]                                 # (floats are put together with what is lost on the way)

    def each(x: Any) -> None:
        x = r.give(b, x) if b is not None else x
        f = held[0]
        if type(f) in (int, float) and type(x) in (int, float) and (type(f) is float or type(x) is float) and f not in (math.inf, -math.inf) and x == x and x not in (math.inf, -math.inf):
            t = float(f) + x
            held[1] = (held[1] or 0.0) + ((f - t) + x if abs(f) >= abs(x) else (x - t) + f)
            held[0] = t
        else:
            held[0] = r.reckon("+", f, x)
    r.walk(o, each)
    return held[0] + held[1] if held[1] is not None and type(held[0]) is float else held[0]


def _count(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    if loose(o):
        raise _Unsure
    at = [0]

    def each(got: Any) -> None:
        at[0] += 1 if not a and b is None else r.alike(packed(got), a[0]) if a else r.sure(r.call(b, got))
    r.yields(o, each)
    return at[0]


def _any(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    return r.until(o, lambda x: r.asks(b, a, x), True)


def _all(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    return not r.until(o, lambda x: not r.asks(b, a, x), True)


def _none(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    return not _any(r, o, a, n, b)


def _one(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    at = [0]

    def each(x: Any) -> bool:
        at[0] += r.asks(b, a, x)
        return at[0] > 1
    return not r.until(o, each, True) and at[0] == 1


def _find(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    out: Rows[Any] = []

    def is_it(x: Any) -> bool:
        out[:] = [x]
        return bool(r.sure(r.give(b, x)))
    return out[0] if r.until(o, is_it) else None if not loose(o) else Thing()


def _find_index(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    at = [-1]

    def is_it(x: Any) -> bool:
        at[0] += 1
        return bool(r.alike(packed(x), a[0]) if a else r.sure(r.call(b, x)))
    if a and type(a[0]) is Thing:
        return Thing()
    return at[0] if r.until(o, is_it, True) else None if not loose(o) else Thing()


def _includes(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    unknown = [loose(o)]

    def is_it(x: Any) -> bool:
        got = r.equal(x, a[0])
        unknown[0] = unknown[0] or got is None
        return bool(got)
    return True if r.until(o, is_it) else Thing() if unknown[0] else False


def _first(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    many = r.int_of(a[0]) if a else 1
    if many < 0:
        raise _Odd("ArgumentError", "attempt to take negative size")
    out: Rows[Any] = []

    def take(x: Any) -> bool:
        out.append(x)
        return len(out) >= many
    if many:
        r.until(o, take)
    if a:
        return Row(out, loose(o) and len(out) < many)
    return out[0] if out else None


def _take_while(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    out = Row([])

    def ends(x: Any) -> bool:
        if not r.sure(r.call(b, x)):
            return True
        out.items.append(packed(x))
        return False
    r.until(o, ends, True)
    return out


def _drop(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    many = r.int_of(a[0])
    if many < 0:
        raise _Odd("ArgumentError", "attempt to drop negative size")
    return Row(list(r.listed(o))[many:])


def _drop_while(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    rows = list(r.listed(o))
    return Row(rows[next((i for i, x in enumerate(rows) if not r.sure(r.give(b, x))), len(rows)):])


def _with_index(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    """each_with_index of anything"""
    at = [0]

    def each(x: Any) -> None:
        at[0] += 1
        r.call(b, [x, at[0] - 1])
    r.walk(o, each)
    return o


def _with_object(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    r.walk(o, lambda x: r.call(b, [x, a[0]]))
    return a[0]


def _slices(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    size = r.int_of(a[0])
    if size <= 0:
        raise _Odd("ArgumentError", "invalid slice size")
    held: Rows[Any] = []

    def each(x: Any) -> None:
        held.append(x)
        if len(held) == size:
            row = Row(list(held))
            held.clear()
            r.give(b, row)
    r.walk(o, each)
    if held:
        r.give(b, Row(list(held)))
    return o


def _conses(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    size = r.int_of(a[0])
    if size <= 0:
        raise _Odd("ArgumentError", "invalid size")
    held: Rows[Any] = []

    def each(x: Any) -> None:
        held.append(x)
        if len(held) > size:
            held.pop(0)
        if len(held) == size:
            r.give(b, Row(list(held)))
    r.walk(o, each)
    return o


def _zip(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    if any(one is None or type(one) in (Str, Sym, int, float, bool, Rx) for one in a):
        raise _Odd("TypeError", "wrong argument type %s (must respond to :each)" % r.kind_said(next(one for one in a if one is None or type(one) in (Str, Sym, int, float, bool, Rx))))
    rows = [list(r.pulled(one, len(r.listed(o)))) for one in a]
    out = [Row([x, *(row[i] if i < len(row) else None for row in rows)]) for i, x in enumerate(list(r.listed(o)))]
    if b is None:
        return Row(out)
    for one in out:
        r.give(b, one)
    return None


def _uniq(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    seen: Dict[Any, Any] = {}

    def each(x: Any) -> None:
        seen.setdefault(r.key_of(r.call(b, x) if b is not None else packed(x)), packed(x))
    r.yields(o, each)
    return Row(list(seen.values()), loose(o))


def _extreme(sign: int, by: bool) -> Any:
    """min, max, min_by, max_by"""
    def do(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
        rows = list(r.listed(o))
        keys = [r.give(b, x) for x in rows] if by else rows

        def first(i: int, j: int) -> int:
            if by or b is None:
                return int(sign * r.compared(keys[i], keys[j]))
            got = r.sign_of(r.call(b, [rows[i], rows[j]]))
            if got is None:
                raise _Odd("ArgumentError")
            return int(sign * got)
        if a and a[0] is not None:
            order = sorted(range(len(rows)), key=functools.cmp_to_key(first))
            return Row([rows[i] for i in order[:r.int_of(a[0])]])
        best = 0
        for i in range(1, len(rows)):
            if first(i, best) < 0:
                best = i
        return rows[best] if rows else None
    return do


def _minmax(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    """Two at a time: the lower one of them against the lowest, the higher one against the highest"""
    if b is None:
        return Row([_extreme(1, False)(r, o, a, n, b), _extreme(-1, False)(r, o, a, n, b)])
    rows, held = list(r.listed(o)), []

    def order(x: Any, y: Any) -> int:
        got = r.sign_of(r.call(b, [x, y]))
        if got is None:
            raise _Odd("ArgumentError")
        return int(got)
    for i in range(0, len(rows), 2):
        low, high = rows[i], rows[min(i + 1, len(rows) - 1)]
        if i + 1 < len(rows):
            got = order(low, high)
            low, high = (high, low) if got > 0 else (low, low) if got == 0 else (low, high)
        if not held:
            held = [low, high]
            continue
        held = [low if order(low, held[0]) < 0 else held[0], held[1]]
        held[1] = high if order(high, held[1]) > 0 else held[1]
    return Row(held or [None, None])


def _minmax_by(r: Any, rows: Any, b: Any) -> Any:
    keys = [r.give(b, x) for x in list(rows)]
    low = high = 0
    for i in range(1, len(keys)):
        low = i if r.compared(keys[i], keys[low]) < 0 else low
        high = i if r.compared(keys[i], keys[high]) > 0 else high
    return Row([rows[low], rows[high]]) if rows else Row([None, None])


def _sort(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    return Row(r.in_order(list(r.listed(o)), b))


def _sort_by(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    rows: Rows[Any] = []                                            # (gone through once: that can do something each time)
    by: Rows[Any] = []

    def one(x: Any) -> None:
        by.append(r.give(b, x))
        rows.append(x)
    r.walk(o, one)
    return Row(r.in_order(rows, None, by))


def _sliced(before: bool) -> Any:
    """slice_before, slice_after"""
    def do(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
        out: Rows[Any] = []
        row: Rows[Any] = []
        for x in list(r.listed(o)):
            here = r.sure(r.give(b, x) if b is not None else r.send(a[0], "===", [x]))
            if before and here and row:
                out.append(Row(row))
                row = []
            row.append(x)
            if here and not before:
                out.append(Row(row))
                row = []
        return Row([*out, *([Row(row)] if row else [])])
    return do


def _one_more(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    """chain"""
    return Flow(Row([x for one in (o, *a) for x in r.listed(one)]), "each", [])


def _to_h(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    out = Table()
    out.loose = loose(o)

    def each(x: Any) -> None:
        x = r.give(b, x) if b is not None else x
        if type(x) is Thing:
            out.loose = True
        elif type(x) is not Row or len(x.items) != 2:
            raise _Odd("TypeError" if type(x) is not Row else "ArgumentError")
        else:
            r.put(out, x.items[0], x.items[1])
    r.walk(o, each)
    return out


def _chunks(together: bool) -> Any:
    """chunk_while, slice_when"""
    def do(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
        rows = list(r.listed(o))
        out = [[rows[0]]] if rows else []
        for x, y in zip(rows, rows[1:]):
            if r.sure(r.call(b, [x, y])) == together:
                out[-1].append(y)
            else:
                out.append([y])
        return Row([Row(one) for one in out])
    return do


def _chunk(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    out: Rows[Any] = []
    for x in list(r.listed(o)):
        key = r.give(b, x)
        if key is None:
            out.append(None)
        elif out and out[-1] is not None and r.alike(out[-1].items[0], key):
            out[-1].items[1].items.append(x)
        else:
            out.append(Row([key, Row([x])]))
    return Row([one for one in out if one is not None])


def _cycle(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    rows = list(r.listed(o))
    for _ in range(r.int_of(a[0])) if a and a[0] is not None else itertools.count():
        if not rows:
            break
        r.walk(Row(rows), lambda x: r.give(b, x))
    return None


def _grep(want: bool) -> Any:
    def do(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
        out = Row([], loose(o))

        def each(x: Any) -> None:
            if r.sure(r.fit(a[0], x)) == want:
                out.items.append(r.give(b, x) if b is not None else x)
        r.walk(o, each)
        return out
    return do


_ENUMERABLE = {
    "each_entry": _each, "map collect": _map, "flat_map collect_concat": _flat_map, "select filter find_all": _kept(True), "reject": _kept(False), "filter_map": _filter_map,
    "partition": _partition, "group_by": _group_by, "tally": _tally, "tally_by": lambda r, o, a, n, b: _tally(r, Row([r.give(b, x) for x in list(r.listed(o))]), [], None, None), "inject reduce": _inject, "sum": _sum, "count": _count, "any?": _any, "all?": _all, "none?": _none,
    "one?": _one, "find detect": _find, "find_index": _find_index, "first": _first, "take": _first, "take_while": _take_while, "drop": _drop, "drop_while": _drop_while,
    "each_with_index": _with_index, "each_slice": _slices, "each_cons": _conses, "zip": _zip, "uniq": _uniq, "min": _extreme(1, False), "max": _extreme(-1, False),
    "min_by": _extreme(1, True), "max_by": _extreme(-1, True), "minmax": _minmax, "sort": _sort, "sort_by": _sort_by, "to_h": _to_h, "chunk_while": _chunks(True),
    "slice_when": _chunks(False), "slice_before": _sliced(True), "slice_after": _sliced(False), "chain": _one_more, "chunk": _chunk, "cycle": _cycle, "grep": _grep(True), "grep_v": _grep(False),
    "minmax_by": lambda r, o, a, n, b: _minmax_by(r, r.listed(o), b),
    "reverse_each": lambda r, o, a, n, b: (r.walk(Lazy(lambda: _backwards(o)) if type(o) is Row else Row(list(r.listed(o))[::-1]), lambda x: r.give(b, x)), o)[1],
    "to_a entries force": lambda r, o, a, n, b: r.to_row(o), "to_set": lambda r, o, a, n, b: Bag({r.key_of(x): x for x in ([r.give(b, one) for one in list(r.listed(o))] if b is not None else r.listed(o))}),
    "lazy": lambda r, o, a, n, b: Lazy(lambda: r.pull(o)), "compact": lambda r, o, a, n, b: Row([x for x in r.listed(o) if x is not None])}
_LAZY_ENUMERABLE = {"include? member?": _includes, "each_with_object": _with_object, "inject reduce": _inject, "sum": _sum, "zip": _zip}


# -- arrays --------------------------------------------------------------------------------------------------------------------------

def _span(r: Any, size: int, a: Rows[Any]) -> Optional[Tuple[int, int]]:
    """[1, 2] and [1..2]: from where, and how many; None: there is no such place"""
    if len(a) > 1:
        at, many = r.int_of(a[0]), r.int_of(a[1])
        at += size if at < 0 else 0
        return None if at < 0 or at > size or many < 0 else (at, min(many, size - at))
    begin, end = a[0].begin, a[0].end
    begin = 0 if begin is None else r.int_of(begin)
    end = -1 if end is None else r.int_of(end) - (a[0].open and a[0].end is not None)
    if a[0].open and a[0].end is not None and end == -1:            # ...0
        end = -size - 1
    begin += size if begin < 0 else 0
    end += size if end < 0 else 0
    return None if begin < 0 or begin > size else (begin, max(0, min(end + 1, size) - begin))


def _at(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    """x[1], x[1, 2], x[1..]"""
    if any(type(one) is Thing for one in a) or loose(o):
        return Thing()
    if len(a) == 1 and type(a[0]) is Flow:
        return Row([o.items[i] for i in r.pulled(a[0], len(o.items) + 1) if type(i) is int and i < len(o.items)])
    if len(a) == 1 and type(a[0]) is not Reach:
        i = r.int_of(a[0])
        return o.items[i] if -len(o.items) <= i < len(o.items) else None
    span = _span(r, len(o.items), a)
    return Row(o.items[span[0]:span[0] + span[1]]) if span is not None else None


def _set(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    """x[1] = 2, x[1, 2] = 3, x[1..] = [4]"""
    open_to(o)
    value = a[-1]
    if any(type(one) is Thing for one in a[:-1]):
        o.loose = True
        o.items.append(value)
        return value
    if len(a) == 2 and type(a[0]) is not Reach:
        i = r.int_of(a[0])
        if i < -len(o.items):
            raise _Odd("IndexError", "index %d too small for array; minimum: -%d" % (i, len(o.items)))
        if i > MOST_ITEMS:
            raise _Unsure
        if i >= len(o.items):
            o.items += [None] * (i + 1 - len(o.items))
        o.items[i] = value
        return value
    if len(a) == 3:
        at, many = r.int_of(a[0]), r.int_of(a[1])
        if many < 0:
            raise _Odd("IndexError", "negative length (%d)" % many)
        if at < -len(o.items):
            raise _Odd("IndexError")
        at += len(o.items) if at < 0 else 0
    else:
        at = r.int_of(a[0].begin) if a[0].begin is not None else 0
        if at < -len(o.items):
            raise _Odd("RangeError")
        at += len(o.items) if at < 0 else 0
        end = r.int_of(a[0].end) if a[0].end is not None else -1
        end += len(o.items) if end < 0 else 0
        many = max(0, end - at + (not a[0].open or a[0].end is None))
    if at > MOST_ITEMS:
        raise _Unsure
    if at > len(o.items):
        o.items += [None] * (at - len(o.items))
    o.items[at:at + many] = value.items if type(value) is Row else [value]
    o.loose = o.loose or type(value) is Thing or type(value) is Row and value.loose
    return value


def _insert(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    open_to(o)
    if type(a[0]) is Thing:
        o.loose = True
        return o
    i = r.int_of(a[0])
    if len(a) > 1:
        i += len(o.items) + 1 if i < 0 else 0
        if i < 0:
            raise _Odd("IndexError")
        o.items += [None] * (i - len(o.items))
        o.items[i:i] = a[1:]
    return o


def _push(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    open_to(o)
    o.items.extend([*a, n] if n is not None else a)
    if len(o.items) > MOST_ITEMS:
        raise _Unsure
    return o


def _taken(at: int) -> Any:
    """pop, shift"""
    def do(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
        open_to(o)
        if o.loose:
            return Thing()
        if not a:
            return o.items.pop(at) if o.items else None
        many = r.int_of(a[0])
        if many < 0:
            raise _Odd("ArgumentError", "negative array size")
        cut = max(0, len(o.items) - many)
        got = o.items[cut:] if at else o.items[:many]
        o.items[:] = o.items[:cut] if at else o.items[many:]
        return Row(got)
    return do


def _delete(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    open_to(o)
    found = [x for x in o.items if r.alike(x, a[0])]
    o.items[:] = [x for x in o.items if not any(x is one for one in found)]
    return found[-1] if found else r.give(b, a[0]) if b is not None else None


def _delete_at(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    open_to(o)
    i = r.int_of(a[0])
    return o.items.pop(i) if -len(o.items) <= i < len(o.items) else None


def _cut_out(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    """x.slice!(1, 2)"""
    open_to(o)
    if len(a) == 1 and type(a[0]) is not Reach:
        return _delete_at(r, o, a, n, b)
    span = _span(r, len(o.items), a)
    if span is None:
        return None
    got = o.items[span[0]:span[0] + span[1]]
    del o.items[span[0]:span[0] + span[1]]
    return Row(got)


def _filtered(want: bool, nil: bool) -> Any:
    """select!, reject!, keep_if, delete_if"""
    def do(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
        open_to(o)
        many = kept = i = 0
        many = len(o.items)
        while i < len(o.items):                                     # (the block sees the list as it is so far)
            x = o.items[i]
            if r.sure(r.give(b, x)) == want:
                if kept < len(o.items):
                    o.items[kept] = x
                kept += 1
            i += 1
        del o.items[kept:]
        return None if kept == many and nil else o
    return do


def _map_there(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    """x.map! { }: one after the other"""
    open_to(o)
    i = 0
    while i < len(o.items):
        got = r.give(b, o.items[i])
        if i < len(o.items):
            o.items[i] = got
        i += 1
    return o


def _changed(name: str, nil: bool = False) -> Any:
    """map!, sort!, uniq!: the same, done to the thing itself"""
    def do(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
        open_to(o)
        got = _DOES[_KIND[type(o)]].get(name, _DOES["Enumerable"].get(name))[0](r, o, a, n, b)
        same = len(got.items) == len(o.items)
        o.items[:] = got.items
        o.loose = got.loose
        return None if same and nil else o
    return do


def _flatten(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    most = r.int_of(a[0]) if a and a[0] is not None else -1
    out = Row([], loose(o))

    def go(row: Row, deep: int, around: Tuple[Any, ...]) -> None:
        for x in row.items:
            r.charge(1)
            if type(x) is Row and deep != most:
                if any(x is one for one in around):
                    raise _Odd("ArgumentError", "tried to flatten recursive array")
                out.loose = out.loose or x.loose
                go(x, deep + 1, (*around, x))
            else:
                out.items.append(x)
    go(o, 0, (o,))
    return out


def _join(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    between_ = r.text(a[0]) if a and a[0] is not None else ""

    def go(row: Row, around: Tuple[Any, ...]) -> str:
        if row.loose:
            raise _Unsure
        out = []
        for x in row.items:
            r.charge(1)
            if type(x) is Row:
                if any(x is one for one in around):
                    raise _Odd("ArgumentError", "recursive array join")
                out.append(go(x, (*around, x)))
            else:
                said = r.said(x)
                if said is None:
                    raise _Unsure
                r.charge(len(said) + len(between_) >> 8)
                out.append(said)
        return between_.join(out)
    return r.made_text(go(o, (o,)))


def _product(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    rows = [r.listed(one) for one in (o, *a)]
    if math.prod(max(1, len(one)) for one in rows) > 5000:
        raise _Unsure
    return _given_out(r, [Row(list(one)) for one in itertools.product(*rows)], o, b)


def _given_out(r: Any, rows: Rows[Any], o: Any, b: Any) -> Any:
    if b is None:
        return Row(rows)
    for one in rows:
        r.give(b, one)
    return o


def _choices(how: Callable[..., Iterable[Any]]) -> Any:
    """combination, permutation"""
    def do(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
        rows = list(r.listed(o))
        many = r.int_of(a[0]) if a else len(rows)
        if many < 0:
            raise _Unsure
        out = list(itertools.islice(how(rows, many), 5001)) if len(rows) <= 8 or many <= 2 else []
        if len(out) > 5000 or not out and many <= len(rows) and rows:                               # (more than are followed)
            raise _Unsure
        r.charge(len(out) >> 2)
        return _given_out(r, [Row(list(one)) for one in out], o, b)
    return do


def _set_of(how: str) -> Any:
    """a - b, a & b, a | b"""
    def do(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
        rows = r.listed(o)
        out = {r.key_of(x): x for x in rows}
        for one in a:
            if type(one) is not Row and not (type(one) is Obj and type(one.data) is Row):
                raise _Odd("TypeError", "no implicit conversion of %s into Array" % r.kind_said(one))
            more = {r.key_of(x): x for x in r.listed(one)}
            if how == "-":
                rows = [x for x in rows if r.key_of(x) not in more]
            elif how == "&":
                out = {key: x for key, x in out.items() if key in more}
            else:
                out = {**out, **{key: x for key, x in more.items() if key not in out}}
        return Row(list(rows) if how == "-" else list(out.values()))
    return do


def _times(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    if type(a[0]) is Str:
        return _join(r, o, a, n, b)
    many = r.int_of(a[0])
    if many < 0:
        raise _Odd("ArgumentError", "argument must be non-negative")
    if many * len(o.items) > MOST_ITEMS:
        raise _Unsure
    return Row(o.items * many, loose(o))


def _transpose(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    rows = [r.listed(one) for one in r.listed(o)]
    if len({len(one) for one in rows}) > 1:
        raise _Odd("IndexError")
    return Row([Row(list(one)) for one in zip(*rows)])


def _dig(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    for one in a:
        if o is None:
            return None
        o = r.send(o, "[]", [one])
    return o


def _fetch(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    i = r.int_of(a[0])
    if -len(o.items) <= i < len(o.items):
        return o.items[i]
    if loose(o):
        return Thing()
    if b is not None:
        return r.give(b, a[0])
    if len(a) > 1:
        return a[1]
    raise _Odd("IndexError", "index %d outside of array bounds: %d...%d" % (i, -len(o.items), len(o.items)))


def _fill(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    open_to(o)
    a = list(a)
    value = a.pop(0) if b is None else None
    a = [one for one in a if one is not None]
    begin, many = 0, len(o.items)
    if a and type(a[0]) is Reach:
        begin = r.int_of(a[0].begin)
        many = r.int_of(a[0].end) - begin + (not a[0].open)
    elif a:
        begin = r.int_of(a[0])
        begin += len(o.items) if begin < 0 else 0
        many = r.int_of(a[1]) if len(a) > 1 else len(o.items) - begin
    if begin < 0 or begin + many > MOST_ITEMS:
        raise _Unsure
    o.items += [None] * (begin + many - len(o.items))
    for i in range(begin, begin + many):
        o.items[i] = r.give(b, i) if b is not None else value
    return o


def _rotate(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    rows = r.listed(o)
    i = (r.int_of(a[0]) if a else 1) % max(1, len(rows))
    return Row(rows[i:] + rows[:i])


def _bsearch(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    rows, low, high = r.listed(o), 0, len(r.listed(o))
    best = None
    while low < high:
        mid = (low + high) // 2
        got = r.give(b, rows[mid])
        if got is True or type(got) is int and got == 0:
            best = rows[mid]
            if got is not True:
                return best
        if got is True or type(got) in (int, float) and got < 0:
            high = mid
        elif type(got) is Thing:
            raise _Unsure
        else:
            low = mid + 1
    return best


def _rindex(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    rows = r.listed(o)
    return next((i for i in range(len(rows) - 1, -1, -1) if (r.alike(rows[i], a[0]) if a else r.sure(r.give(b, rows[i])))), None)


_ARRAY = table({
    "[] slice at": _at, "join": _join, "length size": lambda r, o, a, n, b: len(o.items) if not o.loose else Thing(),
    "empty?": lambda r, o, a, n, b: not o.items if not o.loose or o.items else Thing(), "pop": _taken(-1), "shift": _taken(0), "delete_at": _delete_at, "slice!": _cut_out,
    "select! filter!": _filtered(True, True), "keep_if": _filtered(True, False), "reject!": _filtered(False, True), "delete_if": _filtered(False, False), "map! collect!": _map_there,
    "sort!": _changed("sort"), "sort_by!": _changed("sort_by"), "uniq!": _changed("uniq", True), "compact!": _changed("compact", True), "flatten!": _changed("flatten", True),
    "reverse!": _changed("reverse"), "rotate!": _changed("rotate"), "shuffle!": lambda r, o, a, n, b: setattr(o, "loose", True) or o,
    "shuffle": lambda r, o, a, n, b: Row(list(o.items), len(o.items) > 1), "sample": lambda r, o, a, n, b: o.items[0] if len(o.items) == 1 and not o.loose and not a else Thing(),
    "clear": lambda r, o, a, n, b: (open_to(o), o.items.clear(), setattr(o, "loose", False), o)[-1], "flatten": _flatten, "reverse": lambda r, o, a, n, b: Row(o.items[::-1], o.loose),
    "last": lambda r, o, a, n, b: Thing() if o.loose else Row(o.items[max(0, len(o.items) - r.int_of(a[0])):]) if a else o.items[-1] if o.items else None,
    "first": lambda r, o, a, n, b: _first(r, o, a, n, b) if a or not o.loose or o.items else Thing(), "product": _product, "combination": _choices(itertools.combinations),
    "permutation": _choices(itertools.permutations), "repeated_combination": _choices(itertools.combinations_with_replacement),
    "repeated_permutation": _choices(lambda rows, many: itertools.product(rows, repeat=many)), "- difference": _set_of("-"), "& intersection": _set_of("&"), "| union": _set_of("|"),
    "intersect?": lambda r, o, a, n, b: bool(_set_of("&")(r, o, a, n, b).items), "transpose": _transpose, "fetch": _fetch, "fetch_values": lambda r, o, a, n, b: Row([_fetch(r, o, [one], n, b) for one in a]),
    "rfind": lambda r, o, a, n, b: next((one for one in reversed(list(o.items)) if r.sure(r.give(b, one))), None), "rotate": _rotate, "bsearch": _bsearch, "rindex": _rindex,
    "values_at": lambda r, o, a, n, b: Row([x for one in a for got in [_at(r, o, [one], n, b)] for x in (got.items if type(one) is Reach and type(got) is Row else [got])]),
    "dig": _dig, "each_index": lambda r, o, a, n, b: (r.walk(Lazy(lambda: _places(o)), lambda x: r.give(b, x)), o)[1], "compact": lambda r, o, a, n, b: Row([x for x in o.items if x is not None], o.loose),
    "assoc": lambda r, o, a, n, b: next((x for x in r.listed(o) if type(x) is Row and x.items and r.alike(x.items[0], a[0])), None),
    "rassoc": lambda r, o, a, n, b: next((x for x in r.listed(o) if type(x) is Row and len(x.items) > 1 and r.alike(x.items[1], a[0])), None),
    "pack": lambda r, o, a, n, b: r.from_text(jh_rubytext.packed(r.text(a[0]), [r.text(x) if type(x) is Str else x if type(x) in (int, float) else r.no_way() for x in r.listed(o)])),
    "sum": _sum, "take": _first, "to_ary to_a entries": lambda r, o, a, n, b: o, "deconstruct": lambda r, o, a, n, b: o}, {
    "[]=": _set, "push append <<": _push, "unshift prepend": lambda r, o, a, n, b: (open_to(o), o.items.__setitem__(slice(0, 0), a), o)[-1], "insert": _insert, "delete": _delete, "fill": _fill,
    "concat": lambda r, o, a, n, b: (open_to(o), [_add_all(r, o, one) for one in list(a)], o)[-1], "each": _each, "index find_index": _find_index,
    "replace": lambda r, o, a, n, b: (open_to(o), o.items.clear(), setattr(o, "loose", False), _add_all(r, o, a[0]), o)[-1],
    "+": lambda r, o, a, n, b: _add_all(r, Row(list(o.items), o.loose), a[0]), "*": _times, "at [] slice": _at, "fetch": _fetch, "dig": _dig})


def _add_all(r: Any, o: Row, more: Any) -> Row:
    if type(more) is Obj and type(more.data) is Row:
        more = more.data
    if type(more) is Thing:
        o.loose = True
    elif type(more) is not Row:
        raise _Odd("TypeError", "no implicit conversion of %s into Array" % r.kind_said(more))
    else:
        o.items.extend(list(more.items))
        o.loose = o.loose or more.loose
    if len(o.items) > MOST_ITEMS:
        raise _Unsure
    return o


# -- hashes ----------------------------------------------------------------------------------------------------------------------------------

def _places(o: Row) -> Iterator[int]:
    """The numbers of its items, as long as there are any by then"""
    at = 0
    while at < len(o.items):
        yield at
        at += 1


def _backwards(o: Row) -> Iterator[Any]:
    at = len(o.items)
    while at:
        yield o.items[at - 1]
        at = min(at - 1, len(o.items))


def _table_of(o: Any, items: Dict[Any, Any]) -> Table:
    out = Table(items)
    out.loose = loose(o)
    return out


def _pairs(want: bool, how: str = "") -> Any:
    """select, reject, select!, delete_if"""
    def do(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
        if not how:
            return _table_of(o, {key: pair for key, pair in list(o.items.items()) if r.sure(r.call(b, [pair[0], pair[1]])) == want})
        open_to(o)
        many = len(o.items)
        for key, pair in list(o.items.items()):
            if key in o.items and r.sure(while_walked(o, lambda pair=pair: r.call(b, [pair[0], pair[1]]))) != want:
                o.items.pop(key, None)
        return None if len(o.items) == many and how == "!" else o
    return do


def _values_there(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    open_to(o)
    for key in list(o.items):
        if key in o.items:
            name, value = o.items[key]
            o.items[key] = name, r.give(b, value)
    return o


def _merge(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    out = _table_of(o, dict(o.items))
    out.other, out.make = o.other, o.make
    return _update(r, out, a, n, b)


def _update(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    open_to(o)
    for one in [*a, *([n] if n is not None else [])]:
        if type(one) is Thing:
            o.loose = True
            continue
        if type(one) is not Table:
            raise _Odd("TypeError", "no implicit conversion of %s into Hash" % r.kind_said(one))
        o.loose = o.loose or one.loose
        for key, (name, value) in list(one.items.items()):
            held = o.items.get(key)
            if held is None and o.busy:
                raise _Odd("RuntimeError", _NO_NEW_KEY)
            o.items[key] = (held[0], r.call(b, [name, held[1], value]) if b is not None else value) if held is not None else (name, value)
    return o


def _fetch_key(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    held = o.items.get(r.key_of(a[0]))
    if held is not None:
        return held[1]
    if loose(o) or type(a[0]) is Thing or type(a[0]) is Str and a[0].text is None:
        return Thing()
    if b is not None:
        return r.give(b, a[0])
    if len(a) > 1:
        return a[1]
    try:
        said = "key not found: " + r.shown(a[0])
    except _Unsure:
        said = None
    raise _Odd("KeyError", said, {"key": a[0], "receiver": o})


def _delete_key(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    open_to(o)
    if type(a[0]) is Thing:
        o.loose = True
        return Thing()
    held = o.items.pop(r.key_of(a[0]), None)
    return held[1] if held is not None else Thing() if loose(o) else r.give(b, a[0]) if b is not None else None


def _values(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    out = _table_of(o, {key: (name, r.give(b, value)) for key, (name, value) in list(o.items.items())})
    return out


def _keys(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    out = _table_of(o, {})
    more = a[0] if a and type(a[0]) is Table else n
    for name, value in list(o.items.values()):
        held = more.items.get(r.key_of(name)) if more is not None else None
        r.put(out, held[1] if held is not None else r.give(b, name) if b is not None else name, value)
    return out


def _into(o: Any, made: Any) -> Any:
    open_to(o)
    if made is o:
        return o
    if o.busy:
        raise _Odd("RuntimeError", "can't replace hash during iteration")
    o.items.clear()
    o.items.update(made.items)
    o.loose = made.loose
    return o


def _to_h2(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    if b is None:
        return o if type(o) is Table else _table_of(o, dict(o.items))
    return _to_h(r, Row(while_walked(o, lambda: [r.call(b, [name, value]) for name, value in list(o.items.values())]) if type(o) is Table else
                        [r.call(b, [name, value]) for name, value in list(o.items.values())], loose(o)), a, n, None)


def _has_key(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    return True if r.key_of(a[0]) in o.items else Thing() if loose(o) or type(a[0]) is Thing or type(a[0]) is Str and a[0].text is None else False


def _each_pair(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    r.walk(o, lambda x: r.give(b, x))
    return o


def _each_of(which: int) -> Any:
    def do(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
        r.walk(o, lambda x: r.give(b, x.items[which]))
        return o
    return do


def _again(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    """rehash"""
    if o.busy:
        raise _Odd("RuntimeError", "rehash during iteration")
    return o


def _compact_there(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    """compact!"""
    open_to(o)
    many = len(o.items)
    o.items = {key: pair for key, pair in o.items.items() if pair[1] is not None}
    return o if len(o.items) < many else None


def _by_table(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    """&{a: 1}"""
    return Native(lambda got: r.at_key(o, got[0] if got else None))


_HASH = table({
    "rehash": _again, "compact!": _compact_there, "flatten": lambda r, o, a, n, b: _flatten(r, r.to_row(o), a or [1], n, b), "to_proc": _by_table,
    "rassoc": lambda r, o, a, n, b: next((Row([x, y]) for x, y in o.items.values() if r.alike(y, a[0])), None),
    "keys": lambda r, o, a, n, b: Row([one for one, _ in o.items.values()], o.loose), "values": lambda r, o, a, n, b: Row([one for _, one in o.items.values()], o.loose),
    "length size": lambda r, o, a, n, b: len(o.items) if not o.loose else Thing(), "empty?": lambda r, o, a, n, b: not o.items if not o.loose or o.items else Thing(),
    "select filter": _pairs(True), "reject": _pairs(False), "select! filter!": _pairs(True, "!"), "keep_if": _pairs(True, "="), "reject!": _pairs(False, "!"), "delete_if": _pairs(False, "="),
    "transform_values": _values, "transform_keys": lambda r, o, a, n, b: while_walked(o, lambda: _keys(r, o, a, n, b)), "transform_values!": _values_there, "transform_keys!": lambda r, o, a, n, b: _into(o, _keys(r, o, a, n, b)),
    "to_h to_hash": _to_h2, "to_a": lambda r, o, a, n, b: r.to_row(o), "invert": lambda r, o, a, n, b: _to_h(r, Row([Row([y, x]) for x, y in o.items.values()], o.loose), [], None, None),
    "key": lambda r, o, a, n, b: next((x for x, y in o.items.values() if r.alike(y, a[0])), None), "sort": lambda r, o, a, n, b: _sort(r, r.to_row(o), a, n, b),
    "slice": lambda r, o, a, n, b: _table_of(o, {r.key_of(one): o.items[r.key_of(one)] for one in a if r.key_of(one) in o.items}),
    "except": lambda r, o, a, n, b: _table_of(o, {key: pair for key, pair in o.items.items() if key not in [r.key_of(one) for one in a]}),
    "values_at": lambda r, o, a, n, b: Row([r.at_key(o, one) for one in a]), "fetch_values": lambda r, o, a, n, b: Row([_fetch_key(r, o, [one], n, b) for one in a]),
    "clear": lambda r, o, a, n, b: (open_to(o), o.items.clear(), setattr(o, "loose", False), o)[-1], "compact": lambda r, o, a, n, b: _table_of(o, {k: p for k, p in o.items.items() if p[1] is not None}),
    "shift": lambda r, o, a, n, b: (open_to(o), Row(list(o.items.pop(next(iter(o.items))))) if o.items else None)[1] if not o.loose else Thing(),
    "count": lambda r, o, a, n, b: len(o.items) if not a and b is None and not o.loose else _count(r, o, a, n, b), "default": lambda r, o, a, n, b: o.other, "default_proc": lambda r, o, a, n, b: o.make,
    "assoc": lambda r, o, a, n, b: Row(list(o.items[r.key_of(a[0])])) if r.key_of(a[0]) in o.items else None, "dig": _dig, "find_all": _kept(True), "compare_by_identity": lambda r, o, a, n, b: setattr(o, "loose", True) or o,
    "any?": lambda r, o, a, n, b: bool(o.items) if not a and b is None and not o.loose else _any(r, o, a, n, b), "sum": _sum, "deconstruct_keys": lambda r, o, a, n, b: o}, {
    "[]": lambda r, o, a, n, b: r.at_key(o, a[0]), "[]= store": lambda r, o, a, n, b: (open_to(o), r.put(o, a[0], a[1]), a[1])[-1], "each each_pair": _each_pair, "each_key": _each_of(0), "each_value": _each_of(1),
    "fetch": _fetch_key, "delete": _delete_key, "key? has_key? include? member?": _has_key, "merge": _merge, "update merge!": _update, "dig": _dig,
    "value? has_value?": lambda r, o, a, n, b: _includes(r, Row([one for _, one in o.items.values()], o.loose), a, n, b), "default=": lambda r, o, a, n, b: setattr(o, "make", None) or setattr(o, "other", a[0]) or a[0], "default_proc=": lambda r, o, a, n, b: setattr(o, "other", None) or setattr(o, "make", a[0]) or a[0],
    "replace": lambda r, o, a, n, b: _into(o, a[0]) if type(a[0]) is Table else setattr(o, "loose", True) or o})


# -- ranges ------------------------------------------------------------------------------------------------------------------------------------

def _covers(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    x = a[0]
    if type(x) is Reach:
        return r.sure(_covers(r, o, [x.begin], n, b)) and (r.order(x.end, o.end) or 0) <= 0
    for one, sign in ((o.begin, 1), (o.end, -1)):
        if one is None:
            continue
        got = r.order(x, one)
        if got is None or got * sign < 0 or got == 0 and sign < 0 and o.open:
            return False
    return True


def _in_steps(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    by = a[0] if a else 1
    if type(o.begin) is Str:
        for i, x in enumerate(r.listed(o)):
            if i % r.int_of(by) == 0:
                r.give(b, x)
        return o
    r.walk(Lazy(lambda: stepped(o.begin, o.end, by, o.open)), lambda x: r.give(b, x))
    return o


def stepped(begin: Any, end: Any, by: Any, open_: bool) -> Iterator[Any]:
    """1.step(10, 3)"""
    if type(begin) not in (int, float) or type(by) not in (int, float) or end is not None and type(end) not in (int, float):
        raise _Unsure
    if by == 0:
        raise _Odd("ArgumentError", "step can't be 0")
    if float in (type(begin), type(end), type(by)) and end is not None:
        many = (end - begin) / by
        slip = (abs(begin) + abs(end) + abs(end - begin)) / abs(by) * 2.0 ** -52
        last = math.floor(many + min(slip, 0.5)) if many > -min(slip, 0.5) else -1
        for i in range(last + 1):
            x = i * by + float(begin)
            x = end if by >= 0 and end < x or by < 0 and x < end else x
            if not (open_ and x == end):
                yield float(x)
        return
    at = begin
    while end is None or (at < end or at == end and not open_ if by > 0 else at > end or at == end and not open_):
        yield at
        at += by


def _range_size(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    if type(o.begin) is int and (o.end is None or o.end == math.inf):
        return math.inf
    return len(r.listed(o)) if type(o.begin) is int else None if type(o.begin) is Str else r.no_way()


def _whole_range(o: Any) -> bool:
    return type(o.begin) is int and type(o.end) is int


_RANGE = table({
    "bsearch": _bsearch,
    "to_a to_ary entries": lambda r, o, a, n, b: r.to_row(o) if o.end is not None and o.end != math.inf else r.wrong("RangeError", "cannot convert endless range to an array"),
    "size length": _range_size, "count": lambda r, o, a, n, b: _count(r, o, a, n, b) if a or b is not None or o.end is not None else math.inf, "first": lambda r, o, a, n, b: _first(r, o, a, n, b) if a else o.begin,
    "last": lambda r, o, a, n, b: Row(r.listed(o)[-r.int_of(a[0]):] if r.int_of(a[0]) else []) if a else o.end, "begin": lambda r, o, a, n, b: o.begin, "end": lambda r, o, a, n, b: o.end,
    "min": lambda r, o, a, n, b: _extreme(1, False)(r, o, a, n, b) if a or b is not None or not _whole_range(o) else o.begin if o.begin <= o.end - o.open else None,
    "max": lambda r, o, a, n, b: _extreme(-1, False)(r, o, a, n, b) if a or b is not None or not _whole_range(o) else o.end - o.open if o.begin <= o.end - o.open else None,
    "sum": lambda r, o, a, n, b: _sum(r, o, a, n, b) if a or b is not None or not _whole_range(o) else max(0, o.end - o.open - o.begin + 1) * (o.begin + o.end - o.open) // 2,
    "exclude_end?": lambda r, o, a, n, b: o.open, "step": _in_steps, "%": lambda r, o, a, n, b: Flow(o, "step", a), "===": lambda r, o, a, n, b: type(a[0]) is not Reach and _covers(r, o, a, n, b),
    "cover? include? member?": _covers, "each": _each,
    "eql? ==": lambda r, o, a, n, b: r.alike(o, a[0]), "hash": lambda r, o, a, n, b: Thing()})
_RANGE["include?"] = _RANGE["member?"] = (lambda r, o, a, n, b: _includes(r, r.to_row(o), a, n, b) if type(o.begin) is Str and type(o.end) is Str else _covers(r, o, a, n, b), False)


# -- texts ------------------------------------------------------------------------------------------------------------------------------------

def _by_text(name: str) -> Any:
    return lambda r, o, a, n, b: r.in_text(r.text(o), name, a)


def _asks_text(name: str) -> Any:
    def do(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
        if name == "start_with?" and any(type(one) is Rx for one in a):
            for one in a:
                if type(one) is Rx:
                    m = next((m for m in r.in_rx(one, r.text(o)).each(r.text(o))), None)
                    if m is not None and m.begin == 0:              # (what is found first may be longer or begin later than what is found here)
                        r.first_find(one, r.text(o))
                        return True
                    if m is not None:
                        raise _Unsure
                elif r.text(o).startswith(r.text(one)):
                    return True
            return False
        got = r.in_text(r.text(o), name, a)
        return bool(got) if got is not None else None
    return do


def _here(name: str) -> Any:
    """upcase! and the like (these give the text even when nothing changed)"""
    if name in ("reverse", "succ", "next", "encode", "unicode_normalize", "scrub"):
        return lambda r, o, a, n, b: (r.in_place(o, _DOES["String"][name][0](r, o, a, n, b)), o)[1]
    return lambda r, o, a, n, b: r.in_place(o, _DOES["String"][name][0](r, o, a, n, b))


def _text_at(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    """x[1], x[1, 2], x["a"], x[/a(b)/, 1]"""
    text = r.text(o)
    if type(a[0]) is Rx:
        m = r.first_find(a[0], text)
        if m is None:
            return None
        which = a[1] if len(a) > 1 else 0
        return _group(r, m, which)
    if type(a[0]) is Str:
        return Str(a[0].text) if r.text(a[0]) in text else None
    if len(a) == 1 and type(a[0]) is not Reach:
        i = r.int_of(a[0])
        return Str(text[i]) if -len(text) <= i < len(text) else None
    span = _span(r, len(text), a)
    return Str(text[span[0]:span[0] + span[1]]) if span is not None else None


def _group(r: Any, m: Match, which: Any) -> Any:
    if type(which) in (Str, Sym):
        if r.name_in(which) not in m.names:
            raise _Odd("IndexError", "undefined group name reference: " + r.name_in(which))
        which = m.names[r.name_in(which)]
    i = r.int_of(which)
    got = m.m.groups[i] if -len(m.m.groups) <= i < len(m.m.groups) else None
    return Str(got) if got is not None else None


def _place_in(r: Any, o: Any, a: Any) -> Optional[Tuple[int, int]]:
    """The part of a text that x[...] means"""
    text = r.text(o)
    if type(a[0]) is Rx:
        m = r.first_find(a[0], text)
        if m is not None and len(a) > 1:
            raise _Unsure
        return (m.m.begin, m.m.end - m.m.begin) if m is not None else None
    if type(a[0]) is Str:
        at = text.find(r.text(a[0]))
        return (at, len(r.text(a[0]))) if at >= 0 else None
    if len(a) == 1 and type(a[0]) is not Reach:
        i = r.int_of(a[0])
        return (i % len(text), 1) if -len(text) <= i < len(text) else (i, 0) if i == len(text) else None
    return _span(r, len(text), a)


def _set_text(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    """x[1..2] = "ab" """
    open_to(o)
    text, said = r.text(o), r.text(a[-1])
    place = _place_in(r, o, a[:-1])
    if place is None:
        raise _Odd("IndexError" if type(a[0]) is not Reach else "RangeError")
    o.text = text[:place[0]] + said + text[place[0] + place[1]:]
    return a[-1]


def _cut_text(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    """x.slice!(0, 2)"""
    open_to(o)
    text, place = r.text(o), _place_in(r, o, a)
    if place is None or len(a) == 1 and type(a[0]) is int and not place[1]:
        return None
    o.text = text[:place[0]] + text[place[0] + place[1]:]
    return Str(text[place[0]:place[0] + place[1]])


def _add_text(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    """x << "a", x << 65, x.concat("a", "b")"""
    open_to(o)
    more = list(a)
    before = o.text
    for one in more:
        if type(one) is Thing or type(one) is Str and one.text is None or o.text is None:
            o.text = None
            continue
        if type(one) is int:
            got = chr(one) if 0 < one < 128 or one > 255 else None
            if got is None:
                o.text = None
                continue
            o.text += got
        else:
            o.text += before if one is o and before is not None else r.text(one)
        if len(o.text) > MOST_TEXT:
            o.text = None
    return o


def _substitute(name: str) -> Any:
    """sub and gsub"""
    def do(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
        text = r.text(o)
        if n is not None and len(a) == 1:
            a = [*a, n]
        if b is None or len(a) > 1:
            last, pattern = None, r.in_rx(a[0], text)
            for last in pattern.each(text):
                if name == "sub":
                    break
            r.found(Match(last, text, pattern.names) if last is not None else None)
            return r.in_text(text, name, a)
        pattern = r.in_rx(a[0], text)

        def by(m: Any) -> str:
            found = r.found(Match(m, text, pattern.names))
            said = r.said(r.give(b, Str(m.groups[0])))
            if said is None:
                raise _Unsure
            r.found(found)
            return str(said)
        return r.made_text(pattern.put(text, by, int(name == "sub")))
    return do


def _scan(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    text = r.text(o)
    pattern = r.in_rx(a[0], text)
    out: Rows[Any] = []
    for m in pattern.each(text):
        found = r.found(Match(m, text, pattern.names))
        got = Row([Str(x) if x is not None else None for x in m.groups[1:]]) if len(m.groups) > 1 else Str(m.groups[0])
        if b is not None:
            r.give(b, got)
            r.found(found)
        out.append(got)
    if not out:
        r.found(None)
    return Row(out) if b is None else o


def _each_part(name: str) -> Any:
    """each_char, each_line, each_byte"""
    def do(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
        r.walk(_DOES["String"][name][0](r, o, a, n, None), lambda x: r.give(b, x))
        return o
    return do


def _split_text(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    got = r.in_text(r.text(o), "split", a)
    if a and type(a[0]) is Rx:
        r.found(None)                                               # (it looks until there is nothing more)
    if b is None:
        return got
    r.walk(got, lambda x: r.give(b, x))
    return o


def _lines(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    got = r.in_text(r.text(o), "lines", a)
    if r.sure(named_as(n, "chomp")):
        got = Row([Str(re.sub(r"(?:\r?\n|\r)\Z", "", one.text)) for one in got.items])
    return got


def _match(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    """"a".match(/a/), /a/.match("a")"""
    if type(o) is Rx:
        if a[0] is None:
            return r.found(None)
        what, text = o, r.name_in(a[0])
    else:
        what, text = a[0] if type(a[0]) is Rx else Rx("/" + r.text(a[0]) + "/"), r.text(o)
    m = r.first_find(what, text, r.int_of(a[1]) if len(a) > 1 else 0)
    return r.give(b, m) if b is not None and m is not None else m


def _matches(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    """match?: $~ stays as it is"""
    if a[0] is None:
        return False
    held = r.now.home.match
    got = _match(r, o, a, n, None)
    r.found(held)
    return got is not None


def _place_of(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    """x =~ y"""
    if a[0] is None or type(o) is Rx and type(a[0]) not in (Str, Sym, Obj):
        return r.found(None)
    if type(o) is not Rx and type(a[0]) is not Rx:
        return r.no_way() if type(a[0]) is Obj else r.wrong("TypeError", "wrong argument type String (expected Regexp)")
    m = _match(r, o, a, n, None)
    return m.m.begin if m is not None else None


def _index_of(last: bool) -> Any:
    """index, rindex"""
    def do(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
        if type(a[0]) is Rx and not last:
            at = r.int_of(a[1]) if len(a) > 1 else 0
            m = r.first_find(a[0], r.text(o), at + (len(r.text(o)) if at < 0 else 0))
            return m.m.begin if m is not None else None
        return r.in_text(r.text(o), "rindex" if last else "index", a)
    return do


def _to_symbol(name: str) -> Any:
    def do(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
        got = _DOES["String"][name][0](r, Str(str(o)), a, n, b)
        return Sym(got.text) if type(got) is Str and got.text is not None else got
    return do


def _as_text(name: str) -> Any:
    return lambda r, o, a, n, b: _DOES["String"][name][0](r, Str(str(o)), a, n, b)


def _parted(name: str) -> Any:
    """partition, rpartition"""
    def do(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
        if type(a[0]) is Rx and name == "partition":
            text = r.text(o)
            m = r.first_find(a[0], text)
            return Row([Str(one) for one in ((text[:m.m.begin], m.m.groups[0], text[m.m.end:]) if m is not None else (text, "", ""))])
        return r.in_text(r.text(o), name, a)
    return do


def _bitwise(name: str, here: bool = False) -> Any:
    """a.bitwise_xor(b), and with a ! in the text itself (since Ruby 4.1)"""
    def do(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
        mine, given = r.text(o), [r.text(one) for one in a]
        if here:
            open_to(o)
        if given:
            many = [len(jh_rubytext.bytes_of(one)) for one in (mine, *given)]
            if many[0] != many[1]:
                raise _Odd("ArgumentError", "operands must have the same length (%d vs %d)" % (many[0], many[1]))
        made = jh_rubytext.by_bit(mine, name, given)
        if not here:
            return Str(made)
        o.text = made if jh_rubytext.is_binary(mine) else jh_rubytext.bytes_of(made).decode("utf-8", "surrogateescape")
        return o
    return do


def _one_bit(name: str) -> Any:
    """a.bit_get(3), a.bit_set(3): the lowest bit of the first byte is number 0"""
    def do(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
        mine, at = r.text(o), r.int_of(a[0])
        raw = bytearray(jh_rubytext.bytes_of(mine))
        if at < 0 or at >= 8 * len(raw):
            if at >= 0 and name in ("bit_get", "bit_set?"):
                return None
            raise _Odd("IndexError", "bit offset %d out of string" % at)
        now = raw[at // 8] >> at % 8 & 1
        if name in ("bit_get", "bit_set?"):
            return now if name == "bit_get" else bool(now)
        open_to(o)
        new = {"bit_set": 1, "bit_clear": 0, "bit_flip": 1 - now}.get(name)
        new = r.int_of(a[1]) if new is None else new
        if new not in (0, 1):
            return r.no_way()
        raw[at // 8] ^= (now ^ new) << at % 8
        o.text = jh_rubytext.as_binary(bytes(raw)) if jh_rubytext.is_binary(mine) else bytes(raw).decode("utf-8", "surrogateescape")
        return o
    return do


def _bit_index(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    which, begin = r.int_of(a[0]), r.int_of(a[1]) if len(a) > 1 else 0
    raw = jh_rubytext.bytes_of(r.text(o))
    if which not in (0, 1) or begin < 0:
        return r.no_way()
    return next((i for i in range(begin, 8 * len(raw)) if raw[i // 8] >> i % 8 & 1 == which), None)


def _bit_count(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    if type(o) is int:
        if o < 0:
            raise _Odd("ArgumentError", "bit_count is undefined for negative integers")
        return bin(o).count("1")
    return sum(bin(one).count("1") for one in jh_rubytext.bytes_of(r.text(o)))


def _add_bytes(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    mine = r.text(o)
    raw = jh_rubytext.bytes_of(mine)
    for one in a:
        if type(one) not in (int, Str):
            raise _Odd("TypeError", "wrong argument type %s (expected String or Integer)" % r.class_of(one).name)
        raw += bytes((one & 255,)) if type(one) is int else jh_rubytext.bytes_of(r.text(one))
    open_to(o)
    o.text = jh_rubytext.as_binary(raw) if jh_rubytext.is_binary(mine) else raw.decode("utf-8", "surrogateescape")
    return o


_PLAIN_TEXT = ("b encode force_encoding scrub unicode_normalize delete count squeeze tr tr_s unpack grapheme_clusters bytes codepoints succ next delete_prefix delete_suffix ord getbyte byteslice "
               "sum bytesize hex oct ljust rjust center chr chop chomp upcase downcase capitalize swapcase strip lstrip rstrip dump casecmp crypt")
_STRING = table({
    **{name: _by_text(name) for name in _PLAIN_TEXT.split()}, "length size": lambda r, o, a, n, b: len(r.text(o)),
    "include?": lambda r, o, a, n, b: r.text(a[0]) in r.text(o), "reverse": lambda r, o, a, n, b: r.in_text(r.text(o), "reverse", a),
    "[] slice": _text_at, "slice!": _cut_text, "sub": _substitute("sub"), "gsub": _substitute("gsub"), "scan": _scan, "split": _split_text,
    **{name: (lambda name: lambda r, o, a, n, b: (_lines(r, o, a, n, b) if name == "lines" else _by_text(name)(r, o, a, n, b)) if b is None else _each_part(name)(r, o, a, n, b))(name)
       for name in ("chars", "bytes", "lines", "codepoints", "grapheme_clusters")},
    "each_char": _each_part("chars"), "each_byte": _each_part("bytes"), "each_line": _each_part("lines"), "each_grapheme_cluster": _each_part("grapheme_clusters"), "each_codepoint": _each_part("codepoints"),
    "match": _match, "match?": _matches, "=~": _place_of, "index": _index_of(False), "rindex": _index_of(True), "partition": _parted("partition"), "rpartition": _parted("rpartition"),
    "to_i": lambda r, o, a, n, b: r.in_text(r.text(o), "to_i", a), "to_f": lambda r, o, a, n, b: to_float(r.text(o)), "to_sym intern": lambda r, o, a, n, b: Sym(r.text(o)),
    "*": lambda r, o, a, n, b: _repeat(r, r.text(o), r.int_of(a[0])), "+": lambda r, o, a, n, b: r.made_text(r.text(o) + r.text(a[0])),
    "%": lambda r, o, a, n, b: r.made_text(r.in_form(r.text(o), list(r.listed(a[0])) if type(a[0]) is Row else [a[0]], n)),
    "upto": lambda r, o, a, n, b: (r.walk(Reach(o, a[0], len(a) > 1 and r.sure(a[1])), lambda x: r.give(b, x)), o)[1],
    "unpack1": lambda r, o, a, n, b: r.in_text(r.text(o), "unpack1", a) if n is None else r.no_way(), "setbyte": lambda r, o, a, n, b: _set_byte(r, o, a),
    "inspect": lambda r, o, a, n, b: Str(r.shown(o)), "insert": lambda r, o, a, n, b: r.in_place(o, r.in_text(r.text(o), "insert", a)) or o,
    "unicode_normalized? valid_encoding? ascii_only?": lambda r, o, a, n, b: True if r.text(o).isascii() else r.no_way(), "encoding": lambda r, o, a, n, b: Thing(),
    "undump": lambda r, o, a, n, b: r.no_way(), "hash": lambda r, o, a, n, b: Thing(), "bit_get": _one_bit("bit_get"), "bit_set?": _one_bit("bit_set?"), "bit_index": _bit_index,
    "bit_count": _bit_count, **{name: _bitwise(name) for name in ("bitwise_and", "bitwise_or", "bitwise_xor", "bitwise_not")}}, {
    **{name + "!": _bitwise(name, True) for name in ("bitwise_and", "bitwise_or", "bitwise_xor", "bitwise_not")}, "append_as_bytes": _add_bytes,
    **{name: _one_bit(name) for name in ("bit_set", "bit_clear", "bit_flip", "bit_put")},
    "<< concat": _add_text, "[]=": _set_text, "prepend": lambda r, o, a, n, b: _prepend(r, o, a), "replace initialize_copy": lambda r, o, a, n, b: (open_to(o), setattr(o, "text", r.said(a[0])), o)[-1],
    "clear": lambda r, o, a, n, b: (open_to(o), setattr(o, "text", ""), o)[-1], "to_s to_str": lambda r, o, a, n, b: o, "+@": lambda r, o, a, n, b: Str(o.text) if o.hard else o,
    "-@ dedup": lambda r, o, a, n, b: o if o.hard else Str(o.text, True), "=== ==": lambda r, o, a, n, b: _same(r, o, a, n, b)})
for _name in ("start_with?", "end_with?", "empty?", "casecmp?"):
    _STRING[_name] = _asks_text(_name), False
for _name in ("sub gsub delete squeeze tr tr_s succ next delete_prefix delete_suffix chop chomp upcase downcase capitalize swapcase strip lstrip rstrip reverse encode unicode_normalize scrub").split():
    _STRING[_name + "!"] = _here(_name), False


def _repeat(r: Any, text: str, many: int) -> Any:
    if many < 0:
        raise _Odd("ArgumentError", "argument must be non-negative")
    if len(text) * many > MOST_TEXT:
        raise _Unsure
    return r.made_text(text * many)


def _prepend(r: Any, o: Any, a: Any) -> Any:
    open_to(o)
    parts = [r.said(one) if type(one) in (Str, Thing) else r.text(one) for one in a]
    o.text = "".join(parts) + o.text if None not in parts and o.text is not None else None
    return o


def _set_byte(r: Any, o: Any, a: Any) -> Any:
    open_to(o)
    got = jh_rubytext.with_byte(r.text(o), r.int_of(a[0]), r.int_of(a[1]))
    if type(got) is not str:
        raise _Unsure
    o.text = got
    return a[1]


def _same(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    got = r.equal(o, a[0])
    return Thing() if got is None else got


def _same_letters(name: str) -> Any:
    return lambda r, o, a, n, b: r.send(Str(str(o)), name, [Str(str(a[0]))]) if type(a[0]) is Sym else Thing() if type(a[0]) is Thing else None


_SYMBOL = table({
    "intern": lambda r, o, a, n, b: o, "casecmp": _same_letters("casecmp"), "casecmp?": _same_letters("casecmp?"),
    "to_s name id2name": lambda r, o, a, n, b: Str(str(o)), "to_sym": lambda r, o, a, n, b: o, "to_proc": lambda r, o, a, n, b: SymProc(str(o)), "inspect": lambda r, o, a, n, b: Str(r.shown(o)),
    **{name: _to_symbol(name) for name in "upcase downcase capitalize swapcase succ next".split()},
    **{name: _as_text(name) for name in "length size [] slice start_with? end_with? empty? =~ match match? encoding".split()}, "<=>": lambda r, o, a, n, b: r.order(o, a[0])})


# -- numbers ------------------------------------------------------------------------------------------------------------------------------------

def _reckoned(sign: str) -> Any:
    def do(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
        x = a[0]
        if type(x) not in (int, float):
            if type(x) is Obj and r.find(x, "coerce") is not None:
                two = r.send(x, "coerce", [o])
                return r.reckon(sign, two.items[0], two.items[1]) if type(two) is Row and len(two.items) == 2 else r.no_way()
            if type(x) is Obj and x.data is None and r.is_strange(x):
                raise _Unsure
            if sign in ("<", ">", "<=", ">="):
                raise _Odd("ArgumentError", "comparison of %s with %s failed" % (r.kind_said(o), r.shown(x) if x is None or type(x) is bool else quoted(r.text(x)) if type(x) is Str else r.kind_said(x)))
            raise _Odd("TypeError", "%s can't be coerced into %s" % (r.kind_said(x), r.kind_said(o)))
        return reckoned(sign, o, x)
    return do


def reckoned(sign: str, a: Any, b: Any) -> Any:
    whole = type(a) is int and type(b) is int
    if whole and (a.bit_length() > 40000 or b.bit_length() > 40000):
        raise _Unsure
    try:
        if sign == "+":
            return a + b
        if sign == "-":
            return a - b
        if sign == "*":
            return a * b
        if sign in ("<", ">", "<=", ">="):
            return a < b if sign == "<" else a > b if sign == ">" else a <= b if sign == "<=" else a >= b
        if sign in ("/", "%") and not b:
            if whole:
                raise _Odd("ZeroDivisionError", "divided by 0")
            if sign == "%" or not a or a != a:
                return math.nan
            return math.copysign(math.inf, a) * math.copysign(1, b)
        if sign == "/":
            return a // b if whole else a / b
        if sign == "%":
            if whole:
                return a % b
            x, y = float(a), float(b)
            left = math.nan if math.isinf(x) or y != y else x if math.isinf(y) else math.fmod(x, y)
            return left + y if y * left < 0 else left               # (-6.0 % 3 is -0.0)
        if sign == "**":
            if whole and b < 0:
                if a == 0:
                    raise _Odd("ZeroDivisionError", "divided by 0")
                raise _Unsure                                       # (a fraction)
            if whole and a.bit_length() * b > 40000 and abs(a) > 1 or not whole and a < 0 and b != int(b):
                raise _Unsure
            return a ** b if whole or a or b >= 0 else math.inf
    except OverflowError:
        if sign == "**" or sign == "/":
            return math.inf if a > 0 or type(b) is int and not b % 2 else -math.inf
        raise _Unsure from None
    raise _Unsure


def _bits(sign: str) -> Any:
    def do(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
        x = a[0]
        if type(x) is not int:
            if type(x) is float and sign in ("<<", ">>"):
                x = int(x)
            else:
                raise _Odd("TypeError") if type(x) is not Obj else _Unsure
        if sign in ("<<", ">>"):
            many = x if sign == "<<" else -x
            if many > 40000:
                raise _Unsure
            return o << many if many >= 0 else o >> min(-many, 1 << 20)
        return o & x if sign == "&" else o | x if sign == "|" else o ^ x
    return do


def _rounded(how: str) -> Any:
    """round, floor, ceil, truncate"""
    def do(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
        digits = r.int_of(a[0]) if a else 0
        half = named_as(n, "half")
        half = r.name_in(half) if half is not None else "up"
        name = how if how != "truncate" else "floor" if o >= 0 else "ceil"
        if type(o) is float and (o != o or o in (math.inf, -math.inf)):
            if digits > 0:
                return o
            raise _Odd("FloatDomainError", in_figures(o))
        if type(o) is int or digits <= 0:
            if digits >= 0 and type(o) is int:
                return o
            size = 10 ** min(400, -digits)
            if type(o) is float and name != "round":
                o = math.floor(o) if name == "floor" else math.ceil(o)
            if type(o) is float:
                return half_way(o, half) if not digits else half_way_whole(int(o), size, half)
            return o // size * size if name == "floor" else -(-o // size) * size if name == "ceil" else half_way_whole(o, size, half)
        _, power = math.frexp(o)
        if digits >= 17 - (power // 4 if power > 0 else power // 3 - 1):
            return o
        if digits < -(power // 3 + 1 if power > 0 else power // 4) and (name == "round" or (o > 0) == (name == "floor")):
            return 0.0
        if digits > 14:
            raise _Unsure
        size = 10.0 ** digits
        if name == "round":
            if half != "up":
                raise _Unsure
            x = math.floor(abs(o * size) + 0.5)
            x = x - 1 if abs(o * size) + 0.5 == x and abs(o * size) < x - 0.5 else x
            if (x + 0.5) / size <= abs(o):
                x += 1
            return math.copysign(x / size, o)
        x = math.floor(o * size) if name == "floor" else math.ceil(o * size)
        near = (x + 1) / size if name == "floor" else (x - 1) / size
        return math.copysign(x / size if (near > o if name == "floor" else near < o) else near, o)                 # (-0.04).ceil(1) is -0.0
    return do


def half_way(x: float, half: str) -> int:
    """2.5.round is 3, and 2 for half: :even"""
    down = math.floor(abs(x))
    part = abs(x) - down
    up = part > 0.5 or part == 0.5 and (half == "up" or half == "even" and down % 2 == 1)
    return int(math.copysign(1, x)) * (down + up)


def half_way_whole(x: int, size: int, half: str) -> int:
    down, part = divmod(abs(x), size)
    up = part * 2 > size or part * 2 == size and (half == "up" or half == "even" and down % 2 == 1)
    return (down + up) * size * (1 if x >= 0 else -1)


def _divided(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    if type(a[0]) not in (int, float):
        raise _Odd("TypeError")
    q = reckoned("/", o, a[0])
    if type(q) is float and (q != q or q in (math.inf, -math.inf)):
        raise _Odd("ZeroDivisionError" if not a[0] else "FloatDomainError")
    return Row([math.floor(q) if type(q) is float else q, reckoned("%", o, a[0])])


def _upto(sign: int) -> Any:
    def do(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
        if type(a[0]) not in (int, float):
            raise _Odd("ArgumentError")
        r.walk(Lazy(lambda: stepped(o, math.floor(a[0]) if sign > 0 else math.ceil(a[0]), sign, False)), lambda x: r.give(b, x))
        return o
    return do


def _step_of(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    end = a[0] if a else named_as(n, "to")
    by = a[1] if len(a) > 1 else named_as(n, "by", 1)
    r.walk(Lazy(lambda: stepped(o, end, by, False)), lambda x: r.give(b, x))
    return o


def _to_base(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    base = r.int_of(a[0]) if a else 10
    if not 2 <= base <= 36:
        raise _Odd("ArgumentError", "invalid radix %d" % base)
    if o.bit_length() > 40000:
        raise _Unsure
    if base == 10:
        return Str(str(o)) if o.bit_length() < 12000 else r.no_way()
    x, out = abs(o), ""
    while x:
        x, digit = divmod(x, base)
        out = "0123456789abcdefghijklmnopqrstuvwxyz"[digit] + out
    return Str(("-" if o < 0 else "") + (out or "0"))


def _digits(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    base = r.int_of(a[0]) if a else 10
    if o < 0 or base < 2:
        raise _Odd("Math::DomainError" if o < 0 else "ArgumentError")
    out: Rows[Any] = []
    while o or not out:
        o, digit = divmod(o, base)
        out.append(digit)
        r.charge(1)
    return Row(out)


def _power(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    if len(a) == 1:
        return _reckoned("**")(r, o, a, n, b)
    if r.int_of(a[0]) < 0 or not r.int_of(a[1]):
        raise _Odd("RangeError" if r.int_of(a[0]) < 0 else "ZeroDivisionError")
    got = pow(o, a[0], abs(a[1]))
    return got - abs(a[1]) if a[1] < 0 and got else got


def _chr(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    got = jh_rubytext.of_number("chr", [o, *([r.text(a[0])] if a else [])])
    if got is None:
        raise _Odd("RangeError", "%d out of char range" % o)
    return r.from_text(got)


_NUMERIC = table({
    **{sign: _reckoned(sign) for sign in ("+", "-", "*", "/", "%", "**", "<", ">", "<=", ">=")}, "modulo": _reckoned("%"), "pow": _power, "fdiv": lambda r, o, a, n, b: reckoned("/", float(o), a[0]),
    "quo": lambda r, o, a, n, b: r.no_way(), "divmod": _divided, "div": lambda r, o, a, n, b: _divided(r, o, a, n, b).items[0] if a[0] else r.wrong("ZeroDivisionError", "divided by 0"),
    "remainder": lambda r, o, a, n, b: int(math.fmod(o, a[0])) if type(o) is int and type(a[0]) is int and abs(o) < 1 << 53 else math.fmod(o, a[0]),
    "abs magnitude": lambda r, o, a, n, b: abs(o), "zero?": lambda r, o, a, n, b: not o, "positive?": lambda r, o, a, n, b: o > 0, "negative?": lambda r, o, a, n, b: o < 0,
    "nonzero?": lambda r, o, a, n, b: o if o else None, "round": _rounded("round"), "floor": _rounded("floor"), "ceil": _rounded("ceil"), "truncate": _rounded("truncate"),
    "to_i to_int": lambda r, o, a, n, b: r.int_of(o), "to_f": lambda r, o, a, n, b: float(o), "to_c to_r rationalize": lambda r, o, a, n, b: r.no_way(), "step": _step_of,
    "integer?": lambda r, o, a, n, b: type(o) is int, "finite?": lambda r, o, a, n, b: type(o) is int or o == o and abs(o) != math.inf, "coerce": lambda r, o, a, n, b: Row([a[0], o]) if type(a[0]) is type(o) else r.no_way(),
    "infinite?": lambda r, o, a, n, b: None if type(o) is int or o == o and abs(o) != math.inf or o != o else 1 if o > 0 else -1, "real?": lambda r, o, a, n, b: True, "-@": lambda r, o, a, n, b: -o, "+@": lambda r, o, a, n, b: o,
    "eql?": lambda r, o, a, n, b: type(o) is type(a[0]) and o == a[0], "real": lambda r, o, a, n, b: o})
_INTEGER = table({
    "times": lambda r, o, a, n, b: (r.walk(Reach(0, o, True), lambda x: r.give(b, x)), o)[1], "upto": _upto(1), "downto": _upto(-1), "to_s inspect": _to_base, "chr": _chr, "ord": lambda r, o, a, n, b: o,
    "succ next": lambda r, o, a, n, b: o + 1, "pred": lambda r, o, a, n, b: o - 1, "even?": lambda r, o, a, n, b: not o % 2, "odd?": lambda r, o, a, n, b: bool(o % 2), "digits": _digits,
    "gcd": lambda r, o, a, n, b: math.gcd(o, r.int_of(a[0])), "lcm": lambda r, o, a, n, b: abs(o * r.int_of(a[0])) // math.gcd(o, a[0]) if o and a[0] else 0, "bit_length": lambda r, o, a, n, b: (o if o >= 0 else ~o).bit_length(),
    **{sign: _bits(sign) for sign in ("&", "|", "^", "<<", ">>")}, "~": lambda r, o, a, n, b: ~o, "bit_count": _bit_count, "size": lambda r, o, a, n, b: 8 if abs(o) < 1 << 62 else r.no_way(),
    "[]": lambda r, o, a, n, b: (o >> r.int_of(a[0])) & 1 if len(a) == 1 and type(a[0]) is int and a[0] >= 0 else r.no_way(), "allbits?": lambda r, o, a, n, b: o & a[0] == a[0], "anybits?": lambda r, o, a, n, b: bool(o & a[0]),
    "nobits?": lambda r, o, a, n, b: not o & a[0], "ceildiv": lambda r, o, a, n, b: -(-o // a[0])})
_FLOAT = table({"to_s inspect": lambda r, o, a, n, b: Str(in_figures(o)), "nan?": lambda r, o, a, n, b: o != o, "next_float": lambda r, o, a, n, b: r.no_way(), "prev_float": lambda r, o, a, n, b: r.no_way()})


def _of_field(r: Any, said: Any) -> str:
    """The name of a field:  "@x" """
    name = r.name_in(said)
    if not re.fullmatch(r"@[^\W\d]\w*", name):
        raise _Odd("NameError", None, {"name": Str(name)})
    return str(name)


def _a_class(r: Any, what: Any) -> Any:
    if type(what) is not Thing and type(what) is not Obj and r.held_by(what) is None:
        raise _Odd("TypeError", "class or module required")
    return what


# -- what every value has ------------------------------------------------------------------------------------------------------------------------------

def _respond(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    name = r.name_in(a[0])
    if r.answers(o, name) or len(a) > 1 and name in _KERNEL and r.sure(a[1]):
        return True
    if r.find(o, "respond_to_missing?") is not None:
        return r.sure(r.send(o, "respond_to_missing?", [Sym(name), False]))
    return Thing() if r.is_strange(o) or name not in _ALL_NAMES and type(o) is not Obj else False


def _send(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    if not a or type(a[0]) is Thing or type(a[0]) is Str and a[0].text is None:
        r.with_strangers(b)
        return Thing()
    held = r.now
    name = r.name_in(a[0])
    if name in _KERNEL and r.find(o, name) is None and not r.has_native(o, name):
        return r.by_library(name, _KERNEL[name], o, a[1:], n, b)
    r.now = held
    return r.send(o, name, a[1:], n, b)


def _set_field(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    if type(a[0]) is Thing:
        return a[1]
    if type(o) is Obj and o.hard:
        raise _Odd("FrozenError")
    r.fields_of(o)[r.name_in(a[0])] = a[1]
    return a[1]


def _frozen(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    return o.hard if type(o) in (Str, Row, Table, Bag, Obj) else type(o) in (Sym, int, float, bool, type(None), Reach, Rx, Known) or type(o) is Class and o.hard


def _freeze(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    if type(o) in (Str, Row, Table, Bag, Obj, Class):
        o.hard = True
    return o


def _clone(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    made = r.copy_of(o)
    if made is not o and type(made) in (Str, Row, Table, Bag, Obj) and named_as(n, "freeze", True) is not False:
        made.hard = o.hard
    if type(o) is Obj and o.eigen is not None:
        made.eigen = Class(None)
        made.eigen.of = made
        made.eigen.methods.update(o.eigen.methods)
        made.eigen.mixed += o.eigen.mixed
    return made


def _names_of(r: Any, value: Any, public: bool) -> Rows[Any]:
    """The methods of the file that a value has"""
    out: Dict[str, None] = {}
    for one in r.chain(value):
        if type(one) is Class and not one.known:
            out.update(dict.fromkeys(name for name, fn in one.methods.items() if type(fn) is not Gone and not (public and name in ("initialize", "respond_to_missing?", "method_missing"))))
    return [Sym(name) for name in out]


def _singleton(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    """define_singleton_method(:x) { }"""
    cls = r.eigen_of(o)
    return _define(r, cls.of, a, n, b, cls)


def _define(r: Any, o: Any, a: Any, n: Any, b: Any, cls: Any = None) -> Any:
    """define_method(:x) { |a| ... }"""
    cls = cls if cls is not None else r.held_by(o)
    if type(a[0]) is Thing:
        cls.loose = True
        r.with_strangers(b)
        return Thing()
    name, what = r.name_in(a[0]), b if b is not None else a[1]
    if type(what) is Meth and what.fn is not None:
        what = what.fn
    if type(what) is Fn:
        made = Fn(what.node, what.up, None, cls, what.lex, True)
        made.name, made.owner = name, cls
        r.made.append(made)
        what = made
    elif type(what) is Meth and what.of is LACKS:
        what = Old(what.name)
    r.put_method(cls, name, what)
    return Sym(name)


def _class_of(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    return r.class_of(o)


def _with_this(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    """instance_eval { }, instance_exec(1) { |x| }"""
    if b is None:
        return Thing()
    cls = r.eigen_of(o) if type(o) in (Obj, Class) else r.object
    return r.eval_in(b, o, a or [o], cls)


_OBJECT = table({
    "to_s": lambda r, o, a, n, b: Str(r.plain_said(o)) if r.find(o, "to_s") is None or type(o) is not Obj else Str(r.plain_said(o)), "nil?": lambda r, o, a, n, b: o is None,
    "inspect pretty_inspect": lambda r, o, a, n, b: Str(r.shown(o)), "dup": lambda r, o, a, n, b: r.copy_of(o), "clone": _clone,
    "instance_variables": lambda r, o, a, n, b: Row([Sym(one) for one in r.fields_of(o)], r.is_strange(o)),
    "instance_variable_get": lambda r, o, a, n, b: r.fields_of(o).get(_of_field(r, a[0])) if not r.is_strange(o) or r.name_in(a[0]) in r.fields_of(o) else Thing(),
    "instance_variable_defined?": lambda r, o, a, n, b: _of_field(r, a[0]) in r.fields_of(o), "remove_instance_variable": lambda r, o, a, n, b: r.fields_of(o).pop(_of_field(r, a[0]), None),
    "method public_method": lambda r, o, a, n, b: r.method_at(o, r.name_in(a[0])), "singleton_class": lambda r, o, a, n, b: r.eigen_of(o), "object_id __id__ hash": lambda r, o, a, n, b: Thing(),
    "methods public_methods": lambda r, o, a, n, b: Row(_names_of(r, o, True), True), "singleton_methods": lambda r, o, a, n, b: Row([Sym(one) for one in r.eigen_of(o).methods], bool(r.eigen_of(o).mixed)),
    "singleton_method": lambda r, o, a, n, b: r.method_at(o, r.name_in(a[0])), "enum_for to_enum": lambda r, o, a, n, b: Flow(o, r.name_in(a[0]) if a else "each", a[1:]),
    "<=>": lambda r, o, a, n, b: r.order(o, a[0]), "=~": lambda r, o, a, n, b: None}, {
    "class": _class_of, "is_a? kind_of?": lambda r, o, a, n, b: r.is_a(o, _a_class(r, a[0])), "instance_of?": lambda r, o, a, n, b: r.class_of(o) is _a_class(r, a[0]) if type(a[0]) is not Thing else Thing(),
    "== ===": _same, "equal?": lambda r, o, a, n, b: o is a[0] or type(o) in (int, float, Sym) and type(o) is type(a[0]) and o == a[0], "eql?": lambda r, o, a, n, b: _same(r, o, a, n, b) if type(o) is type(a[0]) else False,
    "!": lambda r, o, a, n, b: not r.sure(o), "!=": lambda r, o, a, n, b: r.reckon("!=", o, a[0]), "freeze": _freeze, "frozen?": _frozen, "itself": lambda r, o, a, n, b: o,
    "tap": lambda r, o, a, n, b: (r.give(b, o), o)[1], "then yield_self": lambda r, o, a, n, b: r.give(b, o), "send __send__ public_send": _send, "respond_to?": _respond,
    "instance_variable_set": _set_field, "extend": lambda r, o, a, n, b: (r.add_modules(r.eigen_of(o), a, "extend"), o)[1], "instance_eval instance_exec": _with_this,
    "define_singleton_method": _singleton, "display": lambda r, o, a, n, b: None, "instance_variable_names": lambda r, o, a, n, b: Thing()})


# -- classes ----------------------------------------------------------------------------------------------------------------------------------------------

def _attributes(get: bool, put: bool) -> Any:
    def do(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
        cls = r.now.cls if r.now.this is o and r.now.cls.of is o else r.held_by(o)
        for one in a:
            if type(one) is Thing:
                cls.loose = True
                continue
            name = r.name_in(one)
            if get:
                r.put_method(cls, name, Getter(name))
            if put:
                r.put_method(cls, name + "=", Setter(name))
        return Row([Sym(r.name_in(one) + end) for one in a if type(one) is not Thing for end in ("",) * get + ("=",) * put])
    return do


def _mix(how: str) -> Any:
    def do(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
        cls = r.held_by(o)
        if how == "extend":
            cls = r.eigen_of(o)
        r.add_modules(cls, a, how)
        return o
    return do


def _module_function(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    cls = r.held_by(o)
    if not a:
        cls.alone = True
    for one in [x for y in a for x in (y.items if type(y) is Row else [y])]:
        if type(one) is not Thing and r.name_in(one) in cls.methods:
            r.eigen_of(o).methods[r.name_in(one)] = cls.methods[r.name_in(one)]
    return a[0] if a else None


def _const_get(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    if type(a[0]) is Thing or type(a[0]) is Str and a[0].text is None:
        return Thing()
    value = o
    for one in r.name_in(a[0]).split("::"):
        if one:
            cls = r.held_by(value)
            if cls is None:
                return Thing()
            value = r.const(one, Frame(value, cls, (cls,))) if value is o else r.const_in(value, one)
    return value


def _const_missing(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    raise _Odd("NameError", None, {"name": a[0]})


def _const_defined(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    name, cls = r.name_in(a[0]), r.held_by(o)
    if any(type(one) is Class and name in one.consts for one in [*r.line(cls), r.object]) or r.known_const(name) is not LACKS:
        return True
    return Thing()


def _instances(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    """instance_methods(false)"""
    cls = r.held_by(o)
    line = [cls] if a and not r.sure(a[0]) else [one for one in r.line(cls) if type(one) is Class and not one.known]
    names = dict.fromkeys(name for one in line for name, fn in one.methods.items() if type(fn) is not Gone and name not in ("initialize", "method_missing", "respond_to_missing?", "initialize_copy"))
    return Row([Sym(one) for one in names], not (a and not r.sure(a[0])) and not cls.module or cls.known)


def _instance_method(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    name, cls = r.name_in(a[0]), r.held_by(o)
    fn = next((one.methods[name] for one in r.line(cls) if type(one) is Class and name in one.methods), None)
    if fn is None and not cls.known and name not in _DOES["Object"] and not cls.loose and cls.base == "Object":
        raise _Odd("NameError", None, {"name": a[0]})
    return Meth(LACKS, name, fn, None, "unbound")


def _drop_method(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    cls = r.held_by(o)
    for one in a:
        name = r.name_in(one)
        if name not in _ALL_NAMES and not cls.known and not cls.loose and cls.base == "Object" and not any(type(up) is Class and name in up.methods for up in r.line(cls)):
            raise _Odd("NameError", None, {"name": one})
        r.put_method(cls, name, Gone())
    return o


def _remove_method(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    for one in a:
        r.held_by(o).methods.pop(r.name_in(one), None)
        r.hear(r.held_by(o), "method_removed", r.name_in(one))
    return o


def _in_module(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    """class_eval { }, class_exec(1) { |x| }"""
    return r.eval_in(b, o, a or [o], r.held_by(o)) if b is not None else Thing()


def _ancestors(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    cls = r.held_by(o)
    out = Row([], any(one.loose for one in r.line(cls) if type(one) is Class))
    for one in r.line(cls):
        value = r.value_of(one) if type(one) is Class else r.named_known(one)
        if value not in out.items:
            out.items.append(value)
    if not cls.module and out.items and r.named_known("BasicObject") not in out.items:
        out.loose = True
    return out


def _superclass(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    cls = r.held_by(o)
    if cls.loose:
        return Thing()
    if cls.parent is not None:
        return cls.parent
    if not cls.known:
        return r.named_known(cls.base)
    return next((r.named_known(one) for one in above(cls.name)[1:] if one not in _MODULES and one not in ("Comparable", "Enumerable", "Kernel")), None)


def _below(how: str) -> Any:
    def do(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
        if r.held_by(a[0]) is None:
            raise _Odd("TypeError", "compared with non class/module")
        x, y = (o, a[0]) if how[0] == "<" else (a[0], o)
        if x is y:
            return how[-1] == "="
        return True if r.below(x, y) else False if r.below(y, x) else None
    return do


def _fits_class(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    return r.is_a(a[0], o)


def _shared(r: Any, o: Any, a: Any) -> Any:
    name = "@" + r.name_in(a[0]).lstrip("@")
    cls = r.held_by(o)
    return next((one for one in r.line(cls) if type(one) is Class and name in one.shared), cls), name


def _shared_get(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    cls, name = _shared(r, o, a)
    if name not in cls.shared:
        raise _Odd("NameError", None, {"name": a[0]}) if not cls.loose else _Unsure
    return cls.shared[name]


def _shared_set(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    cls, name = _shared(r, o, a)
    cls.shared[name] = a[1]
    return a[1]


def _allocate(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    if type(o) is not Class:
        return Thing()
    made = Obj(o)
    made.data = r.empty_of(o.base, o) if o.base != "Object" else None
    return made


def _new(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    if r.held_by(o).module:
        raise _Odd("NoMethodError")
    return r.new(o, a, n, b)


_CLASS = table({
    "name to_s inspect": lambda r, o, a, n, b: Str(o.name) if o.name is not None else None, "ancestors": _ancestors, "superclass": _superclass, "instance_methods public_instance_methods": _instances,
    "method_defined? public_method_defined? instance_methods_include?": lambda r, o, a, n, b: any(type(one) is Class and r.name_in(a[0]) in one.methods and type(one.methods[r.name_in(a[0])]) is not Gone for one in r.line(r.held_by(o)))
    or (Thing() if r.held_by(o).loose or r.held_by(o).known else r.name_in(a[0]) in _DOES["Object"]), "instance_method public_instance_method": _instance_method,
    "const_defined?": _const_defined, "constants": lambda r, o, a, n, b: Row([Sym(one) for one in r.held_by(o).consts], r.held_by(o).known), "remove_const": lambda r, o, a, n, b: r.held_by(o).consts.pop(r.name_in(a[0]), None),
    "class_variable_get": _shared_get, "class_variable_defined?": lambda r, o, a, n, b: _shared(r, o, a)[1] in _shared(r, o, a)[0].shared,
    "class_variables": lambda r, o, a, n, b: Row([Sym("@" + one) for one in r.held_by(o).shared]),
    "alias_method": lambda r, o, a, n, b: (r.named_again(r.held_by(o), r.name_in(a[0]), r.name_in(a[1])), Sym(r.name_in(a[0])))[1], "undef_method": _drop_method, "remove_method": _remove_method,
    "<": _below("<"), "<=": _below("<="), ">": _below(">"), ">=": _below(">="), "allocate": _allocate,
    "included_modules": lambda r, o, a, n, b: Row([x for x in _ancestors(r, o, a, n, b).items if r.held_by(x).module or x.name in ("Kernel", "Comparable", "Enumerable")], True),
    "include?": lambda r, o, a, n, b: o is not a[0] and r.below(o, a[0])}, {
    "new": _new, "===": _fits_class, "const_get": _const_get, "const_set": lambda r, o, a, n, b: (r.set_const(r.held_by(o), r.name_in(a[0]), a[1]), a[1])[1], "class_variable_set": _shared_set,
    "attr_accessor": _attributes(True, True), "attr_reader attr": _attributes(True, False), "attr_writer": _attributes(False, True), "include": _mix("include"), "prepend": _mix("prepend"), "extend": _mix("extend"),
    "define_method": _define, "module_function": _module_function, "class_eval module_eval class_exec module_exec": _in_module, "const_missing": _const_missing,
    "private public protected private_class_method public_class_method private_constant public_constant deprecate_constant ruby2_keywords": lambda r, o, a, n, b: a[0] if len(a) == 1 else Row(list(a)) if a else None,
    "refine": lambda r, o, a, n, b: r.with_strangers(b), "set_temporary_name": lambda r, o, a, n, b: o})


# -- structs, sets, errors, functions -----------------------------------------------------------------------------------------------------------------------------

def _member(r: Any, o: Any, key: Any) -> str:
    if type(key) in (Str, Sym):
        if r.name_in(key) not in o.cls.members:
            raise _Odd("NameError", "no member '%s' in struct" % r.name_in(key), {"name": key})
        return "@" + r.name_in(key)
    i = r.int_of(key)
    if not -len(o.cls.members) <= i < len(o.cls.members):
        raise _Odd("IndexError")
    return "@" + o.cls.members[i]


def _members(o: Any) -> Rows[Any]:
    return [o.fields.get("@" + one) for one in o.cls.members]


def _as_table(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    out = Table({Sym(one): (Sym(one), o.fields.get("@" + one)) for one in o.cls.members})
    return out if b is None else _to_h2(r, out, a, n, b)


def _with(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    held = _as_table(r, o, [], None, None)
    held.items.update(n.items if n is not None else {})
    return r.new(o.cls, [], held, None)


def _set_member(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    if type(a[0]) is Thing:
        return a[1]
    open_to(o)
    o.fields[_member(r, o, a[0])] = a[1]
    return a[1]


def _asked_keys(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    """What a pattern asks a Struct for: up to the first name that it does not have"""
    out = _as_table(r, o, [], None, None)
    if not a or a[0] is None:
        return out
    if type(a[0]) is not Row:
        raise _Odd("TypeError", "wrong argument type %s (expected Array or nil)" % r.kind_said(a[0]))
    asked = Table()
    names = r.listed(a[0])
    for name in names if len(names) <= len(out.items) else ():
        held = out.items.get(r.key_of(name))
        if held is None:
            break
        r.put(asked, held[0], held[1])
    return asked


_STRUCT = table({
    "to_a deconstruct values": lambda r, o, a, n, b: Row(_members(o)), "members": lambda r, o, a, n, b: Row([Sym(one) for one in o.cls.members]), "[]": lambda r, o, a, n, b: o.fields.get(_member(r, o, a[0])),
    "to_h": _as_table, "deconstruct_keys": _asked_keys, "length size": lambda r, o, a, n, b: len(o.cls.members), "dig": _dig,
    "values_at": lambda r, o, a, n, b: _ARRAY["values_at"][0](r, Row(_members(o)), a, n, b), "each": lambda r, o, a, n, b: (r.walk(Row(_members(o)), lambda x: r.give(b, x)), o)[1],
    "each_pair": lambda r, o, a, n, b: (r.walk(_as_table(r, o, [], None, None), lambda x: r.give(b, x)), o)[1], "with": _with}, {"[]=": _set_member})
_DATA = {name: _STRUCT[name] for name in ("members", "to_h", "deconstruct", "deconstruct_keys", "with")}


def _bag_of(r: Any, value: Any) -> Dict[Any, Any]:
    if value is None or type(value) in (Str, Sym, int, float, bool, Rx, Known):
        raise _Odd("ArgumentError", "value must be enumerable")
    return {r.key_of(x): x for x in r.listed(value)}


def _a_bag(value: Any) -> Any:
    if type(value) is not Bag:
        raise _Odd("ArgumentError", "value must be a set")
    return value


def _bag_add(ask: bool) -> Any:
    def do(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
        open_to(o)
        key = r.key_of(a[0])
        if ask and key in o.items:
            return None
        o.items.setdefault(key, a[0])
        return o
    return do


def _flat_set(r: Any, o: Any, deep: int = 0) -> Dict[Any, Any]:
    """What is in the sets inside, too"""
    out: Dict[Any, Any] = {}
    for x in list(o.items.values()) if deep < 60 else r.no_way():
        r.charge(1)
        for key, one in _flat_set(r, x, deep + 1).items() if type(x) is Bag else [(r.key_of(x), x)]:
            out.setdefault(key, one)
    return out


def _set_kept(want: bool, or_nil: bool) -> Any:
    """select!, keep_if, reject!"""
    def do(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
        many = len(o.items)
        _into_bag(o, {key: x for key, x in list(o.items.items()) if r.sure(r.give(b, x)) == want})
        return None if or_nil and len(o.items) == many else o
    return do


_SET = table({
    "select! filter!": _set_kept(True, True), "keep_if": _set_kept(True, False), "reject!": _set_kept(False, True), "flatten": lambda r, o, a, n, b: Bag(_flat_set(r, o)),
    "flatten!": lambda r, o, a, n, b: (_into_bag(o, _flat_set(r, o)), o)[1] if any(type(x) is Bag for x in o.items.values()) else None,
    "map! collect!": lambda r, o, a, n, b: (_into_bag(o, {r.key_of(x): x for x in [r.give(b, x) for x in list(o.items.values())]}), o)[1],
    "replace": lambda r, o, a, n, b: (_into_bag(o, dict(_bag_of(r, a[0]))), o)[1],
    "length size": lambda r, o, a, n, b: len(o.items), "count": _count, "empty?": lambda r, o, a, n, b: not o.items, "to_a": lambda r, o, a, n, b: r.to_row(o),
    "delete": lambda r, o, a, n, b: (open_to(o), o.items.pop(r.key_of(a[0]), None), o)[-1],
    "+ | union": lambda r, o, a, n, b: Bag({**o.items, **{k: x for k, x in _bag_of(r, a[0]).items() if k not in o.items}}),
    "- difference": lambda r, o, a, n, b: Bag({k: x for k, x in o.items.items() if k not in _bag_of(r, a[0])}), "& intersection": lambda r, o, a, n, b: Bag({k: x for k, x in _bag_of(r, a[0]).items() if k in o.items}),
    "^": lambda r, o, a, n, b: Bag({**{k: x for k, x in _bag_of(r, a[0]).items() if k not in o.items}, **{k: x for k, x in o.items.items() if k not in _bag_of(r, a[0])}}),
    "subset? <=": lambda r, o, a, n, b: all(k in _a_bag(a[0]).items for k in o.items), "superset? >=": lambda r, o, a, n, b: all(k in o.items for k in _a_bag(a[0]).items),
    "merge": lambda r, o, a, n, b: (open_to(o), [o.items.setdefault(k, x) for one in a for k, x in _bag_of(r, one).items()], o)[-1],
    "disjoint?": lambda r, o, a, n, b: not any(k in o.items for k in _bag_of(r, a[0])), "intersect?": lambda r, o, a, n, b: any(k in o.items for k in _bag_of(r, a[0])),
    "clear": lambda r, o, a, n, b: (open_to(o), o.items.clear(), o)[-1],
    "delete_if": lambda r, o, a, n, b: (_into_bag(o, {k: x for k, x in o.items.items() if not r.sure(r.give(b, x))}), o)[1], "to_set": lambda r, o, a, n, b: o if b is None else _DOES["Enumerable"]["to_set"][0](r, o, a, n, b), "join": lambda r, o, a, n, b: _join(r, r.to_row(o), a, n, b)}, {
    "add <<": _bag_add(False), "add?": _bag_add(True), "include? member? === contain? includes?": lambda r, o, a, n, b: True if r.key_of(a[0]) in o.items else Thing() if type(a[0]) is Thing or o.loose else False, "each": _each})


def _into_bag(o: Any, items: Dict[Any, Any]) -> None:
    open_to(o)
    o.items = items


def _error_text(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    return Str(r.text(o.data)) if type(o.data) is Str and o.data.text is not None else Str(None) if type(o.data) is Str else o.data


def _in_detail(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    said = r.text(r.send(o, "message", []))
    return Str("%s (%s)" % (said, o.cls.name) if said and "\n" not in said and n is None and o.cls.name else None)


_EXCEPTION = table({
    "to_s": _error_text, "message": lambda r, o, a, n, b: r.send(o, "to_s", []) if r.find(o, "to_s") is not None else _error_text(r, o, a, n, b), "full_message": lambda r, o, a, n, b: Str(None), "detailed_message": _in_detail,
    "backtrace": lambda r, o, a, n, b: Thing(), "backtrace_locations cause": lambda r, o, a, n, b: Thing(), "exception": lambda r, o, a, n, b: o if not a else r.new(r.class_of(o), a, n, b),
    "set_backtrace": lambda r, o, a, n, b: a[0], **{name: (lambda name: lambda r, o, a, n, b: o.fields[name] if name in o.fields else Thing())(name) for name in ("name", "args", "key", "receiver", "result", "reason", "tag", "value")}})


def _arity(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    fn = o.fn if type(o) is Meth else o
    if type(fn) is not Fn:
        if type(fn) is SymProc:
            return -2
        if type(fn) is Getter:
            return 0
        if type(fn) is Setter:
            return 1
        raise _Unsure
    return arity_of(fn)


def arity_of(fn: Fn) -> int:
    params = fn.node._fields.get("own_params", ())
    kinds = [one.kind for one in params if one.kind != "ObjectPattern"]
    names = [prop.value.kind != "AssignmentPattern" for one in params if one.kind == "ObjectPattern" for prop in one.properties]
    must = sum(kind not in ("AssignmentPattern", "RestElement") for kind in kinds) + any(names)
    if "RestElement" in kinds:
        return -must - 1
    most = len(kinds) + (bool(names) or fn.node._fields.get("own_rest") is not None)
    return must if must == most or not (fn.lam or fn.up is None) else -must - 1


def _curry(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    many = r.int_of(a[0]) if a else _arity(r, o, a, n, b)
    if type(o) is Fn and o.lam and a and arity_of(o) >= 0 and many != arity_of(o):
        raise _Odd("ArgumentError")
    many = many if many >= 0 else -many - 1
    return Chain("curry", o, None, [], many)


def _then(first: bool) -> Any:
    def do(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
        other = a[0]
        if type(other) not in _CALLED and not (type(other) is Obj and r.find(other, "call") is not None):
            raise _Odd("TypeError", "callable object is expected") if type(other) is not Thing else _Unsure
        return Chain("then", o, other) if first else Chain("then", other, o)
    return do


def _bound(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    return Meth(a[0], o.name, o.fn)


def _params_of(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    fn = o.fn if type(o) is Meth else o
    if type(fn) is not Fn:
        raise _Unsure
    out: Rows[Any] = []
    strict = fn.lam or fn.up is None
    for one in fn.node._fields.get("own_params", ()):
        if one.kind == "ObjectPattern":
            out += [("key" if prop.value.kind == "AssignmentPattern" else "keyreq", prop.key.name) for prop in one.properties]
        elif one.kind == "ArrayPattern":
            out.append(("req" if strict else "opt", None))
        else:
            inner = one.left if one.kind == "AssignmentPattern" else one.argument if one.kind == "RestElement" else one
            out.append(("rest" if one.kind == "RestElement" else "opt" if one.kind == "AssignmentPattern" or not strict else "req", inner.name if inner.kind == "Identifier" else None))
    fields = fn.node._fields
    if fields.get("own_rest") is not None:
        out.append(("keyrest", fields["own_rest"].name))
    if fields.get("own_block") is not None:
        out.append(("block", None))
    return Row([Row([Sym(kind), *([Sym(name)] if name else [])]) for kind, name in out])


_PROC = table({
    "arity": _arity, "lambda?": lambda r, o, a, n, b: type(o) is not Fn or o.lam, "curry": _curry, ">>": _then(True), "<<": _then(False), "parameters": _params_of, "to_proc": lambda r, o, a, n, b: o,
    "unbind": lambda r, o, a, n, b: Meth(LACKS, o.name, o.fn), "receiver": lambda r, o, a, n, b: o.of, "name": lambda r, o, a, n, b: Sym(o.name),
    "original_name": lambda r, o, a, n, b: Sym(o.fn.name if type(o.fn) is Fn else o.name),
    "owner": lambda r, o, a, n, b: r.value_of(o.fn.owner) if type(o.fn) is Fn else Thing(), "source_location source super_method": lambda r, o, a, n, b: Thing(), "binding": lambda r, o, a, n, b: o.up,
    "ruby2_keywords": lambda r, o, a, n, b: o}, {
    "call () yield === []": lambda r, o, a, n, b: r.call(o, a, n, b), "bind": _bound, "bind_call": lambda r, o, a, n, b: r.call(Meth(a[0], o.name, o.fn), a[1:], n, b)})


# -- patterns and what they find ---------------------------------------------------------------------------------------------------------------------------------

def _offset(r: Any, o: Any, a: Any, end: bool) -> Any:
    i = r.int_of(a[0]) if a and type(a[0]) is not Sym else 0 if not a else r.no_way()
    if i:
        raise _Unsure
    return o.m.end if end else o.m.begin


def _groups_named(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    """/(?<a>.)/.named_captures"""
    names = re.findall(r"\(\?<([^\W\d]\w*)>", o.source)
    if len(set(names)) < len(names) or "\\" in o.source or "[" in o.source:
        return Thing()
    return _to_h(r, Row([Row([Str(name), Row([i + 1])]) for i, name in enumerate(names)]), [], None, None)


_REGEXP = table({
    "named_captures": _groups_named,
    "source": lambda r, o, a, n, b: Str(o.source), "match": _match, "match?": _matches, "=~": _place_of, "options": lambda r, o, a, n, b: ("i" in o.flags) + 2 * ("x" in o.flags) + 4 * ("m" in o.flags),
    "names": lambda r, o, a, n, b: Row([Str(one) for one in r.in_rx(o, "").names]), "casefold?": lambda r, o, a, n, b: "i" in o.flags, "===": lambda r, o, a, n, b: type(a[0]) in (Str, Sym) and _match(r, o, a, n, None) is not None,
    "~": lambda r, o, a, n, b: r.no_way()})
_FOUND = table({
    "match": lambda r, o, a, n, b: _group(r, o, a[0]),
    "match_length": lambda r, o, a, n, b: (lambda got: got if got is None or type(got) is Thing else len(r.text(got)))(_group(r, o, a[0])),
    "[]": lambda r, o, a, n, b: _group(r, o, a[0]) if len(a) == 1 and type(a[0]) is not Reach else _at(r, Row([Str(x) if x is not None else None for x in o.m.groups]), a, n, b),
    "to_a": lambda r, o, a, n, b: Row([Str(x) if x is not None else None for x in o.m.groups]), "captures deconstruct": lambda r, o, a, n, b: Row([Str(x) if x is not None else None for x in o.m.groups[1:]]),
    "named_captures": lambda r, o, a, n, b: _to_h(r, Row([Row([Str(name), _group(r, o, i)]) for name, i in o.names.items()]), [], None, None) if n is None else r.no_way(),
    "names": lambda r, o, a, n, b: Row([Str(one) for one in o.names]), "pre_match": lambda r, o, a, n, b: Str(o.text[:o.m.begin]), "post_match": lambda r, o, a, n, b: Str(o.text[o.m.end:]),
    "begin": lambda r, o, a, n, b: _offset(r, o, a, False), "end": lambda r, o, a, n, b: _offset(r, o, a, True), "offset": lambda r, o, a, n, b: Row([_offset(r, o, a, False), _offset(r, o, a, True)]),
    "string": lambda r, o, a, n, b: Str(o.text, True), "values_at": lambda r, o, a, n, b: Row([_group(r, o, one) for one in a]), "length size": lambda r, o, a, n, b: len(o.m.groups),
    "deconstruct_keys": lambda r, o, a, n, b: _to_h(r, Row([Row([Sym(name), _group(r, o, i)]) for name, i in o.names.items()]), [], None, None)})


# -- one after the other, and none before somebody asks ----------------------------------------------------------------------------------------------------------------

def _next_one(move: bool) -> Any:
    """e.next, e.peek"""
    def do(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
        rows, more = r.rows_of(o) if o.name != "each" or type(o.of) is not Row or o.of.loose else (o.of.items, False)
        if o.at >= len(rows):
            if type(more) is Thrown:
                raise more
            if more:
                raise _Unsure
            raise _Odd("StopIteration", "iteration reached an end", {"result": o.args[0] if o.name == "%block" and o.args else o.of})
        o.at += move
        return rows[o.at - move]
    return do


def _counted_with(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    """x.map.with_index(1) { |x, i| ... }"""
    at = [r.int_of(a[0]) if a and a[0] is not None else 0]
    if b is None:
        rows, more = r.rows_of(o)
        return Row([Row([x, i + at[0]]) for i, x in enumerate(rows)], more)

    def each(got: Rows[Any]) -> Any:
        at[0] += 1
        return r.call(b, [packed(got), at[0] - 1])
    return r.flow_into(o, each)


def _flow_object(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    if b is None:
        return Flow(o, "each_with_object", a)
    r.flow_into(o, lambda got: r.call(b, [packed(got), a[0]]))
    return a[0]


def _flow_of(o: Any) -> Any:
    """lazy.next: from now on it is known how far it has come"""
    if o.flow is None:
        o.flow = Flow(o, "each", [])
    return o.flow


_FLOW = table({
    "next": _next_one(True), "peek": _next_one(False), "rewind": lambda r, o, a, n, b: setattr(o, "at", 0) or o, "with_index each_with_index": _counted_with, "+": lambda r, o, a, n, b: Row([*r.listed(o), *r.listed(a[0])]),
    "size": lambda r, o, a, n, b: None if o.name == "%block" else len(r.listed(o)) if o.name not in ("select", "loop") else r.no_way(),
    "each": lambda r, o, a, n, b: r.flow_into(o, lambda got: r.call(b, got)) if b is not None else o}, {
    "with_object each_with_object": _flow_object})


def _lazily(do: Callable[..., Iterator[Any]]) -> Any:
    return lambda r, o, a, n, b: Lazy(lambda: do(r, o.begin(), a, b))


def _until_no(r: Any, rows: Iterator[Any], a: Any, b: Any) -> Iterator[Any]:
    for x in rows:
        if not r.sure(r.give(b, x)):
            return
        yield x


def _behind(r: Any, rows: Iterator[Any], a: Any, b: Any) -> Iterator[Any]:
    on = False
    for x in rows:
        on = on or not r.sure(r.give(b, x))
        if on:
            yield x


def _flat(r: Any, rows: Iterator[Any], a: Any, b: Any) -> Iterator[Any]:
    for x in rows:
        got = r.give(b, x)
        yield from got.items if type(got) is Row else [got]


def _once(r: Any, rows: Iterator[Any], a: Any, b: Any) -> Iterator[Any]:
    seen = set()
    for x in rows:
        key = r.key_of(r.give(b, x) if b is not None else x)
        if key not in seen:
            seen.add(key)
            yield x


def _with_place(r: Any, rows: Iterator[Any], a: Any, b: Any) -> Iterator[Any]:
    for i, x in enumerate(rows, r.int_of(a[0]) if a else 0):
        if b is not None:
            r.call(b, [x, i])
        yield Row([x, i]) if b is None else x


_LAZY = table({
    "next": lambda r, o, a, n, b: _next_one(True)(r, _flow_of(o), a, n, b), "peek": lambda r, o, a, n, b: _next_one(False)(r, _flow_of(o), a, n, b),
    "rewind": lambda r, o, a, n, b: (setattr(o, "flow", None), o)[1],
    "with_object": lambda r, o, a, n, b: Lazy(lambda: (Row([x, a[0]]) for x in o.begin())) if b is None else _with_object(r, o, a, n, b),
    "map collect": _lazily(lambda r, rows, a, b: (r.give(b, x) for x in rows)), "select filter": _lazily(lambda r, rows, a, b: (x for x in rows if r.sure(r.give(b, x)))),
    "reject": _lazily(lambda r, rows, a, b: (x for x in rows if not r.sure(r.give(b, x)))), "filter_map": _lazily(lambda r, rows, a, b: (y for x in rows for y in [r.give(b, x)] if r.sure(y))),
    "take": _lazily(lambda r, rows, a, b: itertools.islice(rows, r.int_of(a[0]))), "drop": _lazily(lambda r, rows, a, b: itertools.islice(rows, r.int_of(a[0]), None)), "take_while": _lazily(_until_no),
    "drop_while": _lazily(_behind), "flat_map": _lazily(_flat), "uniq": _lazily(_once), "with_index each_with_index": _lazily(_with_place), "compact": _lazily(lambda r, rows, a, b: (x for x in rows if x is not None)),
    "zip": lambda r, o, a, n, b: Lazy(lambda: (Row([x, *(row[i] if i < len(row) else None for row in rows)]) for rows in [[list(r.pulled(one, 200)) for one in a]] for i, x in enumerate(o.begin()))),
    "first": _first, "to_a force": lambda r, o, a, n, b: r.to_row(o), "lazy": lambda r, o, a, n, b: o, "eager": lambda r, o, a, n, b: Flow(r.to_row(o), "each", []), "size": lambda r, o, a, n, b: None, "each": _each})


# -- others ---------------------------------------------------------------------------------------------------------------------------------------------------------------

def _buf_read(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    said = r.text(o.said)
    at = o.at
    o.at = min(len(said), at + r.int_of(a[0])) if a and a[0] is not None else len(said)
    return Str(said[at:o.at]) if said[at:o.at] or not (a and a[0]) else None


def _buf_line(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    said = r.text(o.said)
    if o.at >= len(said):
        return None
    at, stop = o.at, said.find("\n", o.at)
    o.at = len(said) if stop < 0 else stop + 1
    return Str(said[at:o.at])


def _buf_write(end: str) -> Any:
    def do(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
        parts = [r.said(x) for one in a for x in (one.items if type(one) is Row and end == "puts" else [one])] or [""] * (end == "puts")
        if None in parts or o.said.text is None:
            o.said.text = None
            return o
        text = "".join(one + "\n" * (end == "puts" and one[-1:] != "\n") for one in parts)
        o.said.text = o.said.text[:o.at] + text + o.said.text[o.at + len(text):]
        o.at += len(text)
        return o if end == "<<" else None if end != "write" else len(text)
    return do


def _buf_rest(give: Callable[[str], Any]) -> Any:
    """each_char, each_byte"""
    def do(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
        said = r.text(o.said)[o.at:]
        for i in range(len(said)):
            o.at += 1
            r.give(b, give(said[i]) if give is Str or said[i].isascii() else r.no_way())
        return o
    return do


def _buf_byte(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    got = _buf_read(r, o, [1], n, b)
    said = None if got is None else r.text(got)
    return None if not said else ord(said) if said.isascii() else r.no_way()


_BUFFER = table({
    "each_char": _buf_rest(Str), "each_byte each_codepoint": _buf_rest(ord), "getbyte": _buf_byte, "closed?": lambda r, o, a, n, b: o.shut,
    "close": lambda r, o, a, n, b: setattr(o, "shut", True),
    "string": lambda r, o, a, n, b: o.said, "read": _buf_read, "gets readline": _buf_line, "getc readchar": lambda r, o, a, n, b: _buf_read(r, o, [1], n, b), "rewind": lambda r, o, a, n, b: setattr(o, "at", 0) or 0,
    "eof? eof": lambda r, o, a, n, b: o.at >= len(r.text(o.said)), "readlines": lambda r, o, a, n, b: r.to_row(o), "pos tell": lambda r, o, a, n, b: o.at, "pos= seek": lambda r, o, a, n, b: setattr(o, "at", r.int_of(a[0])) or 0,
    "each_line each": _each, "size length": lambda r, o, a, n, b: len(r.text(o.said)), "flush fsync sync= close_write close_read": lambda r, o, a, n, b: None, "truncate": lambda r, o, a, n, b: setattr(o.said,
    "text", r.text(o.said)[:r.int_of(a[0])]) or 0}, {
    "putc": lambda r, o, a, n, b: (_buf_write("write")(r, o, [Str(chr(a[0] & 255)) if type(a[0]) is int and a[0] & 255 < 128 else Str(r.text(a[0])[:1])], n, b), a[0])[1],
    "<<": _buf_write("<<"), "write syswrite": _buf_write("write"), "print": _buf_write("print"), "puts": _buf_write("puts"),
    "printf": lambda r, o, a, n, b: _buf_write("print")(r, o, [Str(r.in_form(r.text(a[0]), a[1:], n))], n, b)})


def _bunch(r: Any, o: Any, name: str, a: Any) -> Any:
    """OpenStruct.new(a: 1).a"""
    if name[-1:] == "=" and a:
        o.items[Sym(name[:-1])] = (Sym(name[:-1]), a[0])
        return a[0]
    held = o.items.get(Sym(name))
    return held[1] if held is not None else Thing() if o.loose else None


def _resume(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    if o.rows is None:
        o.rows = []
        r.fibers.append(o.rows)
        try:
            o.last = r.call(o.block, a)
        finally:
            r.fibers.pop()
    o.at += 1
    if o.at <= len(o.rows):
        return o.rows[o.at - 1]
    if o.at == len(o.rows) + 1:
        return o.last
    raise _Odd("FiberError")


def _fiber_yield(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    if r.fibers:
        r.fibers[-1].append(packed(a))
    return Thing()


_FIBER = table({"resume": _resume, "alive?": lambda r, o, a, n, b: o.rows is None or o.at <= len(o.rows)})
_DONE = table({"value": lambda r, o, a, n, b: o.value, "alive? locked?": lambda r, o, a, n, b: False, "status": lambda r, o, a, n, b: False, "closed?": lambda r, o, a, n, b: False,
               "length size": lambda r, o, a, n, b: len(o.value.items), "empty?": lambda r, o, a, n, b: not o.value.items, "pop shift deq": lambda r, o, a, n, b: o.value.items.pop(0) if o.value.items else Thing()}, {
    "join wakeup run lock unlock exit kill abort_on_exception= report_on_exception= close signal broadcast name=": lambda r, o, a, n, b: o, "synchronize": lambda r, o, a, n, b: r.call(b, []),
    "[]= thread_variable_set store": lambda r, o, a, n, b: (r.put(o.fields, a[0], a[1]), a[1])[1], "[] thread_variable_get": lambda r, o, a, n, b: r.at_key(o.fields, a[0]),
    "push << enq": lambda r, o, a, n, b: (o.value.items.append(a[0]), o)[1]})
_BINDING = table({
    "local_variable_get": lambda r, o, a, n, b: next((f.vars[one] for f in frames(o) for one in f.vars if one.name == r.name_in(a[0])), Thing()),
    "local_variables": lambda r, o, a, n, b: Row([Sym(one.name) for f in frames(o) for one in f.vars if one.name != "&"]), "receiver": lambda r, o, a, n, b: o.this, "eval irb": lambda r, o, a, n, b: Thing(),
    "local_variable_defined?": lambda r, o, a, n, b: any(one.name == r.name_in(a[0]) for f in frames(o) for one in f.vars)}, {
    "local_variable_set": lambda r, o, a, n, b: (next((f.vars.__setitem__(one, a[1]) for f in frames(o) for one in list(f.vars) if one.name == r.name_in(a[0])), None), a[1])[1]})


def frames(f: Optional[Frame]) -> Iterator[Frame]:
    while f is not None:
        yield f
        f = f.up


# -- what can be called without saying of whom -------------------------------------------------------------------------------------------------------------------------------

def _raise(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    if n is not None:
        n = Table({key: pair for key, pair in n.items.items() if key != "cause"})
    r.raised(a, n if n is not None and n.items else None)


def _loop(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    if b is None:
        return Flow(o, "loop", [])
    r.looping += 1
    try:
        return r.rounds(lambda: r.call(b, []), None, lambda first: True)
    except Thrown as thrown:
        if r.sure(r.is_a(thrown.value, r.named_known("StopIteration"))):
            return thrown.value.fields.get("result") if type(thrown.value) is Obj else Thing()
        raise
    finally:
        r.looping -= 1


def _catch(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    tag = a[0] if a else Obj(r.object)
    r.catching.append(tag)
    try:
        return r.call(b, [tag])
    except _Caught as e:
        if e.frame is not tag:
            raise
        return e.value
    finally:
        r.catching.pop()


def _throw(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    for one in reversed(r.catching):
        if one is a[0] or type(one) in (Sym, int, type(None)) and r.equal(one, a[0]):
            raise _Caught(one, a[1] if len(a) > 1 else None)
    raise _Odd("UncaughtThrowError", r.with_shown("uncaught throw ", a[0]))


def _to_integer(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    x = a[0]
    quiet = named_as(n, "exception", True) is False
    if type(x) in (int, float):
        return r.int_of(x)
    if type(x) is Str:
        got = jh_rubytext.integer([r.text(one) if type(one) is Str else one for one in a])
        if got is ...:
            raise _Unsure
        if got is None:
            if quiet:
                return None
            raise _Odd("ArgumentError", r.with_shown("invalid value for Integer(): ", x))
        return got
    if quiet:
        return None
    if type(x) is Obj and r.find(x, "to_i") is not None:
        return r.send(x, "to_i", [])
    raise _Odd("TypeError", "can't convert %s into Integer" % r.kind_said(x))


def _to_floating(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    if type(a[0]) in (int, float):
        return float(a[0])
    if type(a[0]) is Str:
        try:
            return to_float(r.text(a[0]), True)
        except _Odd:
            if named_as(n, "exception", True) is False:
                return None
            raise
    raise _Odd("TypeError", "can't convert %s into Float" % r.kind_said(a[0]))


def _to_list(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    return r.spread(a[0] if a else n)


def _exit(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    raise Thrown(r.error_of("SystemExit", "exit"))


def _elsewhere(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    """Something outside of the program"""
    r.with_strangers(b)
    return Thing()


def _said_all(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    return None if not a else a[0] if len(a) == 1 else Row(list(a))


def _method_name(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    here = r.now
    while here is not None and not (here.fn is not None and here.fn.owner is not None):
        here = here.up
    return Sym(here.fn.name) if here is not None else None


def _text_of(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    return Str(r.said(a[0]))


_KERNEL = table({
    "format sprintf": lambda r, o, a, n, b: r.made_text(r.in_form(r.text(a[0]), a[1:], n)), "Integer": _to_integer, "Float": _to_floating, "Rational Complex BigDecimal": lambda r, o, a, n, b: Thing(),
    "block_given? iterator?": lambda r, o, a, n, b: r.now.home.block is not None, "__method__ __callee__": _method_name, "binding": lambda r, o, a, n, b: r.now,
    "local_variables": lambda r, o, a, n, b: _BINDING["local_variables"][0](r, r.now, a, n, b),
    "method": lambda r, o, a, n, b: r.method_at(o, r.name_in(a[0])), "global_variables": lambda r, o, a, n, b: Thing()}, {
    "puts print printf putc pp warn": lambda r, o, a, n, b: None, "p": _said_all, "raise fail": _raise, "loop": _loop, "catch": _catch, "throw": _throw, "proc lambda": lambda r, o, a, n, b: b, "String": _text_of,
    "Array": _to_list, "Hash": lambda r, o, a, n, b: a[0] if a and type(a[0]) is Table else Table() if a and (a[0] is None or type(a[0]) is Row and not a[0].items) else r.no_way(), "exit exit! abort": _exit,
    "require require_relative load autoload gem using eval exec system spawn fork open gets readline readlines sleep rand srand trap syscall select test caller caller_locations set_trace_func trace_var untrace_var "
    "at_exit __FILE__ __dir__ __LINE__ __ENCODING__ ` instance_eval_code": _elsewhere})
_MAIN = table({}, {"private public protected include extend": lambda r, o, a, n, b: _CLASS["include"][0](r, r.named_known("Object"), a, n, b) if a and r.held_by(a[0]) is not None else a[0] if a else None,
                   "define_method": lambda r, o, a, n, b: _define(r, r.named_known("Object"), a, n, b), "attr_accessor": lambda r, o, a, n, b: _attributes(True, True)(r, r.named_known("Object"), a, n, b),
                   "to_s inspect": lambda r, o, a, n, b: Str("main")})


# -- the functions that belong to a class or a module of the language ------------------------------------------------------------------------------------------------------------------

def _maths(do: Callable[..., float]) -> Any:
    def go(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
        if any(type(one) not in (int, float) for one in a):
            raise _Odd("TypeError", "can't convert %s into Float" % r.kind_said(next(one for one in a if type(one) not in (int, float))))
        try:
            return float(do(*a))
        except ValueError:
            raise _Odd("Math::DomainError") from None
    return go


def _of_base64(name: str) -> Any:
    def do(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
        if n is not None:
            raise _Unsure
        got = jh_rubytext.in_base64(name, r.text(a[0]))
        if got is None:
            raise _Odd("ArgumentError", "invalid base64")
        return r.from_text(got)
    return do


def _of_address(name: str) -> Any:
    def do(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
        got = jh_rubytext.in_address(name, r.text(a[0]))
        return r.from_text(got) if got is not None else r.wrong("ArgumentError")
    return do


def _of_path(name: str) -> Any:
    def do(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
        def plain(one: Any) -> Any:
            if type(one) is Row and not one.loose:
                return [plain(x) for x in one.items]
            said = one if type(one) is int else r.text(one)
            r.charge(len(said) >> 8 if type(said) is str else 0)
            return said
        got = jh_rubytext.path(name, [plain(one) for one in a])
        return r.from_text(got) if got is not None else r.wrong("TypeError")
    return do


def _from_json(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    got = jh_rubytext.read_json(r.text(a[0]))
    if got is ...:
        raise _Unsure
    names = r.sure(named_as(n, "symbolize_names"))

    def value(one: Any) -> Any:
        r.charge(1)
        if type(one) is str:
            return Str(one)
        if type(one) is list:
            return Row([value(x) for x in one])
        if type(one) is dict:
            out = Table()
            for key, x in one.items():
                r.put(out, Sym(key) if names else Str(key), value(x))
            return out
        return one
    if got is LACKS:
        raise _Odd("JSON::ParserError")
    return value(got)


def _to_json(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    def said(one: Any) -> str:
        r.charge(1)
        kind = type(one)
        if kind is Str or kind is Sym:
            text = r.name_in(one)
            r.charge(len(text) >> 8)
            return json.dumps(text, ensure_ascii=False)
        if one is None or kind is bool or kind is int:
            return "null" if one is None else "true" if one is True else "false" if one is False else str(one)
        if kind is float:
            return in_figures(one) if one == one and abs(one) != math.inf else r.no_way()
        if kind is Row and not one.loose:
            return "[" + ",".join(map(said, one.items)) + "]"
        if kind is Table and not one.loose:
            return "{" + ",".join(json.dumps(r.said(key) or "", ensure_ascii=False) + ":" + said(value) for key, value in one.items.values()) + "}"
        raise _Unsure
    return r.made_text(said(a[0] if o is None or type(o) is Known else o))


def _marshal_load(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    return r.copy_of(a[0].value, True) if type(a[0]) is Dump else Thing()


def _union(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    rows = a[0].items if len(a) == 1 and type(a[0]) is Row else a
    out = [_escaped(r.text(one)) if type(one) is Str else str(one) if type(one) is Sym else (one.source if len(rows) == 1 else r.plain_said(one)) if type(one) is Rx else r.no_way() for one in rows]
    return Rx("/" + "|".join(out) + "/") if out else Rx("/(?!)/")


def _escaped(text: str) -> str:
    return re.sub(r"[\[\]{}()|\-*.\\?+^$# \n\t\r\f\v]", lambda m: "\\" + {"\n": "n", "\t": "t", "\r": "r", "\f": "f", "\v": "v"}.get(m.group(), m.group()), text)


def _new_rx(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    if type(a[0]) is Rx:
        return a[0]
    how = a[1] if len(a) > 1 else None
    flags = "" if how is None or how is False else ("i" if how & 1 else "") + ("x" if how & 2 else "") + ("m" if how & 4 else "") if type(how) is int else "i" if how is True else r.text(how)
    return Rx("/" + r.text(a[0]) + "/" + flags)


def _new_row(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    if a and type(a[0]) is Row and b is None:
        return Row(list(a[0].items), a[0].loose)
    if a and type(a[0]) is Thing:
        return Row([], True)
    many = r.int_of(a[0]) if a else 0
    if many < 0:
        raise _Odd("ArgumentError", "negative array size")
    if many > MOST_ITEMS:
        raise _Unsure
    out = Row([])
    for i in range(many):
        out.items.append(r.give(b, i) if b is not None else a[1] if len(a) > 1 else None)
        r.charge(1)
    return out


def _new_table(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    out = Table()
    out.other, out.make = a[0] if a else None, b
    return out


def _new_error(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    made = Obj(r.open(o.name))
    made.data = (a[0] if type(a[0]) is Str else Str(r.said(a[0]))) if a and a[0] is not None else Str(o.name)
    for key, value in n.items.values() if n is not None else ():
        made.fields[str(key)] = value
    return made


def _new_flow(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    return Flow(b, "%block", []) if b is not None else r.no_way()


def _new_thread(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    return Done("Thread", r.call(b, a)) if b is not None else Thing()


def _new_bunch(r: Any, o: Any, a: Any, n: Any, b: Any) -> Any:
    out = Bunch()
    for one in [*a, n]:
        if type(one) is Table:
            for key, value in one.items.values():
                out.items[Sym(r.name_in(key))] = (Sym(r.name_in(key)), value)
            out.loose = out.loose or one.loose
        elif one is not None:
            out.loose = True
    return out


_NEW: Dict[str, Any] = {
    "String": lambda r, o, a, n, b: Str(r.said(a[0]) if a else ""), "Array": _new_row, "Hash": _new_table, "Set": lambda r, o, a, n, b: Bag({r.key_of(x): x for one in a[:1] if one is not None for x in (
        _map(r, one, [], None, b).items if b is not None else r.listed(one))}), "Range": lambda r, o, a, n, b: Reach(a[0], a[1], len(a) > 2 and r.sure(a[2])), "Regexp": _new_rx, "Exception": _new_error,
        "Struct": lambda r, o, a, n, b: r.struct("Struct", a, n, b),
    "Class": lambda r, o, a, n, b: r.new_class(a, b, False), "Module": lambda r, o, a, n, b: r.new_class([], b, True), "StringIO": lambda r, o, a, n, b: Buf(a[0] if a and type(a[0]) is Str else Str("" if not a else None)),
    "Enumerator": _new_flow, "Enumerator::Lazy": lambda r, o, a, n, b: r.no_way(), "Proc": lambda r, o, a, n, b: b, "Thread": _new_thread, "Fiber": lambda r, o, a, n, b: Fib(b), "OpenStruct": _new_bunch,
    **{name: (lambda name: lambda r, o, a, n, b: Done(name, Row([])))(name) for name in ("Mutex", "Monitor", "Queue", "Thread::Mutex", "Thread::Queue", "SizedQueue")}}
_OF: Dict[str, Dict[str, _Does]] = {
    "Math": table({**{name: _maths(getattr(math, name)) for name in "sin cos tan asin acos atan atan2 sinh cosh tanh exp log2 log10 hypot erf erfc gamma asinh acosh atanh".split()},
                   "sqrt": _maths(math.sqrt), "cbrt": _maths(lambda x: math.copysign(round(abs(x) ** (1 / 3)) if round(abs(x) ** (1 / 3)) ** 3 == abs(x) else float("nan"), x)),
                   "log": _maths(lambda x, base=None: math.log(x) if base is None else math.log(x) / math.log(base))}),
    "Marshal": table({"dump": lambda r, o, a, n, b: Dump(r.copy_of(a[0], True)), "load restore": _marshal_load}),
    "Base64": table({name: _of_base64(name) for name in "encode64 strict_encode64 urlsafe_encode64 decode64 strict_decode64 urlsafe_decode64".split()}),
    "JSON": table({"parse load parse!": _from_json, "generate dump fast_generate": _to_json, "pretty_generate": lambda r, o, a, n, b: r.no_way()}),
    "URI": table({name: _of_address(name) for name in "decode_www_form_component encode_www_form_component encode_uri_component decode_uri_component".split()}),
    "CGI": table({name: _of_address(name) for name in "escape unescape escapeHTML unescapeHTML escape_html unescape_html escapeURIComponent unescapeURIComponent".split()}),
    "File": table({**{name: _of_path(name) for name in "join basename extname dirname".split()}}),
    "Shellwords": table({"escape shellescape": lambda r, o, a, n, b: Str(re.sub(r"\n", "'\n'", re.sub(r"[^A-Za-z0-9_\-.,:+/@\n]", lambda m: "\\" + m.group(), r.text(a[0]))) or "''"),
                         "join shelljoin": lambda r, o, a, n, b: Str(" ".join(re.sub(r"[^A-Za-z0-9_\-.,:+/@]", lambda m: "\\" + m.group(), r.text(x)) or "''" for x in r.listed(a[0]))),
                         "split shellsplit shellwords": lambda r, o, a, n, b: Row([Str(one) for one in r.text(a[0]).split()]) if not re.search(r"['\"\\]", r.text(a[0])) else r.no_way()}),
    "Regexp": table({"escape quote": lambda r, o, a, n, b: Str(_escaped(r.text(a[0]))), "union": _union, "compile": _new_rx,
    "last_match": lambda r, o, a, n, b: r.now.home.match if not a or r.now.home.match is None else _group(r, r.now.home.match, a[0])}),
    "Hash": table({"[]": lambda r, o, a, n, b: _hash_of(r, a, n)}), "Array": table({}, {"[]": lambda r, o, a, n, b: Row(list(a))}), "Set": table({}, {"[]": lambda r, o, a, n, b: Bag({r.key_of(x): x for x in a})}),
    "Integer": table({"sqrt": lambda r, o, a, n, b: math.isqrt(r.int_of(a[0]))}), "Data": table({"define": lambda r, o, a, n, b: r.struct("Data", a, n, b)}), "Fiber": table({}, {"yield": _fiber_yield}),
    "Struct": table({"members": lambda r, o, a, n, b: Row([Sym(one) for one in o.members]) if type(o) is Class else r.no_way(),
    "keyword_init?": lambda r, o, a, n, b: o.named or None}, {"[]": lambda r, o, a, n, b: r.new(o, a, n, b)}),
    "Thread": table({}, {"start fork": _new_thread, "current main": lambda r, o, a, n, b: r.elsewhere("Thread.current")}), "ObjectSpace": table({}, {"each_object garbage_collect": _elsewhere}),
    "Timeout": table({}, {"timeout": lambda r, o, a, n, b: r.call(b, [a[0]])}), "Benchmark": table({}, {"measure realtime": lambda r, o, a, n, b: (r.call(b, []), Thing())[1]}),
    "Process": table({}, {"clock_gettime pid ppid": _elsewhere}), "Exception": table({}, {"exception": _new}), "Random": table({}, {"rand new new_seed bytes": _elsewhere}),
    "Enumerator": table({}, {"produce": lambda r, o, a, n, b: _produced(r, a, b)})}


def _hash_of(r: Any, a: Any, n: Any) -> Any:
    if n is not None:
        return n
    if len(a) == 1 and type(a[0]) is Table:
        return _table_of(a[0], dict(a[0].items))
    if len(a) == 1 and type(a[0]) is Row:
        return _to_h(r, a[0], [], None, None)
    if len(a) % 2:
        raise _Odd("ArgumentError", "odd number of arguments for Hash")
    return _to_h(r, Row([Row([a[i], a[i + 1]]) for i in range(0, len(a), 2)]), [], None, None)


def _produced(r: Any, a: Any, b: Any) -> Any:
    def rows() -> Iterator[Any]:
        at = a[0] if a else r.call(b, [])
        while True:
            yield at
            at = r.give(b, at)
    return Lazy(rows)


_DOES: Dict[str, Dict[str, _Does]] = {
    "Enumerable": table(_ENUMERABLE, _LAZY_ENUMERABLE), "Array": _ARRAY, "Hash": _HASH, "Range": _RANGE, "String": _STRING, "Symbol": _SYMBOL, "Numeric": _NUMERIC, "Integer": _INTEGER, "Float": _FLOAT,
    "Object": _OBJECT, "Class": _CLASS, "Struct": _STRUCT, "Data": _DATA, "Set": _SET, "Exception": _EXCEPTION, "Proc": _PROC, "Regexp": _REGEXP, "MatchData": _FOUND, "Enumerator": _FLOW, "Lazy": _LAZY,
    "StringIO": _BUFFER, "Fiber": _FIBER, "Done": _DONE, "Binding": _BINDING, "Main": _MAIN,
    "Encoding": table({"name to_s": lambda r, o, a, n, b: Str(r.text(o))}),
    "Bunch": table({"to_h": _to_h2, "respond_to?": lambda r, o, a, n, b: Sym(r.name_in(a[0])) in o.items or Thing(), "dig": _dig, "each_pair": _each_pair, "delete_field": _delete_key}, {
        "[]": lambda r, o, a, n, b: _bunch(r, o, r.name_in(a[0]), []), "[]=": lambda r, o, a, n, b: _bunch(r, o, r.name_in(a[0]) + "=", a[1:])}),
    "Giver": table({}, {"<<": lambda r, o, a, n, b: (o.do(a), o)[1], "yield call": lambda r, o, a, n, b: o.do(a), "to_proc": lambda r, o, a, n, b: Native(o.do)}),
    "Comparable": table({**{sign: (lambda sign: lambda r, o, a, n, b: reckoned(sign, r.compared(o, a[0]), 0))(sign) for sign in ("<", ">", "<=", ">=")},
                         "between?": lambda r, o, a, n, b: r.compared(o, a[0]) >= 0 and r.compared(o, a[1]) <= 0, "clamp": lambda r, o, a, n, b: _clamped(r, o, a),
                         "==": lambda r, o, a, n, b: o is a[0] or r.order(o, a[0]) == 0}),
    "NilClass": table({"to_s": lambda r, o, a, n, b: Str("", True), "to_a": lambda r, o, a, n, b: Row([]), "to_h": lambda r, o, a, n, b: Table(), "to_i": lambda r, o, a, n, b: 0, "to_f": lambda r, o, a, n, b: 0.0,
    "inspect": lambda r, o, a, n, b: Str("nil"),
                       "=~": lambda r, o, a, n, b: None}, {"&": lambda r, o, a, n, b: False, "| ^": lambda r, o, a, n, b: r.sure(a[0])}),
    "Boolean": table({"to_s inspect": lambda r, o, a, n, b: Str("true" if o else "false", True)}, {"&": lambda r, o, a, n, b: o and r.sure(a[0]), "|": lambda r, o, a, n, b: o or r.sure(a[0]),
    "^": lambda r, o, a, n, b: o != r.sure(a[0])})}


for _kind, _names in {"NilClass": "rationalize to_c to_r", "String": "to_c to_r", "Regexp": "encoding", "Object": "private_methods protected_methods", "Class": "autoload",
                     "Exception": "corrections original_message spell_checker local_variables", "Fiber": "backtrace backtrace_locations kill raise", "Binding": "source_location",
                     "Set": "compare_by_identity"}.items():
    _DOES[_kind].update({_name: (lambda r, o, a, n, b: Thing(), True) for _name in _names.split()})


def _clamped(r: Any, o: Any, a: Any) -> Any:
    low, high = (a[0].begin, a[0].end) if type(a[0]) is Reach else (a[0], a[1])
    if low is not None and high is not None and r.compared(low, high) > 0:
        raise _Odd("ArgumentError", "min argument must be less than or equal to max argument")
    return low if low is not None and r.compared(o, low) < 0 else high if high is not None and r.compared(o, high) > 0 else o


_TABLES: Dict[Any, Tuple[str, ...]] = {
    Str: ("String", "Comparable"), Sym: ("Symbol", "Comparable"), int: ("Integer", "Numeric", "Comparable"), float: ("Float", "Numeric", "Comparable"), Row: ("Array", "Enumerable"), Table: ("Hash", "Enumerable"),
    Reach: ("Range", "Enumerable"), Bag: ("Set", "Enumerable"), Flow: ("Enumerator", "Enumerable"), Lazy: ("Lazy", "Enumerable"), Buf: ("StringIO", "Enumerable"), Fn: ("Proc",), SymProc: ("Proc",), Native: ("Proc",),
    Chain: ("Proc",), Native: ("Proc",), Meth: ("Proc",), Rx: ("Regexp",), Match: ("MatchData",), Bunch: ("Bunch",), Fib: ("Fiber",), Done: ("Done",), Giver: ("Giver",), Frame: ("Binding",), type(None): ("NilClass",), bool: ("Boolean",)}
_ALL_NAMES = frozenset(name for one in (*_DOES.values(), _KERNEL) for name in one)

# how many arguments the methods of the language take (tried out with Ruby itself), and where a class has it otherwise
_USUAL = {
    "0": "! +@ -@ __id__ abs alive? allocate ancestors arity ascii_only? b backtrace backtrace_locations begin bit_length bsearch bytes bytesize captures casefold? cause chars chop chop! chr "
         "chunk chunk_while class clear clone close close_read close_write codepoints collect collect! collect_concat compact compact! compare_by_identity deconstruct dedup default_proc "
         "delete_if detailed_message drop_while dump dup each each_byte each_char each_codepoint each_grapheme_cluster each_index each_key each_pair each_value eager empty? encoding end "
         "entries eof eof? even? exclude_end? filter filter! filter_map find_all finite? flat_map flush force freeze frozen? fsync full_message getc grapheme_clusters group_by hash hex "
         "id2name included_modules infinite? inspect instance_variables integer? intern invert itself keep_if keys lambda? lazy length lstrip lstrip! magnitude map map! members message "
         "minmax minmax_by name named_captures names nan? negative? new next next! next_float nil? nonzero? object_id oct odd? options ord parameters partition peek pos positive? post_match "
         "pre_match pred prev_float readchar real real? reject reject! reverse reverse! rewind rstrip rstrip! ruby2_keywords select select! shuffle shuffle! singleton_class size slice_when "
         "sort sort! sort_by sort_by! source source_location string strip strip! succ succ! superclass take_while tap tell then times to_a to_ary to_c to_f to_h to_hash to_i to_int to_proc "
         "to_r to_s to_str to_sym transform_values transform_values! transpose undump uniq uniq! valid_encoding? values with yield_self zero? ~",
    "0+": "difference each_with_index intersection prepend reverse_each union",
    "0..1": "all? any? ceil chomp chomp! class_variables constants count curry cycle default detect digits display exception find find_index first flatten flatten! floor instance_methods join "
            "last lines max max_by methods min min_by none? one? pop public_instance_methods public_methods rationalize rotate rotate! round sample scrub scrub! shift singleton_methods sum "
            "tally transform_keys transform_keys! truncate unicode_normalize unicode_normalize! unicode_normalized? with_index",
    "0..2": "encode encode! read readline readlines split step",
    "1": "!= % & * ** + - / < << <= <=> == === =~ > >= >> ^ add add? allbits? anybits? assoc at casecmp casecmp? ceildiv class_variable_defined? class_variable_get coerce combination "
         "const_missing cover? crypt deconstruct_keys default= delete delete_at delete_prefix delete_prefix! delete_suffix delete_suffix! disjoint? div divmod downto drop each_cons "
         "each_slice each_with_object eql? equal? fdiv force_encoding gcd getbyte grep grep_v has_key? has_value? include? initialize_copy instance_method instance_of? "
         "instance_variable_defined? instance_variable_get intersect? is_a? key key? kind_of? lcm member? method modulo nobits? offset pack pos= public_instance_method public_method quo "
         "rassoc remainder remove_const remove_instance_variable repeated_combination repeated_permutation replace rpartition scan set_backtrace set_temporary_name singleton_method subset? "
         "superset? sync= syswrite take unpack unpack1 value? with_object |",
    "1+": "delete! dig extend include match",
    "1..2": "[] byteslice center clamp const_defined? const_get define_method define_singleton_method fetch gsub gsub! index inject ljust match? method_defined? pow public_method_defined? "
            "reduce respond_to? rindex rjust seek slice slice! upto",
    "1..3": "class_eval fill instance_eval module_eval",
    "2": "alias_method between? class_variable_set const_set insert instance_variable_set setbyte store sub sub! tr tr! tr_s tr_s!",
    "2..3": "[]="}
_OTHERWISE = {
    "Array": {"0": "reverse_each", "0..1": "index rindex", "1+": "insert"},
    "Class": {"1+": "prepend ruby2_keywords"},
    "Enumerator": {"0": "each_with_index", "0+": "each"},
    "Exception": {"0": "key name receiver result reason tag value"},
    "Float": {"0+": "define_singleton_method"},
    "Hash": {"0": "shift", "0+": "slice", "1": "[]", "2": "[]="},
    "Integer": {"0+": "define_singleton_method", "0..1": "chr inspect to_s", "1": "upto"},
    "Lazy": {"0": "each_with_index", "0+": "each"},
    "MatchData": {"1": "begin end"},
    "Proc": {"0+": "=== []"},
    "Range": {"0": "reverse_each", "0..1": "step"},
    "Regexp": {"1..2": "match"},
    "Set": {"1": "difference intersection union"},
    "String": {"0..1": "to_i", "1": "partition", "1+": "count delete"},
    "StringIO": {"0": "getbyte", "0+": "each", "0..2": "entries to_a to_h", "1": "truncate"},
    "Struct": {"1": "[]", "2": "[]="},
    "Symbol": {"0+": "define_singleton_method"}}
# these take things with a name; what has no such thing gets them as a table of its own behind the others
_KEYWORDS = frozenset(("round", "lines", "each_line", "encode", "encode!", "step", "sample", "shuffle", "shuffle!", "clone", "unpack", "unpack1", "pack", "full_message", "detailed_message", "with", "readline",
                       "readlines", "gets", "define_method", "define_singleton_method", "undump", "ceil", "floor", "max", "min"))


def _numbers() -> Tuple[Dict[str, Tuple[int, int]], Dict[Tuple[str, str], Tuple[int, int]]]:
    """How many arguments a method takes at least and at most"""
    def read(said: str) -> Tuple[int, int]:
        least, dots, most = said.partition("..")
        return (int(said[:-1]), 99) if said[-1] == "+" else (int(least), int(most) if dots else int(least))
    usual = {name: read(said) for said, names in _USUAL.items() for name in names.split()}
    return usual, {(kind, name): read(said) for kind, one in _OTHERWISE.items() for said, names in one.items() for name in names.split()}


_TAKES, _TAKES_THERE = _numbers()
_TAKES_WITH_BLOCK = {"sub": (1, 2), "sub!": (1, 2), "class_eval": (0, 0), "instance_eval": (0, 0), "module_eval": (0, 0), "fill": (0, 2), "inject": (0, 2), "reduce": (0, 2), "each_entry": (0, 0),
                     "each_with_index": (0, 0), "reverse_each": (0, 0)}
_SAYS_ITSELF = frozenset(("itself", "freeze", "dup", "clone", "to_s", "to_str", "to_a", "to_ary", "to_h", "to_hash", "to_sym", "to_proc", "to_enum", "force", "presence", "html_safe", "strip", "chomp"))
_MAY_BE_NIL = frozenset(("index", "rindex", "byteindex", "byteslice", "getbyte", "slice", "[]", "casecmp", "casecmp?", "unpack1", "=~", "match"))
_WANTED_OF = {"IO": ("popen", "read", "readlines", "write", "foreach"), "Marshal": ("load",), "Kernel": ("eval", "system", "exec", "spawn", "open"), "Open3": ("capture2", "capture2e", "capture3", "popen3")}
_OWN_BASES = frozenset(("String", "Array", "Hash", "Set", "Struct", "Data", "Exception", "Module", "Numeric", *_ERRORS))
_WITH_ARGS = frozenset(("inject", "reduce", "sum", "count", "find_index", "index", "rindex", "first", "take", "drop", "min", "max", "each_entry", "gsub", "sub", "scan", "split", "zip", "fill", "uniq", "none?", "any?", "all?",
                        "one?", "delete", "fetch", "grep", "grep_v", "transform_keys", "transform_keys!", "to_h", "product", "combination_"))
# what waits for a block, and gives an enumerator when there is none
_FLOWING = frozenset(("each each_entry map collect flat_map collect_concat select filter find_all reject filter_map partition group_by find detect find_index each_with_index each_with_object each_slice each_cons min_by max_by minmax_by "
                      "rfind sort_by take_while drop_while chunk_while slice_when reverse_each cycle each_index map! collect! select! filter! reject! keep_if delete_if sort_by! each_pair each_key each_value transform_values "
                      "transform_keys transform_values! transform_keys! each_char each_byte each_line each_grapheme_cluster each_codepoint times upto downto step chunk combination permutation repeated_combination "
                      "repeated_permutation").split())
_FLOWING_ALONE = frozenset(("each_char", "each_byte", "each_line", "each_grapheme_cluster", "each_codepoint", "times", "upto", "downto", "step"))
_CHANGING = frozenset(("[]= [cut]= push append << unshift prepend insert concat replace delete delete_at delete_if keep_if fill clear pop shift slice! select! filter! reject! map! collect! sort! sort_by! uniq! compact! flatten! "
                       "reverse! rotate! shuffle! store update merge! transform_values! transform_keys! add add? merge subtract setbyte force_encoding sub! gsub! tr! tr_s! delete! squeeze! succ! next! chop! chomp! upcase! "
                       "downcase! capitalize! swapcase! strip! lstrip! rstrip! delete_prefix! delete_suffix! encode! unicode_normalize! scrub!").split())
