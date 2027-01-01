"""What a file does with the values it holds itself. The sweep (jh_values) follows every value to each place it can reach, but not in which
order things happen. Here the parts of a file of which everything is known are worked out one step after the other, as the language does
it: loops with a counter, lists filled by place, swaps, stacks, tables copied name by name.

Nothing of the file is run. The tree of the parser is gone through with own functions on texts, numbers, lists and tables; there is no way
from here to a file, a process or the network. The steps, the length of texts and lists and the depth of calls are bounded. What comes from
elsewhere is a Thing, of which nothing is known but what the file itself puts into it. Where a Thing decides which way to go, the file is
worked out again with other decisions; each value that one of these runs gives an expression is one it can have."""
import decimal
import json
import math
import re
from collections import deque
from functools import cmp_to_key
from typing import Any, Callable, Dict, Iterable, Iterator, List as Rows, Optional, Set, Tuple

import jh_jsparse
import jh_jstext
import jh_patterns
from jh_jstext import BLANK
from jh_texts import halves, joined

MOST_STEPS = 60_000                                                 # of one run
MOST_IN_ALL = 150_000                                               # of all runs of a file
MOST_RUNS = 9
FEW_STEPS = 16_000                                                  # a file that takes no more than this is worked out with every pattern of decisions
MOST_TEXT = 100_000
MOST_ITEMS = 20_000
MANY_ITEMS = 128                    # a list or a table with more than that is paid for when it is new, by its size
MOST_ASKED = 300                                                    # rounds of a loop in which something unknown decided
MOST_VALUES = 32                                                    # the first and the last ones that are kept of an expression


class Stop(Exception):
    """The steps are used up"""


class Thrown(Exception):
    """throw value"""

    def __init__(self, value: Any) -> None:
        self.value = value


class Thing:
    """Something from elsewhere"""
    __slots__ = ("fields", "truth")

    def __init__(self) -> None:
        self.fields: Optional[Dict[Any, Any]] = None
        self.truth: Optional[bool] = None


class _Nothing:
    def __repr__(self) -> str:
        return "undefined"

    def __bool__(self) -> bool:
        return False


UNDEF, HOLE, LACKS = _Nothing(), _Nothing(), _Nothing()               # undefined, a place in a list that nobody filled, and: there is no such name
_BY_NAME = _Nothing()                                               # under this, `arguments` keeps whose names it goes with


class List:
    __slots__ = ("items", "fields", "proto")

    def __init__(self, items: Rows[Any]) -> None:
        self.items = items
        self.fields: Optional[Dict[Any, Any]] = None
        self.proto: Any = None


class Typed(List):
    """Uint8Array, Buffer: numbers of so many bits"""
    __slots__ = ("bits", "signed", "name")

    def __init__(self, items: Rows[Any], bits: int = 8, signed: bool = False, name: str = "Uint8Array") -> None:
        super().__init__(items)
        self.bits, self.signed, self.name = bits, signed, name

    def held(self, value: Any) -> Any:
        if isinstance(value, (Thing, float)) and not (isinstance(value, float) and math.isfinite(value)):
            return value if isinstance(value, Thing) else 0
        if self.name == "Uint8ClampedArray":
            return min(255, max(0, round(value)))
        got = int(value) & (1 << self.bits) - 1
        return got - (1 << self.bits) if self.signed and got >> self.bits - 1 else got


class Kept(Dict[Any, Tuple[Any, Any]]):
    """What a Map or a Set holds, in the order in which it came in. Who goes through it sees also what comes in and goes out on the way"""

    def __init__(self) -> None:
        super().__init__()
        self.log: Rows[Any] = []
        self.place: Dict[Any, int] = {}

    def put(self, under: Any, key: Any, value: Any) -> None:
        if under not in self:
            self.place[under] = len(self.log)
            self.log.append(under)
        self[under] = (key, value)

    def take(self, under: Any) -> bool:
        return self.pop(under, None) is not None and self.place.pop(under) >= 0

    def clear(self) -> None:
        super().clear()
        self.place.clear()

    def through(self) -> Iterator[Tuple[Any, Any]]:
        i = 0
        while i < len(self.log):
            if self.place.get(self.log[i]) == i:
                yield self[self.log[i]]
            i += 1


class Obj:
    __slots__ = ("fields", "proto", "kind", "data", "hidden", "loose")

    def __init__(self, fields: Optional[Dict[Any, Any]] = None, proto: Any = None, kind: str = "object", data: Any = None) -> None:
        self.fields: Dict[Any, Any] = {} if fields is None else fields
        self.proto, self.kind, self.data = proto, kind, data
        self.hidden: Optional[Set[Any]] = None                      # names that a loop over it does not show
        self.loose = False                                          # is there more in it than this file says?


def _held_by(data: Any) -> int:
    """How many things a Map, a Set or a row of bytes holds"""
    return len(data) if type(data) is Kept else len(data[0].items) if type(data) is tuple and data and type(data[0]) is Typed else 0


class Pair:
    """A getter and a setter"""
    __slots__ = ("get", "set")

    def __init__(self, get: Any = None, set: Any = None) -> None:   # noqa: A002
        self.get, self.set = get, set


class Fn:
    """A function of the file"""
    __slots__ = ("node", "frame", "this", "home", "fields", "kind", "parent", "members", "shape", "last", "name", "hidden", "all")

    def __init__(self, node: Any, frame: "Frame", kind: str = "function", name: str = "") -> None:
        self.node, self.frame, self.kind, self.name = node, frame, kind, name
        self.home: Any = None                                       # the object of which it is a method
        self.fields: Dict[Any, Any] = {}
        self.parent: Any = None                                     # class ... extends parent
        self.members: Rows[Any] = []                                # the fields of each object of a class
        self.shape: Any = None                                      # prototype
        self.last: Any = None                                       # the last object of this class
        self.hidden: Optional[Set[Any]] = None
        self.all = node                                             # (of a class, node becomes its constructor)


class Known:
    """A function or a table that the language, or a module of it, has under this name"""
    __slots__ = ("name",)

    def __init__(self, name: str) -> None:
        self.name = name


class Method:
    """What [].join is while nobody calls it"""
    __slots__ = ("of", "name")

    def __init__(self, of: str, name: str) -> None:
        self.of, self.name = of, name


class Bound:
    __slots__ = ("target", "this", "args", "fields")

    def __init__(self, target: Any, this: Any, args: Rows[Any]) -> None:
        self.target, self.this, self.args = target, this, args
        self.fields: Dict[Any, Any] = {}


class Native:
    """A function that is made here, such as the one that settles a promise"""
    __slots__ = ("do",)

    def __init__(self, do: Callable[[Any, Rows[Any]], Any]) -> None:
        self.do = do


class Rx:
    __slots__ = ("raw", "last")

    def __init__(self, raw: str) -> None:
        self.raw = raw
        self.last: Any = 0


class Sym:
    __slots__ = ("name",)

    def __init__(self, name: str) -> None:
        self.name = name


def _private(name: str, declared_at: int) -> str:
    """The key of a #name of the class that stands there: another than that of `name`, and no text that a program would write"""
    return "\0#%s %d" % (name.lstrip("#"), declared_at)


def _known_as(key: Any, how: str = "") -> str:
    """The name of a function that stands under this key: "get a", "[Symbol.iterator]" """
    name = str(key) if type(key) in (str, int) else ""
    if name[:2] == "\0#":
        name = name[1:].partition(" ")[0]
    if type(key) is Sym:
        name = key.name[7:-1] if key.name[:7] == "Symbol(" else key.name
        name = "[" + name + "]" if name else ""
    return how + " " + name if how in ("get", "set") else name


class Promise:
    __slots__ = ("done", "failed", "value", "waiting")

    def __init__(self) -> None:
        self.done = self.failed = False
        self.value: Any = UNDEF
        self.waiting: Rows[Tuple[Any, Any, "Promise"]] = []


class Frame:
    """The names of one call of a function, or of one round of a loop"""
    __slots__ = ("node", "names", "up", "this", "args", "function", "yields", "target")

    def __init__(self, node: Any, up: Optional["Frame"]) -> None:
        self.node, self.up = node, up
        self.names: Dict[Any, Any] = {}
        self.this: Any = up.this if up is not None else UNDEF
        self.args: Any = up.args if up is not None else None
        self.function: Any = up.function if up is not None else None
        self.yields: Any = up.yields if up is not None else None
        self.target: Any = up.target if up is not None else UNDEF


class Values:
    """The first and the last values of an expression, and each of them that somebody looks for"""
    __slots__ = ("first", "last", "kept")

    def __init__(self) -> None:
        self.first: Dict[Any, None] = {}
        self.last: "deque[Any]" = deque(maxlen=MOST_VALUES)
        self.kept: Dict[Any, None] = {}


class Run:
    """What all languages share: the steps, the decisions, and what is told of each expression."""

    def __init__(self, tree: Any, names: Iterable[str] = ()) -> None:
        self.tree = tree
        self.looked_for = frozenset(names)                          # (names of functions that a rule asks for)
        self.texts: Dict[Any, Values] = {}                          # an expression: the texts it stood for
        self.paths: Dict[Any, Dict[str, None]] = {}                 # and the functions of the language
        self.how: Dict[str, Callable[[Any, Any], Any]] = {}
        self.whole = True
        self.faulty = False                                         # something went wrong in here: what it was part of is not known
        self.left = self.floor = self.asked = self.used = 0
        self.pattern = 0
        self.hands_in: Optional[bool] = None
        self.paid: Dict[int, Any] = {}                              # the large lists and tables that were seen last

    def is_handed_in(self, method: str) -> bool:
        """it.next(x), or it.next without a call: does this file give a generator something for its yield? What it gives is not followed"""
        if self.hands_in is None:
            nodes = list(jh_jsparse.walk(self.tree))
            empty = {one.callee for one in nodes if one.kind == "CallExpression" and not one.arguments}
            self.hands_in = any(one.kind == "MemberExpression" and one not in empty and method == getattr(one.property, "name", getattr(one.property, "value", None))
                                for one in nodes)
        return self.hands_in

    # -- the runs -----------------------------------------------------------------------------------------------------------

    def work_out(self) -> None:
        """Each run decides otherwise where something unknown decides: always yes, always no, and then so that the first three questions
        get every answer there is, and any two of the first seven each pair of answers"""
        for turn in range(MOST_RUNS):
            most = min(MOST_STEPS, MOST_IN_ALL - self.used)
            if most <= 0 or turn > 1 and self.used > FEW_STEPS:
                break
            self.left, self.floor, self.asked, self.pattern, self.unneeded = most, 0, 0, turn, False
            self.paid.clear()
            try:
                self.begin()
                self.go()
            except Stop:
                self.whole = False
            except RecursionError:
                self.whole = False
            except Exception:
                self.faulty = True
            self.used += most - max(0, self.left)
            if not self.asked and not self.unneeded:
                break

    unneeded = False                                                # catch (e) { ... }, and nothing went wrong: the next run looks into it

    def begin(self) -> None:
        """Everything as it is before the first statement"""

    def go(self) -> None:
        raise NotImplementedError

    def decide(self) -> bool:
        """Something unknown is asked: yes or no?"""
        i, turn = self.asked, self.pattern
        self.asked += 1
        if turn < 2:
            return turn == 0
        return not bin((turn - 1) & (1, 2, 4, 3, 5, 6, 7)[i % 7]).count("1") & 1

    def choose(self, thing: Any) -> bool:
        """The same thing is asked again: the same answer"""
        if thing.truth is None:
            thing.truth = self.decide()
        return bool(thing.truth)

    def charge(self, steps: int) -> None:
        self.left -= steps
        if self.left < self.floor:
            raise Stop

    def pay(self, value: Any, many: int) -> None:
        """An expression gave a list or a table of many items. When it is a new one it costs steps: each of ten thousand copies takes a place of its own.
        One that was there before costs nothing, however often it is looked at"""
        if self.paid.pop(id(value), None) is None:
            self.charge(many >> 4)
            if len(self.paid) > 31:
                del self.paid[next(iter(self.paid))]
        self.paid[id(value)] = value

    def share(self, part: float, least: int, do: Callable[[], Any]) -> Any:
        """At most a part of the steps that are left for this"""
        floor, self.floor = self.floor, max(self.floor, self.left - max(least, int(self.left / part)))
        try:
            return do()
        except (Stop, RecursionError):
            self.whole = False
            if self.left < floor:
                raise Stop from None
        finally:
            self.floor = floor
        return Thing()

    def one_of_many(self, do: Callable[[], Any]) -> Any:
        """A statement of the file: whatever it takes, what stands behind it is gone through as well"""
        return self.share(4 / 3, 500, do)

    def go_on(self) -> None:
        """More items than are followed, in one statement: the next one is gone through all the same, where there are steps for it"""
        if self.left < self.floor:
            raise Stop
        self.whole = False

    # -- what is told -------------------------------------------------------------------------------------------------------

    def ev(self, node: Any, f: Frame) -> Any:
        self.left -= 1
        if self.left < self.floor:
            raise Stop
        kind = node.kind
        do = self.how.get(kind)
        if do is None:
            do = self.how[kind] = getattr(self, "e_" + kind, self.other)
        value = do(node, f)
        of = type(value)
        if of is str:
            self.note(node, value)
        elif of is Known:
            self.paths.setdefault(node, {})[value.name] = None
        elif of is List or of is Obj or of is Typed:
            many = len(value.items) if of is not Obj else len(value.fields) if value.data is None else len(value.fields) + _held_by(value.data)
            if many > MANY_ITEMS:
                self.pay(value, many)
        return value

    def note(self, node: Any, value: str) -> None:
        told = self.texts.get(node)
        if told is None:
            told = self.texts[node] = Values()
        if value in told.first or value in told.kept:
            return
        if len(told.first) < MOST_VALUES:
            told.first[value] = None
        else:
            told.last.append(value)
            if value in self.looked_for:
                told.kept[value] = None

    def told(self, node: Any) -> Rows[str]:
        """The texts that this expression stood for"""
        values = self.texts.get(node)
        return [] if values is None else [*values.first, *values.kept, *(one for one in values.last if one not in values.kept)]

    def other(self, node: Any, f: Frame) -> Any:
        """What is not known here: its parts are worked out all the same"""
        for one in jh_jsparse.children(node):
            self.ev(one, f)
        return Thing()

    def put_side_by_side(self, parts: Iterable[Any]) -> Optional[str]:
        """The text that all these are together. None: one of them is not known, or there is more of it than is followed. Every one is worked out in any case.
        (A row of ten thousand long ones is never put together, not even to see how long it is)"""
        out: Optional[Rows[str]] = []
        size = 0
        for one in parts:
            size += len(one) if type(one) is str else MOST_TEXT + 1
            if size > MOST_TEXT:
                out = None
            elif out is not None:
                out.append(one)
        return None if out is None else "".join(out)

    def put_in_a_row(self, between: str, parts: Rows[str]) -> Any:
        """between.join(parts), which is paid for before it is made: twenty thousand times the same long text is no more than twenty thousand names"""
        self.charge(sum(map(len, parts)) + len(between) * len(parts) >> 8)
        return self.long(between.join(parts))

    def long(self, text: str) -> Any:
        """A text that was made"""
        if len(text) > MOST_TEXT:
            return Thing()
        self.left -= len(text) >> 8
        return text


# ---------------------------------------------------------------------------------------------------------------------------
# JavaScript and TypeScript
# ---------------------------------------------------------------------------------------------------------------------------

_WRAPPERS = frozenset(("ParenthesizedExpression", "NonNullExpression", "AsExpression", "TypeAssertion", "SatisfiesExpression", "InstantiationExpression"))
_FUNCTIONS = frozenset(("FunctionDeclaration", "FunctionExpression", "ArrowFunctionExpression"))
_LOOPS = frozenset(("ForStatement", "ForOfStatement", "ForInStatement", "WhileStatement", "DoWhileStatement"))
_WHOLE = "%whole"
_WHOLE_NAMES = frozenset(("window", "globalThis", "global", "self", "top", "parent", "frames"))
_SPACES = frozenset((_WHOLE, "Math", "JSON", "Reflect", "Atomics", "Intl", "console", "process", "document", "navigator", "location", "module", "performance", "crypto",
                     "child_process", "path", "util", "buffer", "vm", "Array.prototype", "String.prototype", "Object.prototype", "Function.prototype", "Number.prototype"))
_TYPED = {"Uint8Array": (8, False), "Uint8ClampedArray": (8, False), "Int8Array": (8, True), "Uint16Array": (16, False), "Int16Array": (16, True), "Uint32Array": (32, False),
          "Int32Array": (32, True)}
_ERRORS = frozenset(("Error", "TypeError", "RangeError", "SyntaxError", "ReferenceError", "EvalError", "URIError", "AggregateError"))
_BUILT_IN = frozenset(("ArrayBuffer", "SharedArrayBuffer", "DataView", "String", "Array", "Object", "Number", "Boolean", "BigInt", "Symbol", "RegExp", "Map", "Set", "WeakMap", "WeakSet", "Function", "Promise", "Date", "Proxy",
                       "parseInt", "parseFloat", "isNaN", "isFinite", "atob", "btoa", "escape", "unescape", "encodeURIComponent", "encodeURI", "decodeURIComponent",
                       "decodeURI", "Buffer", "TextDecoder", "TextEncoder", "eval", "structuredClone", "setTimeout", "setInterval", "setImmediate", "queueMicrotask",
                       "clearTimeout", "clearInterval", "requestAnimationFrame", "require", *_TYPED, *_ERRORS)) | (_SPACES - {_WHOLE, "child_process", "path", "util", "buffer", "vm"})
_PLAIN = frozenset(("Math", "JSON", "Reflect", "Atomics", "Intl", "console", "child_process", "path", "util", "buffer", "vm"))      # objects like any other
_MADE_BY = {"map": "Map", "set": "Set", "decoder": "TextDecoder", "encoder": "TextEncoder", "bytes": "ArrayBuffer", "dataview": "DataView"}
_BY_TEXT = frozenset(("atob", "btoa", "escape", "unescape", "encodeURIComponent", "encodeURI", "decodeURIComponent", "decodeURI", "parseInt"))
_ITERATOR = Sym("Symbol.iterator")
_SYMBOLS = {"iterator": _ITERATOR, **{name: Sym("Symbol." + name) for name in ("asyncIterator", "toPrimitive", "toStringTag", "hasInstance", "species", "match", "matchAll",
                                                                                      "replace", "search", "split", "unscopables", "isConcatSpreadable", "dispose", "asyncDispose")}}
_TEXT_METHODS = frozenset(("replace", "replaceAll", "split", "concat", "slice", "substring", "substr", "charAt", "at", "toLowerCase", "toUpperCase", "toString", "valueOf",
                           "trim", "trimStart", "trimEnd", "trimLeft", "trimRight", "repeat", "padStart", "padEnd", "normalize", "charCodeAt", "codePointAt",
                           "toLocaleLowerCase", "toLocaleUpperCase", "match", "matchAll", "indexOf", "lastIndexOf", "search", "includes", "startsWith", "endsWith",
                           "localeCompare", "isWellFormed", "toWellFormed", "big", "bold", "link", "anchor", "blink", "fixed", "fontcolor", "fontsize", "italics", "small", "strike", "sub", "sup"))
_IN_TAGS = {"big": "big", "bold": "b", "link": "a href", "anchor": "a name", "blink": "blink", "fixed": "tt", "fontcolor": "font color", "fontsize": "font size", "italics": "i", "small": "small",
            "strike": "strike", "sub": "sub", "sup": "sup"}
_NUMBER_METHODS = frozenset(("toString", "toFixed", "valueOf", "toLocaleString", "toPrecision"))
_FUNCTION_METHODS = frozenset(("call", "apply", "bind", "toString"))
_OBJECT_METHODS = frozenset(("hasOwnProperty", "toString", "valueOf", "propertyIsEnumerable", "isPrototypeOf", "toLocaleString", "__defineGetter__", "__defineSetter__", "__lookupGetter__", "__lookupSetter__"))
# what the things of the language have besides, and is not followed here: nobody knows then what comes out, but there is something (@@: a symbol)
_HAS = {kind: frozenset(names.split()) for kind, names in {
    "Array": "@@unscopables", "String": "@@iterator", "Number": "toExponential", "Symbol": "@@toStringTag @@toPrimitive", "Function": "arguments caller @@hasInstance", "Promise": "@@toStringTag",
    "RegExp": "compile @@match @@matchAll @@replace @@search @@split", "BigInt": "@@toStringTag", "table": "@@toStringTag getOrInsertComputed", "iterator": "@@toStringTag @@dispose",
    "typed": "@@toStringTag setFromHex setFromBase64",
    "Buffer": "swap16 swap32 swap64 inspect asciiWrite base64Write base64urlWrite latin1Write hexWrite ucs2Write utf8Write readFloatLE readFloatBE readDoubleLE readDoubleBE writeFloatLE writeFloatBE "
              "writeDoubleLE writeDoubleBE", "decoder": "@@toStringTag", "encoder": "@@toStringTag", "error": "stack cause",
    "bytes": "maxByteLength resizable resize transfer transferToFixedLength detached @@toStringTag", "dataview": "getFloat32 setFloat32 getFloat64 setFloat64 getFloat16 setFloat16 @@toStringTag"}.items()}
_IN_BYTES_RE = re.compile(r"(read|write|get|set)(Big)?(U?)[Ii]nt(8|16|32|64)?(BE|LE)?")
_FLAGS = {"global": "g", "ignoreCase": "i", "multiline": "m", "dotAll": "s", "unicode": "u", "unicodeSets": "v", "sticky": "y", "hasIndices": "d"}
_MATHS = {"PI": math.pi, "E": math.e, "LN2": math.log(2), "LN10": math.log(10), "SQRT2": math.sqrt(2), "SQRT1_2": math.sqrt(0.5), "LOG2E": math.log2(math.e), "LOG10E": math.log10(math.e)}
_MATH = frozenset(("abs acos acosh asin asinh atan atan2 atanh cbrt ceil clz32 cos cosh exp expm1 floor fround hypot imul log log10 log1p log2 max min pow random round sign sin "
                   "sinh sqrt tan tanh trunc").split())
_NUMBERS = {"MAX_SAFE_INTEGER": (1 << 53) - 1, "MIN_SAFE_INTEGER": 1 - (1 << 53), "POSITIVE_INFINITY": math.inf, "NEGATIVE_INFINITY": -math.inf, "NaN": math.nan,
            "EPSILON": 2.0 ** -52, "MAX_VALUE": 1.7976931348623157e308, "MIN_VALUE": 5e-324}
_LENGTHS = {name: many for many, names in enumerate((
    "Function.prototype Array.of Map Set Symbol WeakMap WeakSet",
    "Array Array.from Array.isArray BigInt Boolean Error EvalError Function Number Number.isInteger Number.isNaN Object Object.entries Object.freeze Object.fromEntries "
    "Object.getOwnPropertyNames Object.getPrototypeOf Object.keys Object.seal Object.values Promise Promise.all Promise.any Promise.race Promise.reject Promise.resolve RangeError "
    "ReferenceError Reflect.getPrototypeOf Reflect.ownKeys String String.fromCharCode String.fromCodePoint String.raw Symbol.for SyntaxError TypeError URIError atob btoa decodeURI "
    "decodeURIComponent encodeURI encodeURIComponent escape eval isFinite isNaN parseFloat unescape",
    "AggregateError JSON.parse Object.assign Object.create Object.defineProperties Object.getOwnPropertyDescriptor Object.is Object.setPrototypeOf Proxy Reflect.construct "
    "Reflect.deleteProperty Reflect.get Reflect.has Reflect.setPrototypeOf RegExp parseInt",
    "JSON.stringify Object.defineProperty Reflect.apply Reflect.defineProperty Reflect.set " + " ".join(_TYPED), "", "", "", "Date")) for name in names.split()}
_SAID = {"Array": "", "String": "", "Number": "0", "Boolean": "false", "RegExp": "/(?:)/", "Function": "function () { [native code] }"}        # String(Array.prototype)
_DECIMAL_RE = re.compile(r"[+-]?(?:[0-9]+\.?[0-9]*|\.[0-9]+)(?:[eE][+-]?[0-9]+)?")
_BASED_RE = re.compile(r"0(?:[xX][0-9a-fA-F]+|[bB][01]+|[oO][0-7]+)")
_INDEX_RE = re.compile(r"0|[1-9][0-9]{0,8}|[1-3][0-9]{9}")
_BREAK, _NEXT = ("break", None), ("continue", None)
MOST_BITS = 8192                        # of a whole number such as 101n


def num(x: Any) -> Any:
    """A number as JavaScript holds it: a whole one as int, as long as it is exact"""
    if type(x) is int:
        return x if -9007199254740992 <= x <= 9007199254740992 else float(x) if abs(x) < 1 << 1023 else math.inf if x > 0 else -math.inf
    if -9007199254740992 <= x <= 9007199254740992 and x == int(x) and (x or math.copysign(1, x) > 0):
        return int(x)
    return x


class Big(int):
    """101n: a whole number of any size, which JavaScript does not mix with others"""
    __slots__ = ()


def big(value: int) -> Any:
    return Big(value) if value.bit_length() <= MOST_BITS else Thing()


def signed(x: Any, minus: bool) -> Any:
    """Nothing has a sign in JavaScript: 0 * -1 is -0, and 1 / -0 is -Infinity"""
    return x if x else -0.0 if minus else 0


def below(x: Any) -> bool:
    return math.copysign(1, x) < 0


def in_places(number: float, many: int) -> str:
    """(2.5).toFixed(0): half of one goes up, away from zero, and the number is taken as exactly as it is held"""
    with decimal.localcontext() as exact:
        exact.prec = 400
        said = decimal.Decimal(abs(number)).quantize(decimal.Decimal(1).scaleb(-many), decimal.ROUND_HALF_UP)
    return "-" * (number < 0) + format(said, "f")


def in_figures(x: Any) -> str:
    """String(number)"""
    if type(x) is int:
        return str(x)
    if x != x:
        return "NaN"
    if x in (math.inf, -math.inf):
        return "Infinity" if x > 0 else "-Infinity"
    if not x:
        return "0"
    said, _, power = repr(abs(x)).partition("e")
    front, _, behind = said.partition(".")
    behind = "" if behind == "0" else behind
    digits = (front + behind).lstrip("0")
    n = len(front) + int(power or 0) if front.strip("0") else int(power or 0) - (len(behind) - len(behind.lstrip("0")))
    digits = digits.rstrip("0")
    k = len(digits)
    if k <= n <= 21:
        text = digits + "0" * (n - k)
    elif 0 < n <= 21:
        text = digits[:n] + "." + digits[n:]
    elif -6 < n <= 0:
        text = "0." + "0" * -n + digits
    else:
        text = digits[0] + ("." + digits[1:] if k > 1 else "") + "e" + ("+" if n > 0 else "-") + str(abs(n - 1))
    return "-" + text if x < 0 else text


def to_int32(x: Any) -> int:
    if type(x) is not int:
        x = int(x) if math.isfinite(x) else 0
    x &= 0xffffffff
    return x - 0x100000000 if x >= 0x80000000 else x


def in_a_row(items: Rows[Any], order: Callable[[Any, Any], int]) -> None:
    """How fewer than 64 items are sorted: the row in which they stand rightly at the begin, then each further one at its place. (In which order
    they are compared matters only where the answers contradict each other: a function that gives no number)"""
    n = len(items)
    if n < 2:
        return
    at, down = 2, order(items[1], items[0]) < 0
    while at < n and (order(items[at], items[at - 1]) < 0) is down:
        at += 1
    if down:
        items[:at] = items[:at][::-1]
    while at < n:
        one, low, high = items[at], 0, at
        while low < high:
            middle = (low + high) // 2
            if order(one, items[middle]) < 0:
                high = middle
            else:
                low = middle + 1
        items.insert(low, items.pop(at))
        at += 1


def is_index(key: Any) -> bool:
    return type(key) is str and _INDEX_RE.fullmatch(key) is not None


def is_function(value: Any) -> bool:
    return type(value) in (Fn, Method, Bound, Native) or \
        type(value) is Known and (value.name == "Function.prototype" or value.name not in _SPACES and value.name[-10:] != ".prototype")


_UNTOLD = frozenset(("iterator", "bytes", "dataview", "weak", "decoder", "encoder", "proxy"))         # of these [object ...] is not known,
_TAGGED = frozenset(("Map", "Set", "WeakMap", "WeakSet", "Promise", "ArrayBuffer", "DataView", "Symbol", "BigInt"))      # and these have the word for it
# RegExp.prototype.test.call(x): what the methods of a kind can be called on. (Those of a text, a list, an object take anything)
_ITS_OWN: Dict[str, Callable[[Any], bool]] = {
    "typed": lambda one: type(one) is Typed,
    "pattern": lambda one: type(one) is Rx, "promise": lambda one: type(one) is Promise, "symbol": lambda one: type(one) is Sym,
    "table": lambda one: type(one) is Obj and type(one.data) is Kept, "iterator": lambda one: type(one) is Obj and one.kind == "iterator",
    "bytes": lambda one: type(one) is Typed or type(one) is Obj and one.kind == "bytes", "dataview": lambda one: type(one) is Obj and one.kind == "dataview",
}


class Script(Run):
    """A JavaScript or a TypeScript file"""

    def __init__(self, tree: Any, scopes: Any, text: str = "", names: Iterable[str] = ()) -> None:
        super().__init__(tree, names)
        self.scopes, self.source = scopes, text
        self.homes: Dict[Any, Any] = {}
        self.strict: Optional[Set[Any]] = None                      # where "use strict" holds
        self.fresh: Dict[Any, Any] = {}                             # a loop, or its body, that has its own names for each round
        self.private: Dict[Any, int] = {}                           # this.#x -> where the class begins that declares it
        for node in jh_jsparse.walk(tree):
            if node.kind == "ClassBody":                            # (what stands further in comes later, and has the last word)
                own = {one.key.name for one in node.body if getattr(one._fields.get("key"), "kind", "") == "PrivateIdentifier"}
                self.private.update((one, node.start) for one in (jh_jsparse.walk(node) if own else ()) if one.kind == "PrivateIdentifier" and one.name in own)
            if node.kind in _LOOPS and any(one.kind in _FUNCTIONS for one in jh_jsparse.walk(node)):
                self.fresh[node] = self.fresh[node.body] = node

    def begin(self) -> None:
        self.added: Dict[str, Dict[Any, Any]] = {}                  # what the file puts into window, Array.prototype and so on
        self.shaped = False                                         # is there something of its own in String.prototype, or another?
        self.joining: Rows[List] = []                               # the lists of which a text is being made
        self.imports: Dict[Any, Any] = {}
        self.made: Rows[Fn] = []
        self.entered: Set[Any] = set()
        self.active: Dict[Any, int] = {}
        self.unasked: Dict[Any, int] = {}
        self.since: Dict[Any, int] = {}                             # a function that is at work -> how much unknown was asked when it began
        self.gap: Dict[int, Any] = {}                               # setInterval: its number -> how long it waits
        self.jobs: "deque[Callable[[], Any]]" = deque()
        self.timers: Rows[Tuple[Any, int, Any, Rows[Any], bool]] = []
        self.gone: Set[int] = set()
        self.guarded = 0
        exports = Obj()
        self.module_object = Obj({"exports": exports, "require": Known("require"), "id": ".", "children": List([])})
        self.module_object.loose = True

    # -- the file -----------------------------------------------------------------------------------------------------------

    def go(self) -> None:
        f = Frame(self.tree, None)
        f.this = self.module_object.fields["exports"]
        self.top = f
        self.hoist(self.tree.body, f)
        for one in self.tree.body:
            try:
                self.one_of_many(lambda: self.ev(one, f))
            except (Thrown, RecursionError):
                continue
            except Stop:
                raise
            except Exception:
                self.faulty = True
        self.settle()
        done = 0
        while done < len(self.made):                                # what nobody calls in this file is called from elsewhere
            fresh = self.made[done:]
            done = len(self.made)
            for fn in fresh if self.pattern % 2 == 0 else reversed(fresh):
                if fn.node not in self.entered:
                    self.share(4, 2000, lambda fn=fn: self.from_outside(fn))
                    self.settle()

    def from_outside(self, fn: Fn) -> None:
        try:
            if fn.kind == "class":
                if fn.last is None:
                    self.construct(fn, self.strangers(fn.node), fn)
                return
            home = fn.home
            if isinstance(home, Obj) and home.kind == "prototype":
                kind = home.data
                if kind.last is None:
                    kind.last = Obj(proto=home)
                    self.share(2, 1000, lambda: self.construct(kind, self.strangers(kind.node), kind))
                home = kind.last
            self.call(fn, home if home is not None else Thing(), self.strangers(fn.node))
        except Thrown:
            pass

    @staticmethod
    def strangers(node: Any) -> Rows[Any]:
        return [Thing() for _ in getattr(node, "params", ())]

    def settle(self) -> None:
        """What was put off: promises first, then the timers"""
        rounds = 0
        while (self.jobs or self.timers) and rounds < 400:
            rounds += 1
            try:
                if self.jobs:
                    self.jobs.popleft()()
                    continue
                self.timers.sort(key=lambda t: (t[0], t[1]))
                wait, number, fn, args, again = self.timers.pop(0)
                if number not in self.gone:
                    if again:
                        self.timers.append((wait + max(1, self.gap.get(number, 1)), number, fn, args, True))
                    self.call(fn, UNDEF, args)
            except Thrown:
                pass
        self.timers = []

    # -- names --------------------------------------------------------------------------------------------------------------

    def hoist(self, body: Iterable[Any], f: Frame) -> None:
        for one in body:
            if one.kind in ("ExportNamedDeclaration", "ExportDefaultDeclaration") and one.declaration is not None:
                one = one.declaration
            if one.kind == "FunctionDeclaration" and one.body is not None and one.id is not None:
                self.bind(one.id, self.function(one, f), f)

    def home_of(self, binding: Any) -> Any:
        """The function, or the loop with names of its own in each round, whose frames hold this name"""
        scope = binding.scope
        while scope.parent is not None and scope.kind != "function":
            if scope.node in self.fresh:
                return self.fresh[scope.node]
            scope = scope.parent
        return scope.node

    def holder(self, binding: Any, f: Optional[Frame]) -> Optional[Frame]:
        home = self.homes.get(binding)
        if home is None:
            home = self.homes[binding] = self.home_of(binding)
        while f is not None and f.node is not home:
            f = f.up
        return f

    def e_Identifier(self, node: Any, f: Frame) -> Any:
        binding = self.scopes.resolve(node)
        if binding is None:
            return self.free(node.name, f)
        if binding.kind == "import":
            return self.imported(binding)
        at = self.holder(binding, f)
        if at is None:
            return Thing()
        value = at.names.get(binding, LACKS)
        if value is LACKS:
            if binding.kind not in ("let", "const", "class", "parameter"):
                return UNDEF
            if self.guarded:                                        # used before it is declared
                raise Thrown(self.error("ReferenceError", Thing()))
            return Thing()
        return value

    def imported(self, binding: Any) -> Any:
        if binding not in self.imports:
            module, name = self.module(str(binding.module)) if binding.module else Thing(), binding.imported
            got = module if name in (None, "default", "*") else self.get(module, name)
            self.imports[binding] = got
        return self.imports[binding]

    def args_of(self, f: Frame) -> Any:
        """function (a) { arguments[0] = 1; }: a is 1 as well, and the other way round, but not where "use strict" holds"""
        args, home = f.args, f
        while home.up is not None and home.up.args is args:
            home = home.up
        params = getattr(home.node, "params", None)
        if type(args) is not List or not params or any(one.kind != "Identifier" for one in params) or self.is_strict(home.node):
            return args
        args.fields = {} if args.fields is None else args.fields
        names = [self.scopes.resolve(one) for one in params]
        had = args.fields.setdefault(_BY_NAME, (home, names, args.items[:len(names)]))[2]
        for i, name in enumerate(names[:len(had)]):
            value = home.names.get(name, had[i])
            if value is not had[i] and i < len(args.items):
                args.items[i] = had[i] = value
        return args

    def is_strict(self, function: Any) -> bool:
        if self.strict is None:
            self.strict = set()
            for one in jh_jsparse.walk(self.tree):
                if one.kind[:6] in ("Import", "Export") or one.kind == "ExpressionStatement" and getattr(one.expression, "value", None) == "use strict":
                    self.strict.add(self.tree)                      # (somewhere in the file: then nothing is said of any)
                elif one.kind in ("ClassDeclaration", "ClassExpression"):
                    self.strict.update(jh_jsparse.walk(one))
        return self.tree in self.strict or function in self.strict

    def free(self, name: str, f: Frame) -> Any:
        """A name that the file does not declare"""
        if name == "undefined":
            return UNDEF
        if name == "arguments" and f.args is not None:
            return self.args_of(f)
        if name in ("NaN", "Infinity"):
            return math.nan if name == "NaN" else math.inf
        if name in _WHOLE_NAMES:
            return Known(_WHOLE)
        if name == "module":
            return self.module_object
        if name == "exports":
            return self.module_object.fields["exports"]
        if name in ("__filename", "__dirname"):
            return Thing()
        return self.get(Known(_WHOLE), name)

    def bind(self, target: Any, value: Any, f: Frame) -> None:
        """target = value, for a name, a field or a pattern"""
        kind = target.kind
        if kind == "Identifier":
            binding = self.scopes.resolve(target)
            if binding is None:
                self.put(Known(_WHOLE), target.name, value)
                return
            at = self.holder(binding, f)
            if at is not None:
                at.names[binding] = value
            return
        if kind == "MemberExpression":
            of = self.ev(target.object, f)
            self.put(of, self.key(target, f), value)
        elif kind == "AssignmentPattern":
            self.bind(target.left, self.ev(target.right, f) if value is UNDEF else value, f)
        elif kind == "Parameter":
            self.bind(target.pattern, value, f)
        elif kind == "ParameterProperty":                           # constructor(private x)
            self.bind(target.pattern, value, f)
            inner = target.pattern
            if inner.kind == "Identifier":
                self.put(f.this, inner.name, value)
        elif kind in _WRAPPERS:
            self.bind(target.expression, value, f)
        elif kind == "ArrayPattern" or kind == "ArrayExpression":
            open_ = bool(target.elements) and target.elements[-1] is not None and target.elements[-1].kind in ("RestElement", "SpreadElement")
            items = self.items(value, None if open_ or type(value) is List else len(target.elements))
            for i, one in enumerate(target.elements):
                if one is None:
                    continue
                if one.kind in ("RestElement", "SpreadElement"):
                    self.bind(one.argument, List(items[i:]) if items is not None else Thing(), f)
                else:
                    self.bind(one, Thing() if items is None else self.plain(items[i]) if i < len(items) else UNDEF, f)
        elif kind == "ObjectPattern" or kind == "ObjectExpression":
            taken = set()
            for one in target.properties:
                if one.kind in ("RestElement", "SpreadElement"):
                    rest = Thing() if isinstance(value, Thing) else Obj({k: self.get(value, k) for k in self.names_in(value) if k not in taken})
                    self.bind(one.argument, rest, f)
                    continue
                if one.kind != "Property":
                    continue
                if one.shorthand:
                    inner = one.value
                    name = inner.left if inner.kind in ("AssignmentPattern", "AssignmentExpression") else inner
                    key: Any = name.name
                    self.bind(inner, self.get(value, key), f)
                else:
                    key = self.name_of(one, f)
                    self.bind(one.value, self.get(value, key), f)
                taken.add(key)
        elif kind == "AssignmentExpression":                        # ({a = 1} = x)
            self.bind(target.left, self.ev(target.right, f) if value is UNDEF else value, f)

    def name_of(self, one: Any, f: Frame) -> Any:
        """The name of a property or of a member"""
        if one.computed:
            return self.as_key(self.ev(one.key, f))
        key = one.key
        return self.as_key(key.value) if key.kind == "Literal" else _private(key.name, self.private.get(key, 0)) if key.kind == "PrivateIdentifier" else key.name

    def key(self, node: Any, f: Frame) -> Any:
        if node.computed:
            return self.as_key(self.ev(node.property, f))
        name = getattr(node.property, "name", "")
        return _private(name, self.private.get(node.property, 0)) if node.property.kind == "PrivateIdentifier" else name

    def e_PrivateIdentifier(self, node: Any, f: Frame) -> Any:
        return _private(node.name, self.private.get(node, 0))       # (#p in x)

    def as_key(self, value: Any) -> Any:
        """What a value is as a name: a text, a number (whole and not below 0), a symbol; a Thing when it is not known"""
        kind = type(value)
        if kind is str or kind is Sym or kind is Thing:
            return value
        if (kind is int or kind is Big) and value >= 0:
            return int(value)
        return self.text(value)

    # -- what stands under a name ------------------------------------------------------------------------------------------

    @staticmethod
    def plain(value: Any) -> Any:
        return UNDEF if value is HOLE else value

    def missing(self, kind: str, key: Any) -> Any:
        """Nothing of this name is known here: is there something in the language?"""
        if type(key) is Sym:
            return Thing() if "@@" + key.name[7:] in _HAS.get(kind, ()) else UNDEF
        return Method("object", key) if key in _OBJECT_METHODS else Thing() if key in _HAS.get(kind, ()) else UNDEF

    def get(self, of: Any, key: Any, this: Any = None) -> Any:
        """of[key]"""
        this = of if this is None else this
        kind = type(of)
        if kind is Thing or type(key) is Thing:
            if kind is Thing and type(key) is not Thing:
                if of.fields is None:
                    of.fields = {}
                key = str(key) if type(key) is int else key
                if key not in of.fields:
                    of.fields[key] = Thing()
                return of.fields[key]
            return Thing()
        if key == "__proto__" and kind is not Obj and kind is not type(None) and kind is not _Nothing:
            return self.above(of)
        if kind is str:
            if type(key) is int or is_index(key):
                at = int(key)
                return of[at] if at < len(of) else UNDEF
            if key == "length":
                return len(of)
            got = self.put_above(of, key)
            return got if got is not None else Method("text", key) if key in _TEXT_METHODS else Known("String") if key == "constructor" else \
                Native(lambda this, args: Obj(kind="iterator", data=iter(self.items(of) or ()))) if key is _ITERATOR else self.missing("String", key)
        if kind is List or kind is Typed:
            if type(key) is int or is_index(key):
                at = int(key)
                return self.plain(of.items[at]) if at < len(of.items) else UNDEF
            if key == "length":
                return len(of.items)
            if of.fields is not None and key in of.fields:
                return of.fields[key]
            if of.proto is not None:
                got = self.in_chain(of.proto, key, this)
                if got is not LACKS:
                    return got
            got = self.put_above(of, key)
            if got is not None:
                return got
            if kind is Typed and type(key) is str:
                if hasattr(self, "b_" + key):
                    return Method("bytes", key)
                got = self.of_typed(of, key)
                if got is not None:
                    return got
            what = "list" if kind is List else "typed"
            if type(key) is str and hasattr(self, "l_" + key):
                return Method(what, key)
            return Known(of.name if kind is Typed else "Array") if key == "constructor" else Method(what, "values") if key is _ITERATOR else \
                Thing() if kind is Typed and of.name == "Buffer" and key in _HAS["Buffer"] else self.missing("Array" if kind is List else "typed", key)
        if kind is Obj:
            if of.kind == "proxy":
                return self.trapped(of, "get", [str(key) if type(key) is int else key, of], lambda inner: self.get(inner, key))
            got = self.in_chain(of, str(key) if type(key) is int else key, this)
            return got if got is not LACKS else self.of_object(of, key)
        if kind is Fn:
            return self.of_function(of, key, this)
        if kind is Known:
            return self.of_known(of, key)
        if self.shaped and kind is not type(None) and kind is not _Nothing:
            got = self.put_above(of, key)
            if got is not None:
                return got
        if kind in (int, float):
            return Method("number", key) if key in _NUMBER_METHODS else Known("Number") if key == "constructor" else self.missing("Number", key)
        if kind is Big:
            return Method("bigint", key) if key in ("toString", "valueOf") else Known("BigInt") if key == "constructor" else Thing() if key == "toLocaleString" else self.missing("BigInt", key)
        if kind is bool:
            return Method("bool", key) if key in ("toString", "valueOf", "toLocaleString") else Known("Boolean") if key == "constructor" else self.missing("Boolean", key)
        if kind is Rx:
            body, _, flags = of.raw[1:].rpartition("/")
            return {"source": body, "flags": "".join(sorted(flags)), "lastIndex": of.last}.get(key) if key in ("source", "flags", "lastIndex") else _FLAGS[key] in flags if key in _FLAGS else \
                Method("pattern", key) if key in ("exec", "test", "toString") else Known("RegExp") if key == "constructor" else self.missing("RegExp", key)
        if kind is Bound:
            if key in of.fields:
                got = of.fields[key]
                return (UNDEF if got.get is None else self.call(got.get, of, [])) if type(got) is Pair else got
            name = self.get(of.target, "name") if key == "name" else None
            if type(name) is str:
                return "bound " + name
        if kind in (Bound, Native, Method):
            return Method("function", key) if key in _FUNCTION_METHODS else Known("Function") if key == "constructor" else \
                Thing() if key == "length" or key == "name" and kind is not Method else of.name if key == "name" else self.missing("Function", key)
        if kind is Promise:
            return Method("promise", key) if key in ("then", "catch", "finally") else Known("Promise") if key == "constructor" else self.missing("Promise", key)
        if kind is Sym:
            said = of.name[7:-1] if of.name[6:7] == "(" else of.name
            return (said if said else UNDEF) if key == "description" else Method("symbol", key) if key == "toString" else Known("Symbol") if key == "constructor" else self.missing("Symbol", key)
        if self.guarded:                                            # undefined.x: somebody waits for the error
            raise Thrown(self.error("TypeError", Thing()))
        return Thing()

    def trapped(self, of: Obj, name: str, args: Rows[Any], plain: Callable[[Any], Any]) -> Any:
        """What a Proxy makes of it"""
        inner, traps = of.data
        does = self.in_chain(traps, name, traps)
        return plain(inner) if does is LACKS or does is UNDEF else self.call(does, traps, [inner, *args])

    def in_chain(self, of: Any, key: Any, this: Any) -> Any:
        """What stands under this name in the object, or in one that it is made after; LACKS when nothing does"""
        for _ in range(50):
            kind = type(of)
            if kind is Obj:
                if key in of.fields:
                    got = of.fields[key]
                    if type(got) is Pair:
                        return UNDEF if got.get is None else self.call(got.get, this, [])
                    return got
                if of.loose:
                    return Thing()
                of = of.proto
            elif kind is Thing:
                return self.get(of, key)
            elif kind is Fn or kind is List or kind is Known:
                got = self.get(of, key, this)
                return LACKS if got is UNDEF else got
            else:
                return LACKS
        return LACKS

    def of_object(self, of: Obj, key: Any) -> Any:
        """What an object has that nobody wrote into it"""
        what = of.kind
        if key == "__proto__":
            return self.above(of)
        if what in ("map", "set", "weak"):
            if key == "size":
                return len(of.data)
            if type(key) is str and hasattr(self, "m_" + key) and self.can(what, key):
                return Method("table", key)
            if key is _ITERATOR:
                return Method("table", "entries" if what == "map" else "values")
        if what == "iterator":
            if key in ("next", "return", "throw", "toArray", "take", "drop"):
                return Method("iterator", key)
            if key is _ITERATOR:
                return Native(lambda this, args: this)
            if type(key) is str and hasattr(self, "l_" + key) and key in ("map", "filter", "forEach", "reduce", "some", "every", "find", "flatMap"):
                return Method("iterator", key)
        if what in ("decoder", "encoder") and key in ("decode", "encode", "encodeInto"):
            return Method(what, key)
        if what in ("decoder", "encoder") and key in ("encoding", "fatal", "ignoreBOM"):
            how = str(of.data).lower() if type(of.data) is str else "utf-8"
            return (False if of.data is UNDEF else Thing()) if key != "encoding" else {"utf8": "utf-8", "latin1": "windows-1252", "ascii": "windows-1252", "utf-16": "utf-16le"}.get(how, how)
        if what in ("bytes", "dataview") and type(key) is str:
            if key == "byteLength":
                return len(of.data[0].items) if what == "bytes" else of.data[2]
            if key == "byteOffset" and what == "dataview":
                return of.data[1]
            if key == "buffer" and what == "dataview":
                return of.data[3]
            if key == "slice" and what == "bytes" or what == "dataview" and _IN_BYTES_RE.fullmatch(key):
                return Method(what, key)
        got = self.put_above(of, key)
        if got is not None:
            return got
        if what == "null":
            return UNDEF
        if key != "constructor":
            return self.missing("table" if what in ("map", "set", "weak") else what, key)
        return Thing() if what in ("weak", "iterator") else Known(_MADE_BY.get(what, "Object"))

    def put_above(self, of: Any, key: Any) -> Any:
        """What the file itself has put into String.prototype, or Object.prototype, under this name; None for nothing"""
        at = self.above(of) if self.shaped else None
        for _ in range(50):
            if type(at) is Obj and at.proto is not None:
                at = at.proto
                continue
            if type(at) is Obj:
                at = self.above(at)
            if type(at) is not Known:
                break
            got = self.added.get(at.name, {}).get(key)
            if got is not None:
                return (UNDEF if got.get is None else self.call(got.get, of, [])) if type(got) is Pair else got
            at = self.above(at)
        return None

    def above(self, of: Any) -> Any:
        """Object.getPrototypeOf(of)"""
        kind = type(of)
        if kind is Obj:
            return of.proto if of.proto is not None else None if of.kind == "null" else Thing() if of.kind in ("weak", "iterator", "proxy") else \
                Known(_MADE_BY.get(of.kind, "Object") + ".prototype")
        if kind is Known:
            name, shape = of.name, of.name[-10:] == ".prototype"
            what = name[:-10] if shape else name
            if what in _TYPED or what in ("Buffer", _WHOLE) or what in _SPACES and what not in _PLAIN and not shape:
                return Thing()
            if what in _ERRORS and what != "Error":
                return Known("Error.prototype" if shape else "Error")
            return None if name == "Object.prototype" else Known("Object.prototype" if shape or what in _PLAIN else "Function.prototype")
        if kind is Fn and of.parent is not None or isinstance(of, List) and of.proto is not None:
            return of.parent if kind is Fn else of.proto
        name = "Function" if is_function(of) else of.name if kind is Typed else \
            {List: "Array", str: "String", int: "Number", float: "Number", bool: "Boolean", Rx: "RegExp", Promise: "Promise", Sym: "Symbol"}.get(kind, "")
        return Known(name + ".prototype") if name else Thing()

    def of_function(self, of: Fn, key: Any, this: Any) -> Any:
        at: Any = of
        for _ in range(50):
            if type(at) is not Fn:
                break
            if key in at.fields:
                got = at.fields[key]
                return (UNDEF if got.get is None else self.call(got.get, this, [])) if type(got) is Pair else got
            at = at.parent
        if key == "prototype":
            return self.shape(of)
        if type(at) in (Known, Thing) and of.kind == "class" and key not in _FUNCTION_METHODS and key not in ("name", "length", "constructor"):
            return self.get(at, key)
        if type(at) is Obj:
            got = self.in_chain(at, key, this)
            if got is not LACKS:
                return got
        if key == "name":
            return of.name
        if key == "length":
            count = 0
            for one in getattr(of.node, "params", ()):
                if one.kind in ("AssignmentPattern", "RestElement"):
                    break
                count += 1
            return count
        if key in _FUNCTION_METHODS:
            return Method("function", key)
        got = self.put_above(of, key)
        return got if got is not None else Known("Function") if key == "constructor" else self.missing("Function", key)

    def shape(self, fn: Fn) -> Any:
        """fn.prototype"""
        if fn.shape is None:
            fn.shape = Obj({"constructor": fn}, kind="prototype", data=fn)
            fn.shape.hidden = {"constructor"}
        return fn.shape

    def of_known(self, of: Known, key: Any) -> Any:
        """What the language has under this name"""
        name = of.name
        mine = self.added.get(name)
        if mine is not None and key in mine:
            got = mine[key]
            return (UNDEF if got.get is None else self.call(got.get, of, [])) if type(got) is Pair else got
        if type(key) is Sym:
            return name[:-10] if key is _SYMBOLS["toStringTag"] and name[-10:] == ".prototype" and name[:-10] in _TAGGED else UNDEF
        key = str(key)
        if name == _WHOLE:
            if key in _WHOLE_NAMES:
                return of
            if key in _BUILT_IN or key in self.looked_for or key.startswith("Web"):
                return Known(key) if key != "module" else self.module_object
            if key in ("undefined", "NaN", "Infinity"):
                return {"undefined": UNDEF, "NaN": math.nan}.get(key, math.inf)
            return self.added.setdefault(name, {}).setdefault(key, Thing())
        if name == "Math" and key in _MATHS:
            return _MATHS[key]
        if name == "Number" and key in _NUMBERS:
            return _NUMBERS[key]
        if key == "BYTES_PER_ELEMENT" and name in _TYPED:
            return _TYPED[name][0] // 8
        if name[-10:] == ".prototype" and name[:-10] in _BUILT_IN:
            got = self.of_shape(name[:-10], key)
            above = self.put_above(of, key) if got is UNDEF else got
            return above if above is not None else Method("object", key) if key in _OBJECT_METHODS else UNDEF
        if key in _FUNCTION_METHODS and name not in _SPACES:
            return Method("function", key)
        if key == "constructor":
            return Known("Function") if name not in _SPACES else Known("Object") if name in _PLAIN else Thing()
        if name == "Symbol" and key not in ("name", "prototype", "length"):
            return _SYMBOLS.get(key, Known("Symbol." + key) if key in ("for", "keyFor") else self.missing("Function", key))
        if key in ("name", "length") and name not in _SPACES:
            return name.rpartition(".")[2] if key == "name" else _LENGTHS.get(name, Thing())
        if name == "buffer" and key == "Buffer":
            return Known("Buffer")
        if name == "process" and key in ("env", "argv", "platform", "version", "versions", "pid", "arch", "execPath", "title", "stdin", "stdout", "stderr", "release"):
            return self.added.setdefault(name, {}).setdefault(key, Thing())
        if name in ("path", "path.posix") and key in ("sep", "delimiter"):
            return "/" if key == "sep" else ":"
        full = name + "." + key
        if full in self.looked_for or full in _DOES or name == "Math" and key in _MATH or key == "prototype" and name in _BUILT_IN and name not in _SPACES:
            return Known(full)
        if name in _SPACES and name not in ("Math", "JSON", "Reflect", "Atomics", "Intl"):
            return Known(full)
        return self.added.setdefault(name, {}).setdefault(key, Thing())        # (Math.foo: is there one?)

    def of_shape(self, kind: str, key: str) -> Any:
        """What Map.prototype has under this name: what each Map has"""
        if key == "constructor":
            return Known(kind)
        if kind in _ERRORS:
            return Native(lambda this, args: self.of_error(this)) if key == "toString" else {"name": kind, "message": ""}.get(key, UNDEF)
        if kind == "Function":
            return Method("function", key) if key in _FUNCTION_METHODS else {"name": "", "length": 0}.get(key, UNDEF)
        if kind in ("Map", "Set", "WeakMap", "WeakSet"):
            return Method("table", key) if hasattr(self, "m_" + key) and self.can("weak" if kind[0] == "W" else kind.lower(), key) else UNDEF
        if kind in ("Object", "Symbol"):
            return Method("symbol", key) if kind == "Symbol" and key == "toString" else UNDEF
        one = {"Array": List([]), "String": "", "Number": 0, "Boolean": False, "Promise": Promise(), "RegExp": Rx("/(?:)/")}.get(kind) if kind not in _TYPED else Typed([], name=kind)
        return self.get(one, key) if one is not None else Known(kind + ".prototype." + key)

    def put(self, of: Any, key: Any, value: Any) -> None:
        """of[key] = value"""
        kind = type(of)
        if type(key) is Thing:
            return
        if key == "__proto__" and (kind is Fn or kind is List):
            if kind is Fn:
                of.parent = value
            else:
                of.proto = value
            return
        if kind is Thing:
            if of.fields is None:
                of.fields = {}
            of.fields[str(key) if type(key) is int else key] = value
        elif kind is Bound:
            of.fields[key] = value
        elif kind is Obj and of.kind in ("map", "set", "weak") and key is _SYMBOLS["toStringTag"]:
            return                                                  # (what stands above it does not let itself be hidden)
        elif kind is List or kind is Typed:
            value = of.held(self.number(value)) if kind is Typed else value
            if type(key) is int or is_index(key):
                at = int(key)
                if at < len(of.items):
                    of.items[at] = value
                    if of.fields and _BY_NAME in of.fields:
                        home, names, had = of.fields[_BY_NAME]
                        if at < len(had):
                            home.names[names[at]] = had[at] = value
                elif kind is List and at < MOST_ITEMS:
                    self.charge(at - len(of.items) >> 4)
                    of.items.extend([HOLE] * (at - len(of.items)))
                    of.items.append(value)
            elif key == "length" and kind is List:
                size = self.number(value)
                if type(size) is int and 0 <= size <= MOST_ITEMS:
                    del of.items[size:]
                    of.items.extend([HOLE] * (size - len(of.items)))
            else:
                of.fields = {} if of.fields is None else of.fields
                of.fields[key] = value
        elif kind is Obj:
            key = str(key) if type(key) is int else key
            if of.kind == "proxy":
                self.trapped(of, "set", [key, value, of], lambda inner: self.put(inner, key, value))
                return
            if key == "__proto__":
                of.proto = value
                return
            at = of
            for _ in range(50):
                got = at.fields.get(key) if type(at) is Obj else None
                if type(got) is Pair:
                    if got.set is not None:
                        self.call(got.set, of, [value])
                    return
                at = at.proto if type(at) is Obj else None
                if at is None:
                    break
            if of.kind != "frozen":
                of.fields[key] = value
        elif kind is Fn:
            if key == "prototype":
                of.shape = value
                return
            got = of.fields.get(key)
            if type(got) is Pair:
                if got.set is not None:
                    self.call(got.set, of, [value])
                return
            of.fields[str(key) if type(key) is int else key] = value
        elif kind is Known:
            mine = self.added.setdefault(of.name, {})
            self.shaped = self.shaped or of.name[-10:] == ".prototype"
            got = mine.get(key)
            if type(got) is Pair:
                if got.set is not None:
                    self.call(got.set, of, [value])
                return
            mine[str(key) if type(key) is int else key] = value
        elif kind is Rx and key == "lastIndex":
            last = self.number(value)
            of.last = last if type(last) is int else 0

    def names_in(self, of: Any, inherited: bool = False, hidden: bool = False) -> Rows[Any]:
        """The names that Object.keys, or a loop, shows"""
        kind = type(of)
        if kind is str:
            return [str(i) for i in range(len(of))]
        if kind is List or kind is Typed:
            return [str(i) for i, one in enumerate(of.items) if one is not HOLE] + [k for k in of.fields or () if type(k) is str]
        fields = of.fields if kind in (Obj, Fn, Bound) else self.added.get(of.name, {}) if kind is Known else {}
        mine = [k for k in fields if type(k) is str and k[:2] != "\0#" and (hidden or not (kind in (Obj, Fn) and of.hidden and k in of.hidden))]
        out: Rows[Any] = sorted((k for k in mine if is_index(k)), key=int) + [k for k in mine if not is_index(k)]
        self.charge(len(out) >> 3)
        if inherited and kind is Obj:
            seen, at = set(out), of.proto
            for _ in range(50):
                if type(at) is not Obj:
                    break
                more = [k for k in at.fields if type(k) is str and k[:2] != "\0#" and k not in seen and not (at.hidden and k in at.hidden)]
                out += more
                seen.update(more)
                at = at.proto
        return out

    def taken(self, flow: Obj, most: Optional[int] = None) -> Rows[Any]:
        """The next things that an iterator hands out. What a function yields comes to its end when no more is asked for"""
        out: Rows[Any] = []
        while most is None or len(out) < most:
            one = next(flow.data, LACKS)
            if one is LACKS:
                break
            out.append(one)
            self.charge(1)
            if len(out) > MOST_ITEMS:
                raise Stop
        if "%back" in flow.fields:
            flow.data, flow.fields["%back"] = iter(()), UNDEF
        return out

    def live(self, value: Any) -> Optional[Iterator[Any]]:
        """What a list, a Map, a Set, an iterator gives, as it is by then; None: another thing"""
        kind = type(value)
        if kind is List and value.proto is None:
            return self.along(value, lambda i: self.plain(value.items[i]))
        if kind is Obj and value.kind in ("map", "set"):
            return (List([k, v]) for k, v in value.data.through()) if value.kind == "map" else (k for k, _ in value.data.through())
        if kind is Obj and value.kind == "iterator" and _ITERATOR not in value.fields:
            return value.data                                       # type: ignore[no-any-return]
        return None

    @staticmethod
    def along(a: List, give: Callable[[int], Any]) -> Iterator[Any]:
        i = 0
        while i < len(a.items):                                     # (it may grow while it is gone through)
            yield give(i)
            i += 1

    def items(self, value: Any, most: Optional[int] = None) -> Optional[Rows[Any]]:
        """What a loop over it gives, one after the other; None when that is not known"""
        kind = type(value)
        if kind is List or kind is Typed:
            if value.proto is None:
                self.charge(len(value.items) >> 4)
                return [UNDEF if one is HOLE else one for one in value.items]
        elif kind is str:
            self.charge(len(value) >> 4)
            return [halves(one) for one in joined(value)] if any("\ud800" <= c < "\ue000" for c in value) else list(value)
        elif kind is Thing:
            return None
        elif kind is Obj:
            if value.kind == "map":
                return [List([k, v]) for k, v in value.data.values()]
            if value.kind == "set":
                return [k for k, _ in value.data.values()]
            if value.kind == "iterator" and _ITERATOR not in value.fields:
                return self.taken(value, most)
        elif kind in (type(None), _Nothing):
            if self.guarded:
                raise Thrown(self.error("TypeError", Thing()))
            return None
        maker = self.get(value, _ITERATOR)
        if type(maker) is Thing or maker is UNDEF:
            return None
        if type(maker) is Method and maker.of in ("list", "typed"):
            return [UNDEF if one is HOLE else one for one in value.items] if kind in (List, Typed) else self.like_a_list(value)
        one_by_one = self.call(maker, value, [])
        if type(one_by_one) is Obj and one_by_one.kind == "iterator":
            return self.items(one_by_one, most)
        step, out = self.get(one_by_one, "next"), []
        while len(out) < (MOST_ITEMS if most is None else most):
            got = self.call(step, one_by_one, [])
            if type(got) is Thing:
                return out or None
            end = self.get(got, "done")
            if self.truthy(end):
                break
            out.append(self.get(got, "value"))
        return out

    # -- texts and numbers --------------------------------------------------------------------------------------------------

    def truthy(self, value: Any) -> bool:
        kind = type(value)
        if kind is Thing:
            return self.choose(value)
        if kind is str or kind is int or kind is bool or kind is Big:
            return bool(value)
        return value is not None and value is not UNDEF and not (kind is float and (value != value or not value))

    def simple(self, value: Any, how: str = "default") -> Any:
        """What an object is where a text or a number is wanted"""
        kind = type(value)
        if kind in (str, int, float, bool, type(None), _Nothing, Thing, Sym, Big):
            return value
        if kind is Obj or value is not None and kind is Fn:
            special = self.in_chain(value, _SYMBOLS["toPrimitive"], value)
            if special is not LACKS and special is not UNDEF:
                return self.call(special, value, [how])
        if kind is List or kind is Typed:
            own = self.get(value, "toString")
            if type(own) is Method:
                own = self.get(value, "join") if self.shaped else own
                if type(own) is Method and kind is Typed and value.name == "Buffer":
                    return self.b_toString(value, [])
                return self.l_join(value, []) if type(own) is Method else self.text(self.call(own, value, [])) if is_function(own) else "[object Array]"
        if kind is Rx:
            return value.raw
        if is_function(value) and not (kind is Fn and "toString" in value.fields):
            return self.said_by(value)
        if kind is Known:
            shape = value.name[:-10] if value.name[-10:] == ".prototype" else ""
            return _SAID[shape] if shape in _SAID else shape if shape in _ERRORS else "[object " + (shape or {_WHOLE: "Window"}.get(value.name, value.name)) + "]"
        for name in ("toString", "valueOf") if how == "string" else ("valueOf", "toString"):
            does = self.get(value, name)
            if type(does) is Method and does.of == "object":
                if name == "valueOf":
                    continue
                if kind is Promise:
                    return "[object Promise]"
                if value.kind == "error":
                    return self.of_error(value)
                tag = self.in_chain(value, _SYMBOLS["toStringTag"], value)
                if value.kind in _UNTOLD and type(tag) is not str:
                    return Thing()                                  # [object Array Iterator], [object Generator]
                what = tag if type(tag) is str else {"map": "Map", "set": "Set"}.get(value.kind, "Object")
                return "[object " + what + "]"
            if does is UNDEF or type(does) is Thing:
                continue
            got = self.call(does, value, [])
            if type(got) in (str, int, float, bool, type(None), _Nothing, Thing, Big):
                return got
        return Thing()

    def said_by(self, fn: Any) -> Any:
        """String(function)"""
        kind = type(fn)
        if kind is Fn:
            said = self.text_at(fn.all.start, fn.all.end) if self.source and fn.kind != "method" else ""
            return said if fn.all.kind != "FunctionExpression" or said.startswith(("function", "async")) else Thing()
        name = fn.name.rpartition(".")[2] if kind in (Known, Method) else ""
        return "function " + (name if name is not _ITERATOR else "values") + "() { [native code] }"

    def text_at(self, begin: int, end: int) -> str:
        return halves(self.source[begin:end])

    def text(self, value: Any) -> Any:
        """String(value); a Thing when it is not known"""
        kind = type(value)
        if kind is str or kind is Thing:
            return value
        if kind is int or kind is Big:
            return str(value)
        if kind is float:
            return in_figures(value)
        if kind is bool:
            return "true" if value else "false"
        if value is None:
            return "null"
        if value is UNDEF or value is HOLE:
            return "undefined"
        if kind is Sym:
            return value.name if value.name[:7] == "Symbol(" else "Symbol(%s)" % value.name
        got = self.simple(value, "string")
        return got if type(got) in (str, Thing) else self.text(got) if type(got) in (int, float, bool, type(None), _Nothing, Big) else Thing()

    def of_error(self, value: Any) -> Any:
        """error.toString()"""
        name, message = self.get(value, "name"), self.get(value, "message")
        first, more = "Error" if name is UNDEF else self.text(name), "" if message is UNDEF else self.text(message)
        return Thing() if type(first) is Thing or type(more) is Thing else first + (": " if first and more else "") + more

    def number(self, value: Any) -> Any:
        """Number(value)"""
        kind = type(value)
        if kind is int or kind is float or kind is Thing:
            return value
        if kind is bool:
            return int(value)
        if value is None:
            return 0
        if value is UNDEF or value is HOLE:
            return math.nan
        if kind is str:
            said = value.strip(BLANK)
            if not said:
                return 0
            if _DECIMAL_RE.fullmatch(said):
                return num(int(said) if said.lstrip("+-").isdigit() and len(said) < 400 else float(said))
            if _BASED_RE.fullmatch(said):
                return num(int(said, 0))
            return {"Infinity": math.inf, "+Infinity": math.inf, "-Infinity": -math.inf}.get(said, math.nan)
        if kind is Sym or kind is Big:                              # (Math.max(1n), +1n)
            return self.no_number()
        return self.number(self.simple(value, "number"))

    def no_number(self, name: str = "TypeError") -> Any:
        """Two kinds of value that do not go together: an error, when somebody waits for it"""
        if self.guarded:
            raise Thrown(self.error(name, Thing()))
        return Thing()

    def either_number(self, value: Any) -> Any:
        """What a sign works with: a number, or a whole number such as 101n"""
        value = self.simple(value, "number") if type(value) not in (int, float) else value
        return value if type(value) is Big else self.number(value)

    @staticmethod
    def in_big(said: str) -> Any:
        """The whole number that a text is, NaN when it is none"""
        said = said.strip(BLANK)
        zeros = re.fullmatch(r"([+-]?)0+([0-9]+)", said, re.A)
        if zeros:                                                   # (zeros in front count for nothing, however many)
            said = zeros.group(1) + zeros.group(2)
        if len(said) > 2400:
            return Thing()
        based = _BASED_RE.fullmatch(said)
        return big(int(said, 0 if based else 10) if said else 0) if not said or based or re.fullmatch(r"[+-]?[0-9]+", said, re.A) else math.nan

    def as_big(self, value: Any) -> Any:
        """BigInt(value)"""
        value = self.simple(value, "number")
        kind = type(value)
        if kind is Big or kind is Thing:
            return value
        if kind is int or kind is bool:
            return big(int(value))
        if kind is float and value == value and abs(value) != math.inf and value == int(value):
            return big(int(value))
        got = self.in_big(value) if kind is str else math.nan
        if type(got) is not float:
            return got
        return self.no_number("SyntaxError" if kind is str else "RangeError" if kind is float else "TypeError")

    def of_bigs(self, op: str, a: int, b: int) -> Any:
        """a op b, both of them such as 101n"""
        a, b = int(a), int(b)
        if op in ("/", "%", "**", ">>>") and (not b if op in ("/", "%") else b < 0 or op == ">>>"):
            return self.no_number("TypeError" if op == ">>>" else "RangeError")
        if op in ("<<", ">>"):
            b = b if op == "<<" else -b
            if abs(b) > MOST_BITS and a:
                return big(-1 if a < 0 else 0) if b < 0 and -b > a.bit_length() else self.no_number("RangeError") if b > 1 << 30 else Thing()
            return big(a << b if b >= 0 else a >> -b) if a else big(0)
        if op == "**" and abs(a) < 2:
            return big(a if b % 2 or not a and b else 1)
        if op == "**" and a.bit_length() * b > MOST_BITS:
            return self.no_number("RangeError") if (a.bit_length() - 1) * b > 1 << 30 else Thing()
        return big(a + b if op == "+" else a - b if op == "-" else a * b if op == "*" else a ** b if op == "**" else a & b if op == "&" else a | b if op == "|" else
                   a ^ b if op == "^" else abs(a) // abs(b) * (1 if (a < 0) == (b < 0) else -1) if op == "/" else abs(a) % abs(b) * (-1 if a < 0 else 1))

    def count(self, value: Any, default: int = 0) -> Any:
        """A whole number, as a place or a count; a Thing when it is not known"""
        if value is UNDEF:
            return default
        got = self.number(value)
        if type(got) in (int, Thing):
            return got
        return 0 if got != got else 1 << 53 if got == math.inf else -(1 << 53) if got == -math.inf else int(got)

    def error(self, name: str, message: Any) -> Obj:
        made = Obj({"message": message, "stack": Thing()}, kind="error")
        made.proto = Obj({"name": name, "constructor": Known(name)}, Known(name + ".prototype"), kind="error")
        made.hidden = {"message", "stack"}
        return made

    # -- expressions --------------------------------------------------------------------------------------------------------

    def e_Literal(self, node: Any, f: Frame) -> Any:
        value = node.value
        if type(value) is str and node.raw[:1] in "'\"":
            return halves(value) if value.isascii() is False else value
        if type(value) is str and node.raw[-1:] == "n" and len(node.raw) < 2400:
            return big(int(node.raw[:-1].replace("_", ""), 0))
        if type(value) in (int, float):
            return num(value)
        if type(value) is bool or value is None and node.raw == "null":
            return value
        return Thing()

    def e_RegExpLiteral(self, node: Any, f: Frame) -> Any:
        return Rx(node.raw)

    def e_TemplateLiteral(self, node: Any, f: Frame) -> Any:
        def parts() -> Iterator[Any]:
            yield halves(jh_jsparse._decode(node.quasis[0].raw))
            for quasi, one in zip(node.quasis[1:], node.expressions):
                yield self.text(self.ev(one, f))
                yield halves(jh_jsparse._decode(quasi.raw))
        said = self.put_side_by_side(parts())
        return Thing() if said is None else self.long(said)

    def e_TaggedTemplateExpression(self, node: Any, f: Frame) -> Any:
        this, fn = self.callee(node.tag, f)
        parts = List([halves(jh_jsparse._decode(one.raw)) for one in node.quasi.quasis])
        parts.fields = {"raw": List([halves(one.raw) for one in node.quasi.quasis])}
        return self.call(fn, this, [parts, *(self.ev(one, f) for one in node.quasi.expressions)])

    def e_wrapped(self, node: Any, f: Frame) -> Any:
        return self.ev(node.expression, f)
    e_ParenthesizedExpression = e_NonNullExpression = e_AsExpression = e_TypeAssertion = e_SatisfiesExpression = e_InstantiationExpression = e_wrapped

    def e_ThisExpression(self, node: Any, f: Frame) -> Any:
        return f.this if f.this is not UNDEF else Known(_WHOLE) if f.function is None or f.function.kind == "function" else UNDEF

    def e_SequenceExpression(self, node: Any, f: Frame) -> Any:
        value: Any = UNDEF
        for one in node.expressions:
            value = self.ev(one, f)
        return value

    def e_ArrayExpression(self, node: Any, f: Frame) -> Any:
        out: Rows[Any] = []
        for one in node.elements:
            if one is None:
                out.append(HOLE)
            elif one.kind == "SpreadElement":
                items = self.items(self.ev(one.argument, f))
                if items is None:
                    out.append(Thing())
                else:
                    out += items
            else:
                out.append(self.ev(one, f))
        return List(out) if len(out) <= MOST_ITEMS else Thing()

    def e_ObjectExpression(self, node: Any, f: Frame) -> Any:
        made = Obj()
        for one in node.properties:
            if one.kind == "SpreadElement":
                self.poured(made, self.ev(one.argument, f))
                continue
            if one.kind != "Property":
                self.ev(one, f)
                continue
            if one.shorthand:
                name = one.value
                made.fields[name.name if name.kind == "Identifier" else ""] = self.ev(name, f)
                continue
            key = self.name_of(one, f)
            value = self.named(one.value, _known_as(key, one.property_kind), f, made)
            if type(key) is Thing:
                made.loose = True
                continue
            key = str(key) if type(key) is int else key
            if one.property_kind in ("get", "set"):
                self.pair(made.fields, key, one.property_kind, value)
            elif key == "__proto__" and not one.computed and not one.method:
                made.proto = value
            else:
                made.fields[key] = value
        return made

    def poured(self, made: Obj, value: Any) -> None:
        """{...value}, Object.assign(made, value)"""
        if type(value) is Thing:
            made.loose = True
            return
        for key in self.names_in(value) if value is not None and value is not UNDEF else ():
            self.put(made, key, self.get(value, key))

    @staticmethod
    def pair(fields: Dict[Any, Any], key: Any, which: str, value: Any) -> None:
        got = fields.get(key)
        if type(got) is not Pair:
            got = fields[key] = Pair()
        setattr(got, which, value)

    def named(self, node: Any, name: Any, f: Frame, home: Any = None) -> Any:
        """A value that gets a name: a function without one is called like that"""
        value = self.ev(node, f)
        if type(value) is Fn:
            if not value.name and type(name) is str:
                value.name = name
            if home is not None and value.home is None and node.kind == "FunctionExpression":
                value.home = home
        return value

    def e_FunctionExpression(self, node: Any, f: Frame) -> Any:
        return self.function(node, f)

    def e_ArrowFunctionExpression(self, node: Any, f: Frame) -> Any:
        return self.function(node, f, "arrow")

    def function(self, node: Any, f: Frame, kind: str = "function") -> Fn:
        fn = Fn(node, f, kind, node.id.name if getattr(node, "id", None) is not None else "")
        if kind == "function" and "method" in (getattr(node, "modifiers", None) or ()):
            fn.kind = "method"
        self.made.append(fn)
        return fn

    def e_MemberExpression(self, node: Any, f: Frame) -> Any:
        return self.member(node, f)[1]

    def member(self, node: Any, f: Frame) -> Tuple[Any, Any]:
        """What stands before the dot, and what is under the name behind it"""
        if node.object.kind == "Super":
            home = f.function.home if f.function is not None else None
            above = home.parent if type(home) is Fn else home.proto if type(home) is Obj else None
            return f.this, self.get(above, self.key(node, f), f.this) if above is not None else Thing()
        of = self.ev(node.object, f)
        if (of is None or of is UNDEF) and node.optional:
            return of, UNDEF
        return of, self.get(of, self.key(node, f))

    def callee(self, node: Any, f: Frame) -> Tuple[Any, Any]:
        """The object for which a function is called, and the function"""
        inner = node
        while inner.kind in _WRAPPERS:
            inner = inner.expression
        if inner.kind != "MemberExpression":
            return UNDEF, self.ev(node, f)
        this, fn = self.member(inner, f)
        if type(fn) is Known:
            self.paths.setdefault(inner, {})[fn.name] = None
        return this, fn

    def given(self, args: Iterable[Any], f: Frame) -> Rows[Any]:
        out: Rows[Any] = []
        for one in args or ():                                      # (new Thing: no brackets, no arguments)
            if one.kind == "SpreadElement":
                items = self.items(self.ev(one.argument, f))
                out += [Thing()] if items is None else items
            else:
                out.append(self.ev(one, f))
        return out

    def e_CallExpression(self, node: Any, f: Frame) -> Any:
        if node.callee.kind == "Super":
            args = self.given(node.arguments, f)
            kind = f.function.home.data if f.function is not None and type(f.function.home) is Obj else None
            if type(kind) is Fn:
                self.construct(kind.parent, args, f.target, f)
                self.fill(kind, f.this)
            return UNDEF
        this, fn = self.callee(node.callee, f)
        if (fn is UNDEF or fn is None) and node.optional:
            return UNDEF
        return self.call(fn, this, self.given(node.arguments, f), node)

    def e_NewExpression(self, node: Any, f: Frame) -> Any:
        kind = self.ev(node.callee, f)
        return self.construct(kind, self.given(node.arguments, f), kind)

    def e_ImportExpression(self, node: Any, f: Frame) -> Any:
        name = self.ev(node.source, f)
        promise = Promise()
        promise.done, promise.value = True, self.module(name) if type(name) is str else Thing()
        return promise

    def module(self, name: str) -> Any:
        name = name[5:] if name.startswith("node:") else name
        if name in ("child_process", "path", "util", "module", "process", "buffer", "vm"):
            return Known(name)
        return self.added.setdefault("%modules", {}).setdefault(name, Thing())

    def e_UnaryExpression(self, node: Any, f: Frame) -> Any:
        op, one = node.operator, node.argument
        if op == "typeof" and one.kind == "Identifier" and self.scopes.resolve(one) is None:
            return self.kind_of(self.free(one.name, f))
        if op == "delete":
            inner = one
            while inner.kind in _WRAPPERS:
                inner = inner.expression
            if inner.kind == "MemberExpression":
                self.remove(self.ev(inner.object, f), self.key(inner, f))
            return True
        value = self.ev(one, f)
        if op == "!":
            return not self.truthy(value)
        if op == "typeof":
            return self.kind_of(value)
        if op == "void":
            return UNDEF
        got = self.either_number(value) if op != "+" else self.number(value)
        if type(got) is Thing:
            return got
        if type(got) is Big:
            return big(-int(got) if op == "-" else ~int(got))
        return got if op == "+" else num(-got if got else -0.0 if type(got) is int or math.copysign(1, got) > 0 else 0) if op == "-" else ~to_int32(got) if op == "~" else Thing()

    def remove(self, of: Any, key: Any) -> None:
        if type(key) is Thing:
            return
        if type(of) is Obj and of.kind == "frozen":
            return
        if type(of) in (List, Typed) and (type(key) is int or is_index(key)):
            if int(key) < len(of.items):
                of.items[int(key)] = HOLE
            return
        fields = of.fields if type(of) in (Obj, Fn, Thing, List) else self.added.get(of.name) if type(of) is Known else None
        if fields:
            fields.pop(str(key) if type(key) is int else key, None)

    def kind_of(self, value: Any) -> Any:
        kind = type(value)
        if kind is Thing:
            return Thing()
        return "string" if kind is str else "number" if kind in (int, float) else "bigint" if kind is Big else "boolean" if kind is bool else "undefined" if value is UNDEF else \
            "symbol" if kind is Sym else "function" if is_function(value) else "object"

    def e_UpdateExpression(self, node: Any, f: Frame) -> Any:
        target = node.argument
        while target.kind in _WRAPPERS:
            target = target.expression
        if target.kind == "MemberExpression":
            of = self.ev(target.object, f)
            key = self.key(target, f)
            old = self.either_number(self.get(of, key))
        else:
            old = self.either_number(self.ev(target, f))
        new = old if type(old) is Thing else (big if type(old) is Big else num)(int(old) + (1 if node.operator == "++" else -1) if type(old) is not float else
                                                                               old + 1 if node.operator == "++" else old - 1)
        if target.kind == "MemberExpression":
            self.put(of, key, new)
        else:
            self.bind(target, new, f)
        return new if node.prefix else old

    def e_AssignmentExpression(self, node: Any, f: Frame) -> Any:
        op, target = node.operator, node.left
        while target.kind in _WRAPPERS:
            target = target.expression
        if op == "=":
            if target.kind == "MemberExpression" and target.object.kind != "Super":
                of = self.ev(target.object, f)
                key = self.key(target, f)
                value = self.named(node.right, "", f, of if type(of) in (Obj, Fn) else None)
                if type(value) is str and type(key) is str:
                    self.note(target, value)
                self.put(of, key, value)
            elif target.kind == "MemberExpression":
                value = self.ev(node.right, f)
                self.put(f.this, self.key(target, f), value)
            else:
                value = self.named(node.right, target.name if target.kind == "Identifier" else "", f)
                if self.guarded and target.kind == "Identifier" and self.scopes.resolve(target) is not None:
                    self.ev(target, f)                              # (x = 1; let x: that is an error)
                self.bind(target, value, f)
            return value
        if target.kind == "MemberExpression":
            of = self.ev(target.object, f)
            key = self.key(target, f)
            old = self.get(of, key)
        else:
            old = self.ev(target, f)
        if op in ("||=", "&&=", "??="):
            if (self.truthy(old) if op == "||=" else not self.truthy(old)) if op != "??=" else (old is not None and old is not UNDEF and
                                                                                               not (type(old) is Thing and not self.choose(old))):
                return old
            value = self.ev(node.right, f)
        else:
            value = self.reckon(op[:-1], old, self.ev(node.right, f))
        if type(value) is str:
            self.note(target, value)
        if target.kind == "MemberExpression":
            self.put(of, key, value)
        else:
            self.bind(target, value, f)
        return value

    def e_LogicalExpression(self, node: Any, f: Frame) -> Any:
        left = self.ev(node.left, f)
        op = node.operator
        if op == "??":
            return self.ev(node.right, f) if left is None or left is UNDEF or type(left) is Thing and not self.choose(left) else left
        return left if self.truthy(left) == (op == "||") else self.ev(node.right, f)

    def e_ConditionalExpression(self, node: Any, f: Frame) -> Any:
        return self.ev(node.consequent if self.truthy(self.ev(node.test, f)) else node.alternate, f)

    def e_BinaryExpression(self, node: Any, f: Frame) -> Any:
        rest = [node]
        while node.left.kind == "BinaryExpression":                 # a + b + c + ...: not as deep as it is long
            node = node.left
            rest.append(node)
        self.left -= len(rest)
        value = self.ev(node.left, f)
        while rest:
            node = rest.pop()
            value = self.reckon(node.operator, value, self.ev(node.right, f))
        return value

    def reckon(self, op: str, a: Any, b: Any) -> Any:
        """a op b"""
        if type(a) is Thing or type(b) is Thing:
            return Thing()
        if op == "+":
            if type(a) is str and type(b) is str:
                return self.long(a + b)
            a, b = self.simple(a), self.simple(b)
            if type(a) is str or type(b) is str:
                a, b = self.text(a), self.text(b)
                return Thing() if type(a) is Thing or type(b) is Thing else self.long(a + b)
            if type(a) is Big or type(b) is Big:
                return self.of_bigs(op, a, b) if type(a) is type(b) else Thing() if type(a) is Thing or type(b) is Thing else self.no_number()
            a, b = self.number(a), self.number(b)
            return Thing() if type(a) is Thing or type(b) is Thing else num(a + b)
        if op in ("===", "!=="):
            return self.same(a, b) == (op == "===")
        if op in ("==", "!="):
            got = self.alike(a, b)
            return got if type(got) is Thing else got == (op == "==")
        if op == "in":
            return self.has(b, a)
        if op == "instanceof":
            return self.is_a(a, b)
        if op in ("<", ">", "<=", ">="):
            a, b = self.simple(a, "number"), self.simple(b, "number")
            if type(a) is Big or type(b) is Big:
                a, b = (self.in_big(one) if type(one) is str else self.either_number(one) for one in (a, b))        # (with a text that is none: nothing is so)
            elif type(a) is not str or type(b) is not str:
                a, b = self.number(a), self.number(b)
            return Thing() if type(a) is Thing or type(b) is Thing else a < b if op == "<" else a > b if op == ">" else a <= b if op == "<=" else a >= b
        a, b = self.either_number(a), self.either_number(b)
        if type(a) is Thing or type(b) is Thing:
            return Thing()
        if type(a) is Big or type(b) is Big:
            return self.of_bigs(op, a, b) if type(a) is type(b) else self.no_number()
        if op in ("&", "|", "^", "<<", ">>", ">>>"):
            a, b = to_int32(a), to_int32(b)
            return a & b if op == "&" else a | b if op == "|" else a ^ b if op == "^" else to_int32(a << (b & 31)) if op == "<<" else a >> (b & 31) if op == ">>" else \
                (a & 0xffffffff) >> (b & 31)
        try:
            if op == "-":
                return num(a - b)
            if op == "*":
                return signed(num(a * b), below(a) != below(b))
            if op == "/":
                if not b:
                    return math.nan if not a or a != a else math.inf if (a > 0) == (math.copysign(1, b) > 0) else -math.inf
                return signed(num(a // b if type(a) is int and type(b) is int and not a % b else a / b), below(a) != below(b))
            if op == "%":
                if not b or a != a or b != b or a in (math.inf, -math.inf):
                    return math.nan
                return signed(num((abs(a) % abs(b)) * (1 if a >= 0 else -1) if type(a) is int and type(b) is int else math.fmod(a, b)), below(a))
            if op == "**":
                if type(a) is int and type(b) is int and 0 <= b <= 1100:
                    return num(a ** b)
                if not b:
                    return 1
                if a != a or b != b or a in (1, -1) and b in (math.inf, -math.inf):
                    return math.nan
                return num(float(a) ** b) if a >= 0 or b in (math.inf, -math.inf) or b == int(b) else math.nan
        except (OverflowError, ZeroDivisionError):
            return -math.inf if op == "**" and a < 0 and b % 2 == 1 else math.inf
        return Thing()

    @staticmethod
    def same(a: Any, b: Any) -> bool:
        """a === b"""
        kinds = type(a), type(b)
        if kinds[0] in (int, float) and kinds[1] in (int, float) or kinds[0] is kinds[1] and kinds[0] in (str, bool, Big):
            return bool(a == b)
        if kinds == (Known, Known):
            return bool(a.name == b.name)
        if kinds == (Method, Method):
            return bool((a.of, a.name) == (b.of, b.name))
        return a is b or a is HOLE and b is UNDEF

    def alike(self, a: Any, b: Any) -> Any:
        """a == b"""
        empty = (None, UNDEF, HOLE)
        if any(a is x for x in empty) or any(b is x for x in empty):
            return any(a is x for x in empty) and any(b is x for x in empty)
        simple = (str, int, float, bool, Big)
        if type(a) not in simple and type(b) not in simple:
            return self.same(a, b)
        a, b = self.simple(a), self.simple(b)
        if type(a) is Thing or type(b) is Thing:
            return Thing()
        if type(a) is type(b):
            return self.same(a, b)
        if type(a) is Big or type(b) is Big:
            a, b = (one if type(one) is Big else self.number(one) for one in (a, b))
            return Thing() if type(a) is Thing or type(b) is Thing else a == b
        a, b = self.number(a), self.number(b)
        return Thing() if type(a) is Thing or type(b) is Thing else a == b

    def has(self, of: Any, key: Any) -> Any:
        """key in of"""
        key = self.as_key(key)
        if type(of) is Thing or type(key) is Thing:
            return Thing()
        if type(of) in (List, Typed):
            if type(key) is int or is_index(key):
                return int(key) < len(of.items) and of.items[int(key)] is not HOLE
        if type(of) is Obj and of.kind == "proxy":
            return self.trapped(of, "has", [str(key) if type(key) is int else key], lambda inner: self.has(inner, key))
        if type(of) is Known:
            key = str(key)
            return key in self.added.get(of.name, {}) or of.name == _WHOLE and (key in _BUILT_IN or key in self.looked_for) or Thing()
        at = of
        for _ in range(50):
            if type(at) is Obj and (str(key) if type(key) is int else key) in at.fields or type(at) is Fn and key in at.fields:
                return True
            at = getattr(at, "proto", None)
            if type(at) is Thing:
                return Thing()
            if at is None:
                break
        got = self.get(of, key)
        return got is not UNDEF

    def is_a(self, value: Any, kind: Any) -> Any:
        if type(kind) is Fn:
            shape, at = self.shape(kind), getattr(value, "proto", None)
            for _ in range(50):
                if at is shape:
                    return True
                if type(at) is Thing:
                    return Thing()
                at = getattr(at, "proto", None)
                if at is None:
                    return False
        if type(kind) is Known:
            what, name = type(value), kind.name
            simple = value is None or value is UNDEF or what in (str, int, float, bool, Sym)
            if name == "Object":
                return not simple
            if name == "Function":
                return is_function(value)
            if name in _ERRORS:
                return what is Obj and value.kind == "error" and (name == "Error" or self.text(self.get(value, "name")) == name)
            return {"Array": what is List, "RegExp": what is Rx, "Promise": what is Promise, "Map": what is Obj and value.kind == "map", "Set": what is Obj and value.kind == "set",
                    "Buffer": what is Typed and value.name == "Buffer", "Uint8Array": what is Typed and value.bits == 8}.get(name, Thing() if not simple else False)
        return Thing()

    def e_YieldExpression(self, node: Any, f: Frame) -> Any:
        value = self.ev(node.argument, f) if node.argument is not None else UNDEF
        back = value.fields.get("%back", UNDEF) if node.delegate and type(value) is Obj and value.kind == "iterator" else UNDEF
        if f.yields is not None:
            items = self.items(value) if node.delegate else [value]
            f.yields.extend(items if items is not None else [Thing()])
            if len(f.yields) > 1000:
                raise _Enough
        return back if node.delegate else Thing() if self.is_handed_in("next") else UNDEF

    def e_AwaitExpression(self, node: Any, f: Frame) -> Any:
        return self.awaited(self.ev(node.argument, f))

    def awaited(self, value: Any) -> Any:
        rounds = 0
        while type(value) is Promise:
            while not value.done and self.jobs and rounds < 200:
                rounds += 1
                self.jobs.popleft()()
            if not value.done:
                return Thing()
            if value.failed:
                raise Thrown(value.value)
            value = value.value
        if type(value) is Obj and self.in_chain(value, "then", value) is not LACKS:
            return Thing()
        return value

    def e_MetaProperty(self, node: Any, f: Frame) -> Any:
        return f.target if node.meta.name == "new" else Thing()

    def e_ClassExpression(self, node: Any, f: Frame) -> Any:
        return self.class_(node, f)

    def class_(self, node: Any, f: Frame) -> Fn:
        above = self.ev(node.super_class, f) if node.super_class is not None else None
        made = Fn(node, f, "class", node.id.name if node.id is not None else "")
        made.parent = above
        shape = made.shape = Obj({"constructor": made}, kind="prototype", data=made)
        shape.hidden = {"constructor"}
        if above is not None:
            shape.proto = self.shape(above) if type(above) is Fn else above if type(above) is Thing else Obj(kind="known", data=above)
        self.made.append(made)
        if node.id is not None:
            self.bind(node.id, made, f)
        for one in node.body.body:
            if one.kind == "MethodDefinition" and one.value.body is not None:
                key = self.name_of(one, f)
                fn = self.function(one.value, f, "method")
                if one.method_kind == "constructor":
                    fn.home, made.node = shape, one.value
                    fn.kind = "constructor"
                    self.entered.add(one.value)                     # (the class is what is called)
                    made.fields["%new"] = fn
                    made.hidden = {"%new"}
                    continue
                home: Any = made if one.static else shape
                fn.home, fn.name = home, _known_as(key, one.method_kind)
                if type(key) is Thing:
                    continue
                key = str(key) if type(key) is int else key
                if one.method_kind in ("get", "set"):
                    self.pair(home.fields, key, one.method_kind, fn)
                else:
                    home.fields[key] = fn
                home.hidden = (home.hidden or set()) | {key}
            elif one.kind == "PropertyDefinition" and not one.static:
                made.members.append((one, self.name_of(one, f)))
        inner = Frame(f.node, f)                                    # `this` in what is static
        inner.names, inner.this = f.names, made
        for one in node.body.body:
            if one.kind == "PropertyDefinition" and one.static:
                key = self.name_of(one, f)
                self.put(made, key, self.named(one.value, key, inner) if one.value is not None else UNDEF)
            elif one.kind == "StaticBlock":
                self.ev(one.body, inner)
        return made

    def fill(self, kind: Fn, this: Any) -> None:
        """The fields that each object of a class gets"""
        if not kind.members:
            return
        inner = Frame(kind.frame.node, kind.frame)
        inner.names, inner.this, inner.args, inner.function = kind.frame.names, this, None, kind.fields.get("%new", kind.frame.function)
        for one, key in kind.members:
            value = self.named(one.value, key, inner, this if type(this) is Obj else None) if one.value is not None else UNDEF
            if type(this) is Obj and type(key) is not Thing:
                this.fields[str(key) if type(key) is int else key] = value
            else:
                self.put(this, key, value)

    # -- calls --------------------------------------------------------------------------------------------------------------

    def call(self, fn: Any, this: Any, args: Rows[Any], node: Any = None) -> Any:
        kind = type(fn)
        if kind is Fn:
            return self.enter(fn, this, args)
        if kind is Method:
            return self.done_by(fn, this, args)
        if kind is Known:
            return self.of_language(fn.name, this, args)
        if kind is Bound:
            return self.call(fn.target, fn.this, fn.args + args, node)
        if kind is Native:
            return fn.do(this, args)
        if kind is Obj and fn.kind == "proxy":
            return self.trapped(fn, "apply", [this, List(args)], lambda inner: self.call(inner, this, args, node))
        if kind is not Thing and self.guarded:
            raise Thrown(self.error("TypeError", Thing()))
        return Thing()

    def enter(self, fn: Fn, this: Any, args: Rows[Any], target: Any = UNDEF) -> Any:
        node = fn.node
        if fn.kind == "class" or node.body is None:
            return Thing()
        self.entered.add(node)
        strange = bool(args) and all(type(one) is Thing for one in args)
        deep = self.active.get(node, 0)
        if deep and strange or deep > 200:                          # (it calls itself with something of which nothing is known)
            return Thing()
        if strange:
            seen = self.unasked[node] = self.unasked.get(node, 0) + 1
            if seen > 24:
                return Thing()
        asked = self.asked
        if deep > 2 and self.since.get(node, asked) != asked:       # something unknown decided whether it goes on
            return Thing()
        self.left -= 1
        f = Frame(node, fn.frame)
        if fn.kind != "arrow":
            f.this, f.args, f.function, f.target, f.yields = this, List(args), fn, target, None
        else:
            f.yields = None
        self.active[node] = deep + 1
        before = self.since.get(node)
        self.since[node] = asked
        try:
            if getattr(node, "generator", False):
                return self.one_by_one(node, f, args)
            if node.async_:
                promise = Promise()
                try:
                    self.settled(promise, self.body(node, f, args))
                except Thrown as thrown:
                    self.settled(promise, thrown.value, True)
                return promise
            return self.body(node, f, args)
        finally:
            self.active[node] = deep
            if before is None:
                self.since.pop(node, None)
            else:
                self.since[node] = before

    def body(self, node: Any, f: Frame, args: Rows[Any]) -> Any:
        for i, param in enumerate(node.params):
            inner = param.pattern if param.kind == "Parameter" else param
            if inner.kind == "RestElement":
                self.bind(inner.argument, List(args[i:]), f)
            else:
                self.bind(param, args[i] if i < len(args) else UNDEF, f)
        if node.kind == "FunctionExpression" and node.id is not None:
            binding = self.scopes.resolve(node.id)
            at = self.holder(binding, f) if binding is not None else None
            if at is not None and binding not in at.names:
                at.names[binding] = f.function
        if node.body.kind != "BlockStatement":
            return self.ev(node.body, f)
        got = self.block(node.body.body, f)
        return got[1] if got is not None and got[0] == "return" else UNDEF

    def one_by_one(self, node: Any, f: Frame, args: Rows[Any]) -> Obj:
        """A function that yields: all that it hands out, one after the other"""
        f.yields = []
        try:
            back = self.body(node, f, args)
        except _Enough:
            back = UNDEF
        made = Obj(kind="iterator", data=iter(f.yields))
        made.fields["%back"] = back
        made.hidden = {"%back"}
        return made

    def construct(self, kind: Any, args: Rows[Any], target: Any, within: Optional[Frame] = None) -> Any:
        """new kind(...args). within: the constructor of a class below, that calls super(...args)"""
        if type(kind) is Bound:
            return self.construct(kind.target, kind.args + args, kind.target)
        if type(kind) is Fn:
            this: Any = within.this if within is not None and within.this is not UNDEF else None
            shape = self.shape(target) if type(target) is Fn else self.shape(kind)
            if kind.kind == "class":
                self.entered.add(kind.node)
                build = kind.fields.get("%new")
                if kind.parent is not None:
                    if build is None:
                        this = self.construct(kind.parent, args, target, within)
                        self.fill(kind, this)
                    else:
                        f = self.built(build, args, target)
                        this = f.this
                else:
                    this = Obj(proto=shape) if this is None else this
                    self.fill(kind, this)
                    if build is not None:
                        got = self.enter_with(build, this, args, target)
                        this = got if type(got) in (Obj, List, Fn, Thing) and got is not UNDEF and type(got) is not Thing else this
            elif kind.kind in ("arrow", "method"):
                return Thing()
            else:
                this = Obj(proto=shape) if this is None else this
                got = self.enter_with(kind, this, args, target)
                this = got if type(got) in (Obj, List, Fn, Typed) else this
            kind.last = this
            if within is not None:
                within.this = this
            return this
        made = self.of_kind(kind, args)
        if type(target) is Fn and target is not kind and type(made) in (Obj, List):
            made.proto = self.shape(target)
        elif type(target) is Fn and target is not kind:
            made = Obj(proto=self.shape(target))
            made.loose = True
        if within is not None:
            within.this = made
        return made

    def enter_with(self, fn: Fn, this: Any, args: Rows[Any], target: Any) -> Any:
        kind, fn.kind = fn.kind, "function" if fn.kind == "constructor" else fn.kind
        try:
            return self.enter(fn, this, args, target)
        finally:
            fn.kind = kind

    def built(self, build: Fn, args: Rows[Any], target: Any) -> Frame:
        """A constructor that calls super(...): `this` comes from there"""
        f = Frame(build.node, build.frame)
        f.this, f.args, f.function, f.target, f.yields = UNDEF, List(args), build, target, None
        self.entered.add(build.node)
        self.charge(1)
        self.body(build.node, f, args)
        if f.this is UNDEF:
            f.this = Obj(proto=self.shape(target) if type(target) is Fn else None)
        return f

    def of_kind(self, kind: Any, args: Rows[Any]) -> Any:
        """new Known(...)"""
        name = kind.name if type(kind) is Known else ""
        first = args[0] if args else UNDEF
        if name in ("Map", "Set", "WeakMap", "WeakSet"):
            made = Obj(kind="weak" if name[0] == "W" else name.lower(), data=Kept())
            for one in self.items(first) or () if first is not UNDEF and first is not None else ():
                key, value = (self.get(one, 0), self.get(one, 1)) if name.endswith("Map") else (one, one)
                self.keep(made, key, value)
            return made
        if name in ("Array", "Object", "Function", "RegExp") or name in _ERRORS:
            return self.of_language(name, UNDEF, args)
        if name == "ArrayBuffer" or name == "SharedArrayBuffer":
            size = self.count(first, 0)
            return Obj(kind="bytes", data=(Typed([0] * size),)) if type(size) is int and 0 <= size <= MOST_ITEMS else Thing()
        if name == "DataView":
            begin = self.count(args[1] if len(args) > 1 else UNDEF, 0)
            if type(first) is not Obj or first.kind != "bytes" or type(begin) is not int:
                return Thing()
            many = self.count(args[2] if len(args) > 2 else UNDEF, len(first.data[0].items) - begin)
            return Obj(kind="dataview", data=(first.data[0], begin, many, first)) if type(many) is int and 0 <= begin <= begin + many <= len(first.data[0].items) else Thing()
        if name in _TYPED or name == "Buffer":
            bits, signed = _TYPED.get(name, (8, False))
            if type(first) is Obj and first.kind == "bytes":
                return self.view_of(name, bits, signed, args)
            if type(first) is int:
                return Typed([0] * first, bits, signed, name) if first <= MOST_ITEMS else Thing()
            items = self.items(first)
            made = Typed([], bits, signed, name)
            made.items = [made.held(self.number(one)) for one in items or ()]
            return made if items is not None else Thing()
        if name in ("TextDecoder", "TextEncoder"):
            return Obj(kind=name[4:].lower(), data=first)
        if name == "Promise":
            promise = Promise()
            try:
                self.call(first, UNDEF, [Native(lambda this, given: self.settled(promise, given[0] if given else UNDEF)),
                                         Native(lambda this, given: self.settled(promise, given[0] if given else UNDEF, True))])
            except Thrown as thrown:
                self.settled(promise, thrown.value, True)
            return promise
        if name == "Proxy" and type(first) is not Thing and len(args) > 1 and type(args[1]) is Obj:
            return Obj(kind="proxy", data=(first, args[1]))
        if name in ("String", "Number", "Boolean"):
            return self.of_language(name, UNDEF, args)
        return Thing()

    def keep(self, table: Obj, key: Any, value: Any) -> None:
        """map.set(key, value), set.add(key): there is no -0 among the keys"""
        key, value = (0, 0 if value is key else value) if type(key) is float and not key else (key, value)
        table.data.put(self.under(key), key, value)

    @staticmethod
    def under(key: Any) -> Any:
        """By what a Map knows a key"""
        kind = type(key)
        return (str, key) if kind is str else (Big, int(key)) if kind is Big else (int, key) if kind in (int, float) and key == key else (bool, key) if kind is bool else (id(key), kind)

    # -- promises -----------------------------------------------------------------------------------------------------------

    def settled(self, promise: Promise, value: Any, failed: bool = False) -> Any:
        if promise.done:
            return UNDEF
        if type(value) is Promise and not failed:
            if not value.done:
                value.waiting.append((None, None, promise))
                return UNDEF
            failed, value = value.failed, value.value
        promise.done, promise.failed, promise.value = True, failed, value
        for good, bad, after in promise.waiting:
            self.goes_on(promise, good, bad, after)
        promise.waiting = []
        return UNDEF

    def goes_on(self, promise: Promise, good: Any, bad: Any, after: Promise) -> None:
        def job() -> None:
            does = bad if promise.failed else good
            if does is None or does is UNDEF:
                self.settled(after, promise.value, promise.failed)
                return
            try:
                self.settled(after, self.call(does, UNDEF, [promise.value]))
            except Thrown as thrown:
                self.settled(after, thrown.value, True)
        self.jobs.append(job)

    def then(self, promise: Promise, good: Any, bad: Any) -> Promise:
        after = Promise()
        if promise.done:
            self.goes_on(promise, good, bad, after)
        else:
            promise.waiting.append((good, bad, after))
        return after

    # -- methods ------------------------------------------------------------------------------------------------------------

    def done_by(self, method: Method, this: Any, args: Rows[Any]) -> Any:
        of, name = method.of, method.name
        if type(this) is Thing or of in _ITS_OWN and not _ITS_OWN[of](this):
            return Thing()
        if of == "text":
            said = self.text(this)
            return self.of_text(said, name, args) if type(said) is str else Thing()
        if of == "list" or of == "typed":
            if type(this) is not List and of == "list":
                items = self.like_a_list(this)
                if items is None or name in ("toString", "toLocaleString"):
                    return Thing()
                inner = List(items)
                self.left -= 1 + (len(items) >> 4)
                got = getattr(self, "l_" + name)(inner, args)
                if name in ("push", "pop", "shift", "unshift", "splice", "reverse", "sort", "fill"):
                    self.put_back(this, inner)
                    got = this if got is inner else got
                return got
            self.left -= 1 + (len(this.items) >> 5)
            return getattr(self, "l_" + str(name))(this, args)
        if of == "function":
            first = args[0] if args else UNDEF
            if name == "call":
                return self.call(this, first, args[1:])
            if name == "apply":
                rest = args[1] if len(args) > 1 else UNDEF
                items = [] if rest is UNDEF or rest is None else self.like_a_list(rest)
                return self.call(this, first, [Thing()] if items is None else items)
            if name == "bind":
                return Bound(this, first, args[1:])
            return self.said_by(this)
        if of == "object":
            return self.of_any(this, name, args)
        if of == "number":
            return self.of_number(this, name, args)
        if of == "bigint":
            return self.of_big(this, name, args)
        if of == "bool":
            return ("true" if this else "false") if name != "valueOf" else this
        if of == "pattern":
            return this.raw if name == "toString" else self.matched(this, args[0] if args else UNDEF, name == "test")
        if of == "promise":
            good, bad = (args + [UNDEF, UNDEF])[:2]
            if name == "finally":
                return self.then(this, Native(lambda _, given: (self.call(good, UNDEF, []), given[0])[1]), None)
            return self.then(this, good, bad) if name == "then" else self.then(this, None, good)
        if of == "iterator":
            return self.of_iterator(this, name, args)
        if of == "table":
            return getattr(self, "m_" + name)(this, args)
        if of == "bytes" and type(this) is not Obj:
            return (getattr(self, "b_" + name)(this, args) if hasattr(self, "b_" + name) else self.in_bytes(this, name, args, 0, len(this.items))) if type(this) is Typed else Thing()
        if of == "decoder":
            raw = self.raw(args[0]) if args else b""
            how = this.data if type(this.data) is str else "utf-8"
            return Thing() if raw is None else self.got(jh_jstext.function("TextDecoder.decode", [list(raw)])) if how.lower() in ("utf-8", "utf8") else Thing()
        if of == "encoder" and name == "encodeInto":
            into, said = args[1] if len(args) > 1 else UNDEF, self.text(args[0]) if args else ""
            if type(into) is not Typed or type(said) is not str:
                return Thing()
            read, out = 0, b""
            for one in joined(said):
                part = one.encode("utf-8", "replace")
                if len(out) + len(part) > len(into.items):
                    break
                read, out = read + (2 if ord(one) > 0xffff else 1), out + part
            into.items[:len(out)] = list(out)
            return Obj({"read": read, "written": len(out)})
        if of == "bytes" and type(this) is Obj:
            store, size = this.data[0], len(this.data[0].items)
            begin, end = self.place(args[0] if args else UNDEF, size, 0), self.place(args[1] if len(args) > 1 else UNDEF, size, size)
            return Obj(kind="bytes", data=(Typed(store.items[begin:end]),)) if type(begin) is int and type(end) is int else Thing()
        if of == "dataview":
            return self.in_bytes(this.data[0], name, args, this.data[1], this.data[2])
        if of == "encoder":
            said = self.text(args[0]) if args else ""
            return Typed(list(joined(said).encode("utf-8", "replace"))) if type(said) is str else Thing()
        return self.text(this) if of == "symbol" else Thing()

    def like_a_list(self, value: Any) -> Optional[Rows[Any]]:
        """{0: a, 1: b, length: 2}, arguments, a text"""
        kind = type(value)
        if kind is List or kind is Typed:
            return [UNDEF if one is HOLE else one for one in value.items]
        if kind is str:
            return list(value)
        if kind in (Obj, Fn):
            size = self.count(self.get(value, "length"))
            return [self.get(value, i) for i in range(size)] if type(size) is int and size <= 4096 else None
        return None

    def put_back(self, of: Any, changed: List) -> None:
        if type(of) is Typed:
            of.items[:] = [of.held(one if type(one) in (int, float) else Thing()) for one in changed.items[:len(of.items)]]
        if type(of) is Obj:
            for key in [k for k in of.fields if is_index(k)]:
                del of.fields[key]
            for i, one in enumerate(changed.items):
                of.fields[str(i)] = one
            of.fields["length"] = len(changed.items)

    def got(self, value: Any) -> Any:
        """What a function of jh_jstext gives, as a value of here"""
        if value is ... or type(value) is tuple:
            return Thing()
        if value is None:
            return UNDEF
        if type(value) is str:
            return self.long(value)
        if type(value) is list:
            return List([self.got(one) for one in value])
        if type(value) is dict:
            return Obj({k: self.got(v) for k, v in value.items()})
        return num(value) if type(value) in (int, float) else value

    def of_text(self, text: str, name: str, args: Rows[Any]) -> Any:
        """text.name(...args)"""
        while args and args[-1] is UNDEF:
            args = args[:-1]
        if any(type(one) is Thing for one in args):
            return Thing()
        self.left -= len(text) >> 6
        first = args[0] if args else UNDEF
        if name in ("replace", "replaceAll") and len(args) > 1 and is_function(args[1]):
            return self.replaced(text, first, args[1], name != "replace")
        if name in ("match", "matchAll", "split", "search", "replace", "replaceAll") and type(first) is Rx:
            self.charge(20 + (len(text) >> 2))
            if name in ("match", "matchAll") and not ("g" in first.raw.rpartition("/")[2] and name == "match"):
                return self.finds(first, text, name == "matchAll")
            got = jh_jstext.method(text, name, [("x", first.raw), *(self.text(one) if i or name[0] == "r" else self.number(one) for i, one in enumerate(args[1:]))])
            return None if got is None and name == "match" else self.got(got) if got != [...] else Thing()
        if name in ("includes", "startsWith", "endsWith"):
            what, at = self.text(first), self.count(args[1]) if len(args) > 1 else None
            if type(what) is Thing or type(at) is Thing or type(first) is Rx:
                return Thing()
            if name == "endsWith":
                return text[:max(0, at) if at is not None else None].endswith(what)
            at = max(0, at or 0)
            return what in text[at:] if name == "includes" else text[at:].startswith(what)
        if name == "localeCompare":
            what = self.text(first)
            return Thing() if type(what) is Thing or not (text + what).isalnum() or not (text + what).isascii() else \
                0 if text == what else (-1 if (text.lower(), text.swapcase()) < (what.lower(), what.swapcase()) else 1)
        if name in _IN_TAGS:
            tag, _, what = _IN_TAGS[name].partition(" ")
            said = self.text(first) if what else ""
            return Thing() if type(said) is Thing else "<%s%s>%s</%s>" % (tag, ' %s="%s"' % (what, said.replace('"', "&quot;")) if what else "", text, tag)
        if name in ("isWellFormed", "toWellFormed"):
            whole = joined(text)
            return not any("\ud800" <= c < "\ue000" for c in whole) if name == "isWellFormed" else halves("".join("\ufffd" if "\ud800" <= c < "\ue000" else c for c in whole))
        numbers = name in ("slice", "substring", "substr", "charAt", "at", "repeat", "charCodeAt", "codePointAt")
        given: Rows[Any] = []
        for i, one in enumerate(args):
            wants = numbers or name in ("padStart", "padEnd") and not i or name in ("indexOf", "lastIndexOf") and i
            if name == "lastIndexOf" and i:
                at = self.number(one)
                if at != at:                                        # (NaN: from the end)
                    break
            value = self.count(one) if wants else self.text(one) if type(one) is not Rx else ("x", one.raw)
            if type(value) is Thing:
                return value
            given.append(value)
        if name == "repeat":
            return self.long(text * given[0]) if given and 0 <= given[0] * len(text) <= MOST_TEXT and given[0] >= 0 else "" if not given else Thing()
        if name == "normalize" and given and given[0] not in ("NFC", "NFD", "NFKC", "NFKD"):
            return Thing()
        if name in ("indexOf", "lastIndexOf", "concat") and not given:
            given = ["undefined"] if name != "concat" else []
        if name == "split" and given and len(args) > 1:
            size = self.count(args[1])
            given = [given[0]] if type(size) is Thing else [given[0], size]
        self.charge(sum(len(one) for one in given if type(one) is str) >> 8)
        got = jh_jstext.method(text, name, given)
        if got is None and name in ("charCodeAt", "match"):
            return math.nan if name == "charCodeAt" else None
        return self.got(got) if got != [...] else Thing()

    def replaced(self, text: str, what: Any, by: Any, every: bool) -> Any:
        """text.replace(what, (found, ...) => ...)"""
        if type(what) is Rx:
            self.charge(20 + (len(text) >> 2))
            pattern = jh_jstext.pattern_of(("x", what.raw), text)
            every = "g" in what.raw.rpartition("/")[2]
        else:
            said = self.text(what)
            pattern = jh_patterns.plain(said, "js") if type(said) is str else None
        if pattern is None:
            return Thing()
        out, at = [], 0
        for m in pattern.each(text):
            given = [UNDEF if one is None else one for one in m.groups] + [m.begin, text]
            if pattern.names:
                given.append(Obj({name: UNDEF if m.groups[i] is None else m.groups[i] for name, i in pattern.names.items()}))
            said = self.text(self.call(by, UNDEF, given))
            if type(said) is Thing:
                return said
            out += [text[at:m.begin], said]
            at = m.end
            if not every:
                break
        return self.long("".join(out) + text[at:])

    def found(self, m: Any, pattern: Any, text: str) -> List:
        got = List([UNDEF if one is None else one for one in m.groups])
        got.fields = {"index": m.begin, "input": text, "groups": Obj({name: UNDEF if m.groups[i] is None else m.groups[i] for name, i in pattern.names.items()}, kind="null")
                      if pattern.names else UNDEF}
        return got

    def finds(self, rx: Rx, text: str, every: bool) -> Any:
        """text.match(/.../), text.matchAll(/.../g)"""
        pattern = jh_jstext.pattern_of(("x", rx.raw), text)
        if pattern is None:
            return Thing()
        if every:
            out = []
            for m in pattern.each(text):
                self.charge(1)
                out.append(self.found(m, pattern, text))
            return Obj(kind="iterator", data=iter(out))
        first = pattern.first(text)
        return None if first is None else self.found(first, pattern, text)

    def matched(self, rx: Rx, value: Any, only: bool) -> Any:
        """rx.exec(value), rx.test(value)"""
        text = self.text(value)
        if type(text) is Thing:
            return text
        flags = rx.raw.rpartition("/")[2]
        goes_on = "g" in flags or "y" in flags
        self.charge(20 + (len(text) >> 2))
        pattern = jh_jstext.pattern_of(("x", rx.raw[:len(rx.raw) - len(flags)] + flags.replace("y", "")), text)
        if pattern is None:
            rx.last = Thing() if goes_on else rx.last
            return Thing()
        begin = rx.last if goes_on else 0
        if type(begin) is not int:
            return Thing()
        if begin and pattern.letters is None:
            hit = pattern.made.search(text, begin) if begin <= len(text) else None
            m = None if hit is None else jh_patterns.Match(hit.start(), hit.end(), [hit.group(), *hit.groups()])
        else:
            m = next((one for one in pattern.each(text) if one.begin >= begin), None)
        if m is not None and "y" in flags and m.begin != begin:
            m = None
        if goes_on:
            rx.last = 0 if m is None else m.end
        return m is not None if only else None if m is None else self.found(m, pattern, text)

    def of_number(self, number: Any, name: str, args: Rows[Any]) -> Any:
        number = self.number(number)
        first = args[0] if args else UNDEF
        if name == "valueOf" or type(number) is Thing:
            return number
        if name == "toString":
            base = self.count(first, 10)
            if type(base) is Thing:
                return base
            if not 2 <= base <= 36:
                return self.no_number("RangeError")
            return in_figures(number) if base == 10 else self.got(jh_jstext.in_radix(number, [base])) if type(number) is int else Thing()
        if name == "toFixed":
            size = self.count(first)
            if type(size) is not int:
                return Thing()
            if not 0 <= size <= 100:
                return self.no_number("RangeError")
            return in_figures(number) if number != number or abs(number) >= 1e21 else in_places(number, size)
        return Thing()

    def of_big(self, number: Any, name: str, args: Rows[Any]) -> Any:
        """101n.toString(36)"""
        if type(number) is not Big:
            return self.no_number() if type(number) is not Thing else number
        base = self.count(args[0] if args else UNDEF, 10)
        if name == "valueOf" or type(base) is Thing:
            return number if name == "valueOf" else base
        if not 2 <= base <= 36:
            return self.no_number("RangeError")
        if base == 10:
            return str(number)
        rest, said = abs(int(number)), []
        while rest:
            rest, one = divmod(rest, base)
            said.append("0123456789abcdefghijklmnopqrstuvwxyz"[one])
        return "-" * (number < 0) + ("".join(reversed(said)) or "0")

    def of_any(self, this: Any, name: str, args: Rows[Any]) -> Any:
        first = args[0] if args else UNDEF
        if name == "isPrototypeOf":
            at = first
            for _ in range(50):
                at = self.above(at) if at is not None and (type(at) in (Obj, Known, List, Typed, Rx, Promise) or is_function(at)) else None
                if at is None or type(at) is Thing:
                    return Thing() if at is not None else False
                if at is this or type(at) is Known and type(this) is Known and at.name == this.name:
                    return True
            return Thing()
        if name == "toLocaleString":
            if type(this) is List:
                rows = ["" if one in (None, UNDEF, HOLE) else self.text(self.call(self.get(one, name), one, [])) for one in this.items]
                return self.put_in_a_row(",", rows) if all(type(one) is str for one in rows) else Thing()
            return self.text(this) if type(this) not in (int, float, Big, Typed) else Thing()
        if name[:2] == "__":
            if type(this) is not Obj or type(first) is Thing:
                return Thing()
            key = str(self.as_key(first)) if type(self.as_key(first)) is int else self.as_key(first)
            if name[2] == "l":
                at = this
                while type(at) is Obj and key not in at.fields and at.proto is not None:
                    at = at.proto
                got = at.fields.get(key) if type(at) is Obj else Thing()
                return (got.get if name == "__lookupGetter__" else got.set) or UNDEF if type(got) is Pair else UNDEF if got is None or type(at) is Obj else got
            old = this.fields.get(key)
            old = old if type(old) is Pair else Pair()
            does = args[1] if len(args) > 1 else UNDEF
            this.fields[key] = Pair(does, old.set) if name == "__defineGetter__" else Pair(old.get, does)
            return UNDEF
        if name in ("hasOwnProperty", "propertyIsEnumerable"):
            key = self.as_key(first)
            return False if name[0] == "p" and key == "length" and type(this) in (str, List) else self.owns(this, key)
        if name == "valueOf":
            return this
        if name == "toString":
            kind = type(this)
            if kind is Obj and this.kind in _UNTOLD:
                return Thing()
            tag = self.in_chain(this, _SYMBOLS["toStringTag"], this) if kind is Obj else (this.fields or {}).get(_SYMBOLS["toStringTag"]) if kind is List else LACKS
            if type(tag) in (str, Thing):
                return "[object " + tag + "]" if type(tag) is str else tag
            return "[object " + ("Undefined" if this is UNDEF else "Null" if this is None else "String" if kind is str else "Number" if kind in (int, float) else "BigInt" if kind is Big else
                                 "Boolean" if kind is bool else "Array" if kind is List else "RegExp" if kind is Rx else "Function" if is_function(this) else
                                 (this.name if this.name != "Buffer" else "Uint8Array") if kind is Typed else "Promise" if kind is Promise else {"error": "Error", "map": "Map", "set": "Set"}.get(getattr(this, "kind", ""), "Object")) + "]"
        return Thing()

    def owns(self, of: Any, key: Any) -> Any:
        kind = type(of)
        if kind is Thing or type(key) is Thing:
            return Thing()
        if kind is Rx:
            return key == "lastIndex"
        if kind is Bound and key in of.fields:
            return True
        if kind in (Fn, Bound, Native, Method) and key in ("name", "length", "prototype"):
            return key != "prototype" or kind is Fn and (of.kind == "class" or of.kind == "function" and getattr(of.node, "kind", "") != "ArrowFunctionExpression")
        if kind in (List, Typed, str):
            size = len(of) if kind is str else len(of.items)
            return key == "length" or (type(key) is int or is_index(key)) and int(key) < size or kind is not str and bool(of.fields) and key in of.fields
        key = str(key) if type(key) is int else key
        return key in of.fields if kind in (Obj, Fn) else key in self.added.get(of.name, {}) or Thing() if kind is Known else False

    def of_iterator(self, this: Obj, name: str, args: Rows[Any]) -> Any:
        if name == "next":
            got = next(this.data, LACKS)
            self.left -= 1
            return Obj({"value": this.fields.pop("%back", UNDEF), "done": True}) if got is LACKS else Obj({"value": got, "done": False})
        if name in ("return", "throw"):
            this.data = iter(())
            return Obj({"value": args[0] if args else UNDEF, "done": True})
        if name == "take" or name == "drop":
            many = self.count(args[0] if args else UNDEF, 0)
            rest = self.taken(this, many) if type(many) is int else None
            return Thing() if rest is None else Obj(kind="iterator", data=iter(rest)) if name == "take" else this
        rest = self.taken(this)
        if name == "toArray":
            return List(rest)
        got = getattr(self, "l_" + name)(List(rest), args)
        return Obj(kind="iterator", data=iter(got.items)) if name in ("map", "filter", "flatMap") else got

    # -- lists --------------------------------------------------------------------------------------------------------------

    def place(self, value: Any, size: int, default: int) -> Any:
        """A place counted from the begin, or below 0 from the end"""
        at = self.count(value, default)
        return at if type(at) is Thing else max(0, size + at) if at < 0 else min(at, size)

    def like(self, a: List, items: Rows[Any]) -> List:
        """A new list of the same kind"""
        if type(a) is Typed:
            made: List = Typed(items, a.bits, a.signed, a.name)
        else:
            made = List(items)
            made.proto = a.proto
        return made

    def l_push(self, a: List, args: Rows[Any]) -> Any:
        a.items.extend(args)
        if len(a.items) > MOST_ITEMS:
            raise Stop
        return len(a.items)

    def l_pop(self, a: List, args: Rows[Any]) -> Any:
        return self.plain(a.items.pop()) if a.items else UNDEF

    def l_shift(self, a: List, args: Rows[Any]) -> Any:
        return self.plain(a.items.pop(0)) if a.items else UNDEF

    def l_unshift(self, a: List, args: Rows[Any]) -> Any:
        a.items[:0] = args
        if len(a.items) > MOST_ITEMS:
            raise Stop
        return len(a.items)

    def l_splice(self, a: List, args: Rows[Any]) -> Any:
        size = len(a.items)
        begin = self.place(args[0] if args else UNDEF, size, 0)
        many = size if len(args) < 2 else self.count(args[1])
        if type(begin) is Thing or type(many) is Thing:
            return Thing()
        end = begin + max(0, min(many, size - begin)) if args else begin
        cut = a.items[begin:end]
        a.items[begin:end] = args[2:]
        return self.like(a, cut)

    def l_toSpliced(self, a: List, args: Rows[Any]) -> Any:
        made = List(list(a.items))
        self.l_splice(made, args)
        return made

    def l_slice(self, a: List, args: Rows[Any]) -> Any:
        begin = self.place(args[0] if args else UNDEF, len(a.items), 0)
        end = self.place(args[1] if len(args) > 1 else UNDEF, len(a.items), len(a.items))
        return Thing() if type(begin) is Thing or type(end) is Thing else self.like(a, a.items[begin:end])

    def l_subarray(self, a: List, args: Rows[Any]) -> Any:
        """(What is written there is not seen in the list that it is a part of)"""
        made, begin = self.l_slice(a, args), self.place(args[0] if args else UNDEF, len(a.items), 0)
        if type(made) is Typed and type(a) is Typed and type(begin) is int:
            made.fields = {"%buffer": self.of_typed(a, "buffer"), "%offset": begin * (a.bits // 8)}
        return made

    def l_concat(self, a: List, args: Rows[Any]) -> Any:
        out = list(a.items)
        for one in args:
            out += one.items if type(one) is List else [one]
        return List(out) if len(out) <= MOST_ITEMS else Thing()

    def l_join(self, a: List, args: Rows[Any]) -> Any:
        by = self.text(args[0]) if args and args[0] is not UNDEF else ","
        if a in self.joining:                                       # (a list that holds itself)
            return ""
        self.joining.append(a)
        try:
            said = ["" if one is None or one is UNDEF or one is HOLE else one if type(one) is str else self.text(one) for one in a.items]
        finally:
            self.joining.pop()
        if type(by) is Thing or any(type(one) is Thing for one in said):
            return Thing()
        return self.put_in_a_row(by, said)

    def l_toString(self, a: List, args: Rows[Any]) -> Any:
        return self.l_join(a, [])

    def l_reverse(self, a: List, args: Rows[Any]) -> Any:
        a.items.reverse()
        return a

    def l_toReversed(self, a: List, args: Rows[Any]) -> Any:
        return self.like(a, a.items[::-1])

    def l_sort(self, a: List, args: Rows[Any]) -> Any:
        items = [one for one in a.items if one is not UNDEF and one is not HOLE]
        rest = [one for one in a.items if one is UNDEF] + [one for one in a.items if one is HOLE]
        self.charge(len(items))
        by = args[0] if args else UNDEF
        if by is not UNDEF:
            def order(x: Any, y: Any) -> int:
                got = self.number(self.call(by, UNDEF, [x, y]))
                return 0 if type(got) is Thing or got != got or not got else 1 if got > 0 else -1
            if len(items) < 64:
                in_a_row(items, order)
            else:
                items.sort(key=cmp_to_key(order))
        elif type(a) is Typed:
            items.sort()
        else:
            said = [self.text(one) for one in items]
            if any(type(one) is Thing for one in said):
                return a
            items = [one for _, _, one in sorted(((s, i, one) for i, (s, one) in enumerate(zip(said, items))), key=lambda t: (t[0], t[1]))]
        a.items[:] = items + rest
        return a

    def l_toSorted(self, a: List, args: Rows[Any]) -> Any:
        return self.l_sort(self.like(a, list(a.items)), args)

    def l_with(self, a: List, args: Rows[Any]) -> Any:
        at = self.count(args[0]) if args else 0
        made = self.like(a, list(a.items))
        if type(at) is int and -len(a.items) <= at < len(a.items):
            made.items[at] = args[1] if len(args) > 1 else UNDEF
            return made
        return Thing()

    def l_fill(self, a: List, args: Rows[Any]) -> Any:
        size = len(a.items)
        begin, end = self.place(args[1] if len(args) > 1 else UNDEF, size, 0), self.place(args[2] if len(args) > 2 else UNDEF, size, size)
        if type(begin) is int and type(end) is int:
            value = args[0] if args else UNDEF
            for i in range(begin, end):
                a.items[i] = a.held(self.number(value)) if type(a) is Typed else value
        return a

    def l_at(self, a: List, args: Rows[Any]) -> Any:
        at = self.count(args[0]) if args else 0
        return at if type(at) is Thing else self.plain(a.items[at]) if -len(a.items) <= at < len(a.items) else UNDEF

    def l_indexOf(self, a: List, args: Rows[Any]) -> Any:
        what = args[0] if args else UNDEF
        if type(what) is Thing:
            return next((i for i, one in enumerate(a.items) if one is what), Thing())
        begin = self.place(args[1], len(a.items), 0) if len(args) > 1 else 0
        return next((i for i in range(begin if type(begin) is int else 0, len(a.items)) if self.same(a.items[i], what)), -1)

    def l_lastIndexOf(self, a: List, args: Rows[Any]) -> Any:
        what = args[0] if args else UNDEF
        return Thing() if type(what) is Thing or len(args) > 1 else next((i for i in range(len(a.items) - 1, -1, -1) if self.same(a.items[i], what)), -1)

    def l_includes(self, a: List, args: Rows[Any]) -> Any:
        what = args[0] if args else UNDEF
        return Thing() if type(what) is Thing else any(self.same(self.plain(one), what) or one != one and what != what for one in a.items)

    def rounds(self, a: List, args: Rows[Any], holes: bool = False) -> Iterable[Tuple[int, Any, Any]]:
        """What a function gives for each item that was there at first, as it is by then"""
        by, this = args[0] if args else UNDEF, args[1] if len(args) > 1 else UNDEF
        for i in range(len(a.items)):
            one = a.items[i] if i < len(a.items) else HOLE
            if one is not HOLE or holes:
                one = self.plain(one)
                yield i, one, self.call(by, this, [one, i, a])

    def l_forEach(self, a: List, args: Rows[Any]) -> Any:
        for _ in self.rounds(a, args):
            pass
        return UNDEF

    def l_map(self, a: List, args: Rows[Any]) -> Any:
        out: Rows[Any] = [HOLE] * len(a.items)
        for i, _, got in self.rounds(a, args):
            if i < len(out):
                out[i] = got if type(a) is not Typed else a.held(self.number(got))
        return self.like(a, out)

    def l_filter(self, a: List, args: Rows[Any]) -> Any:
        return self.like(a, [one for _, one, got in self.rounds(a, args) if self.truthy(got)])

    def l_flatMap(self, a: List, args: Rows[Any]) -> Any:
        out: Rows[Any] = []
        for _, _, got in self.rounds(a, args):
            out += got.items if type(got) is List else [got]
        return List(out)

    def l_flat(self, a: List, args: Rows[Any]) -> Any:
        deep = self.count(args[0] if args else UNDEF, 1)

        def flat(items: Rows[Any], more: int) -> Rows[Any]:
            out: Rows[Any] = []
            for one in items:
                self.left -= 1
                if one is not HOLE:
                    out += flat(one.items, more - 1) if type(one) is List and more > 0 else [one]
            return out
        return List(flat(a.items, deep)) if type(deep) is int else Thing()

    def l_some(self, a: List, args: Rows[Any]) -> Any:
        return any(self.truthy(got) for _, _, got in self.rounds(a, args))

    def l_every(self, a: List, args: Rows[Any]) -> Any:
        return all(self.truthy(got) for _, _, got in self.rounds(a, args))

    def l_find(self, a: List, args: Rows[Any]) -> Any:
        return next((one for _, one, got in self.rounds(a, args, True) if self.truthy(got)), UNDEF)

    def l_findIndex(self, a: List, args: Rows[Any]) -> Any:
        return next((i for i, _, got in self.rounds(a, args, True) if self.truthy(got)), -1)

    def from_the_end(self, a: List, args: Rows[Any]) -> Any:
        by = args[0] if args else UNDEF
        return next(((i, self.plain(a.items[i])) for i in range(len(a.items) - 1, -1, -1) if self.truthy(self.call(by, UNDEF, [self.plain(a.items[i]), i, a]))), (-1, UNDEF))

    def l_findLast(self, a: List, args: Rows[Any]) -> Any:
        return self.from_the_end(a, args)[1]

    def l_findLastIndex(self, a: List, args: Rows[Any]) -> Any:
        return self.from_the_end(a, args)[0]

    def reduced(self, a: List, args: Rows[Any], places: Rows[int]) -> Any:
        by = args[0] if args else UNDEF
        places = [i for i in places if a.items[i] is not HOLE]
        if len(args) > 1:
            value = args[1]
        elif places:
            value = a.items[places.pop(0)]
        else:
            return Thing()
        for i in places:
            if i < len(a.items) and a.items[i] is not HOLE:         # (what has been taken out meanwhile is left out)
                value = self.call(by, UNDEF, [value, a.items[i], i, a])
        return value

    def l_reduce(self, a: List, args: Rows[Any]) -> Any:
        return self.reduced(a, args, list(range(len(a.items))))

    def l_reduceRight(self, a: List, args: Rows[Any]) -> Any:
        return self.reduced(a, args, list(range(len(a.items) - 1, -1, -1)))

    def l_keys(self, a: List, args: Rows[Any]) -> Any:
        return Obj(kind="iterator", data=self.along(a, lambda i: i))

    def l_values(self, a: List, args: Rows[Any]) -> Any:
        return Obj(kind="iterator", data=self.along(a, lambda i: self.plain(a.items[i])))

    def l_entries(self, a: List, args: Rows[Any]) -> Any:
        return Obj(kind="iterator", data=self.along(a, lambda i: List([i, self.plain(a.items[i])])))

    def l_copyWithin(self, a: List, args: Rows[Any]) -> Any:
        size = len(a.items)
        to, begin, end = (self.place(args[i] if len(args) > i else UNDEF, size, d) for i, d in enumerate((0, 0, size)))
        if any(type(one) is Thing for one in (to, begin, end)):
            return Thing()
        part = a.items[begin:end][:size - to]
        a.items[to:to + len(part)] = part
        return a

    # -- bytes --------------------------------------------------------------------------------------------------------------

    def raw(self, value: Any) -> Optional[bytes]:
        return bytes(value.items) if type(value) is Typed and value.bits == 8 and not value.signed and all(type(one) is int for one in value.items) else None

    def of_typed(self, of: Typed, key: str) -> Any:
        """What lists of bytes have more than lists; None for nothing"""
        wide = of.bits // 8
        if key in ("byteLength", "BYTES_PER_ELEMENT"):
            return len(of.items) * wide if key == "byteLength" else wide
        if key in ("buffer", "parent", "byteOffset", "offset") and (key != "parent" and key != "offset" or of.name == "Buffer"):
            if of.fields is None or "%buffer" not in of.fields:
                store = Typed(of.items) if wide == 1 and not of.signed else Typed([one >> 8 * i & 255 for one in of.items for i in range(wide)]) if all(type(one) is int for one in of.items) else None
                of.fields = {**(of.fields or {}), "%buffer": Thing() if store is None else Obj(kind="bytes", data=(store,)), "%offset": 0}
            return of.fields["%offset" if key in ("byteOffset", "offset") else "%buffer"]
        if of.name == "Buffer" and (key[:4] == "read" or key[:5] == "write") and _IN_BYTES_RE.fullmatch(key):
            return Method("bytes", key)
        if of.name == "Buffer" and key[-5:] == "Slice" and key[:-5] in ("ascii", "base64", "base64url", "latin1", "hex", "ucs2", "utf8"):
            return Native(lambda this, args: self.b_toString(of, [key[:-5], *args]))
        if key in ("toHex", "toBase64") and of.name == "Uint8Array":
            raw = self.raw(of)
            return Native(lambda this, args: Thing() if raw is None or args else self.shown(raw, key[2:].lower()))
        return None

    def view_of(self, name: str, bits: int, signed: bool, args: Rows[Any]) -> Any:
        """new Uint8Array(buffer, begin, many): the same bytes, when they are as wide"""
        store = args[0].data[0].items
        begin, many = self.count(args[1] if len(args) > 1 else UNDEF, 0), args[2] if len(args) > 2 else UNDEF
        wide = bits // 8
        many = self.count(many, (len(store) - begin) // wide if type(begin) is int else 0)
        if type(begin) is not int or type(many) is not int or not 0 <= begin <= begin + many * wide <= len(store) or not all(type(one) is int for one in store):
            return Thing()
        made = Typed([], bits, signed, name)
        made.items = store if wide == 1 and not signed and not begin and many == len(store) else \
            [made.held(sum(one << 8 * j for j, one in enumerate(store[i:i + wide]))) for i in range(begin, begin + many * wide, wide)]
        made.fields = {"%buffer": args[0], "%offset": begin}
        return made

    def in_bytes(self, a: Typed, name: str, args: Rows[Any], base: int, size: int) -> Any:
        """buffer.readUInt16BE(at), writeUInt8(value, at), new DataView(buffer).getUint16(at, little)"""
        found = _IN_BYTES_RE.fullmatch(name)
        assert found is not None
        does, is_big, plain, bits, order = found.groups()
        put, view = does in ("write", "set"), does in ("get", "set")
        given = list(args)
        value = given.pop(1 if view and put and len(given) > 1 else 0) if put and given else UNDEF
        at = self.count(given.pop(0) if given else UNDEF, 0)
        wide = self.count(given.pop(0) if given else UNDEF, 0) if bits is None else int(bits) // 8
        little = order == "LE" if not view else self.truthy(given[0]) if given else False
        if type(at) is not int or type(wide) is not int or type(value) is Thing or type(little) is not bool:
            return Thing()
        if not 0 <= at <= at + wide <= size or not 0 < wide <= 8:
            return self.no_number("RangeError")
        if put:
            number = value if type(value) is Big else self.number(value)
            if type(number) not in (int, Big) and not (type(number) is float and math.isfinite(number)):
                return Thing()
            raw = [int(number) >> 8 * i & 255 for i in range(wide)]
            a.items[base + at:base + at + wide] = raw if little else raw[::-1]
            return UNDEF if view else at + wide
        row = a.items[base + at:base + at + wide]
        if not all(type(one) is int for one in row):
            return Thing()
        got = sum(one << 8 * i for i, one in enumerate(row if little else row[::-1]))
        got -= 1 << 8 * wide if not plain and got >> 8 * wide - 1 else 0
        return Big(got) if is_big else got

    def b_copy(self, a: Typed, args: Rows[Any]) -> Any:
        """a.copy(into, at, begin, end)"""
        into = args[0] if args else UNDEF
        at, begin, end = (self.count(args[i] if len(args) > i else UNDEF, d) for i, d in ((1, 0), (2, 0), (3, len(a.items))))
        if a.name != "Buffer" or type(into) is not Typed or not all(type(one) is int and one >= 0 for one in (at, begin, end)):
            return Thing()
        part = a.items[begin:end][:max(0, len(into.items) - at)]
        into.items[at:at + len(part)] = part
        return len(part)

    def b_compare(self, a: Typed, args: Rows[Any]) -> Any:
        one, other = self.raw(a), self.raw(args[0]) if args else None
        return Thing() if one is None or other is None or len(args) > 1 or a.name != "Buffer" else (one > other) - (one < other)

    def b_toJSON(self, a: Typed, args: Rows[Any]) -> Any:
        return Obj({"type": "Buffer", "data": List(list(a.items))}) if a.name == "Buffer" else Thing()

    def b_indexOf(self, a: Typed, args: Rows[Any]) -> Any:
        """buffer.indexOf('b')"""
        what, raw = args[0] if args else UNDEF, self.raw(a)
        if a.name != "Buffer" or type(what) is int:
            return self.l_indexOf(a, [what & 255, *args[1:]] if a.name == "Buffer" else args)
        what = joined(what).encode("utf-8", "replace") if type(what) is str else self.raw(what)
        begin = self.count(args[1] if len(args) > 1 else UNDEF, 0)
        return raw.find(what, begin) if raw is not None and what is not None and type(begin) is int and len(args) < 3 else Thing()

    def b_includes(self, a: Typed, args: Rows[Any]) -> Any:
        got = self.b_indexOf(a, args)
        return got >= 0 if type(got) is int else Thing()

    def b_fill(self, a: Typed, args: Rows[Any]) -> Any:
        """buffer.fill('ab')"""
        if a.name != "Buffer" or not args or type(args[0]) is not str:
            return self.l_fill(a, args)
        raw = joined(args[0]).encode("utf-8", "replace")
        if len(args) > 1 or not raw:
            return Thing()
        a.items[:] = [raw[i % len(raw)] for i in range(len(a.items))]
        return a

    def b_toString(self, a: Typed, args: Rows[Any]) -> Any:
        raw = self.raw(a)
        if a.name != "Buffer":
            return self.l_join(a, [])
        if raw is None or any(type(one) is Thing for one in args):
            return Thing()
        begin, end = self.count(args[1] if len(args) > 1 else UNDEF, 0), self.count(args[2] if len(args) > 2 else UNDEF, len(raw))
        return self.shown(raw[begin:end], args[0] if args and args[0] is not UNDEF else "utf8")

    def shown(self, raw: bytes, how: Any) -> Any:
        try:
            return self.long(jh_jstext._shown(raw, jh_jstext._code(self.text(how))))
        except (jh_jstext.Unknown, ValueError, LookupError):
            return Thing()

    def b_set(self, a: Typed, args: Rows[Any]) -> Any:
        items, at = self.items(args[0]) if args else None, self.count(args[1] if len(args) > 1 else UNDEF)
        if items is not None and type(at) is int and at + len(items) <= len(a.items):
            a.items[at:at + len(items)] = [a.held(self.number(one)) for one in items]
        return UNDEF

    def b_write(self, a: Typed, args: Rows[Any]) -> Any:
        said, at = self.text(args[0]) if args else UNDEF, self.count(args[1] if len(args) > 1 else UNDEF)
        if type(said) is str and type(at) is int:
            raw = joined(said).encode("utf-8", "replace")[:max(0, len(a.items) - at)]
            a.items[at:at + len(raw)] = list(raw)
            return len(raw)
        return Thing()

    def b_equals(self, a: Typed, args: Rows[Any]) -> Any:
        return a.items == args[0].items if args and type(args[0]) is Typed else Thing()

    # -- Map and Set --------------------------------------------------------------------------------------------------------

    def m_get(self, a: Obj, args: Rows[Any]) -> Any:
        key = args[0] if args else UNDEF
        got = a.data.get(self.under(key))
        return got[1] if got is not None else Thing() if type(key) is Thing else UNDEF

    def m_set(self, a: Obj, args: Rows[Any]) -> Any:
        key = args[0] if args else UNDEF
        self.keep(a, key, args[1] if len(args) > 1 else UNDEF)
        return a

    def m_add(self, a: Obj, args: Rows[Any]) -> Any:
        key = args[0] if args else UNDEF
        if self.under(key) not in a.data:
            self.keep(a, key, key)
        return a

    def m_has(self, a: Obj, args: Rows[Any]) -> Any:
        key = args[0] if args else UNDEF
        return self.under(key) in a.data or type(key) is Thing and Thing()

    def m_delete(self, a: Obj, args: Rows[Any]) -> Any:
        return a.data.take(self.under(args[0] if args else UNDEF))

    @staticmethod
    def can(what: str, name: str) -> bool:
        """Has a Map, a Set, a WeakMap this method?"""
        return name in ("has", "delete") or name in ("get", "set", "getOrInsert") and what != "set" or name == "add" and what != "map" or \
            what != "weak" and (name in ("clear", "forEach", "keys", "values", "entries") or what == "set" and name not in ("get", "set", "getOrInsert"))

    def m_getOrInsert(self, a: Obj, args: Rows[Any]) -> Any:
        key = args[0] if args else UNDEF
        if type(key) is not Thing and self.under(key) not in a.data:
            self.keep(a, key, args[1] if len(args) > 1 else UNDEF)
        return self.m_get(a, args)

    def with_set(self, a: Obj, args: Rows[Any], do: Callable[[Kept, Kept], Any]) -> Any:
        """one.union(other)"""
        other = args[0] if args else UNDEF
        if type(other) is not Obj or other.kind not in ("map", "set"):
            return Thing() if type(other) in (Thing, Obj) else self.no_number()
        self.left -= len(a.data) + len(other.data) >> 2
        got = do(a.data, other.data)
        if type(got) is bool:
            return got
        made = Obj(kind="set", data=Kept())
        for key in got:
            self.keep(made, key, key)
        return made

    def m_union(self, a: Obj, args: Rows[Any]) -> Any:
        return self.with_set(a, args, lambda one, other: [k for k, _ in (*one.values(), *other.values())])

    def m_intersection(self, a: Obj, args: Rows[Any]) -> Any:
        return self.with_set(a, args, lambda one, other: [k for u, (k, _) in one.items() if u in other] if len(one) <= len(other) else [k for u, (k, _) in other.items() if u in one])

    def m_difference(self, a: Obj, args: Rows[Any]) -> Any:
        return self.with_set(a, args, lambda one, other: [k for u, (k, _) in one.items() if u not in other])

    def m_symmetricDifference(self, a: Obj, args: Rows[Any]) -> Any:
        return self.with_set(a, args, lambda one, other: [*(k for u, (k, _) in one.items() if u not in other), *(k for u, (k, _) in other.items() if u not in one)])

    def m_isSubsetOf(self, a: Obj, args: Rows[Any]) -> Any:
        return self.with_set(a, args, lambda one, other: all(u in other for u in one))

    def m_isSupersetOf(self, a: Obj, args: Rows[Any]) -> Any:
        return self.with_set(a, args, lambda one, other: all(u in one for u in other))

    def m_isDisjointFrom(self, a: Obj, args: Rows[Any]) -> Any:
        return self.with_set(a, args, lambda one, other: not any(u in other for u in one))

    def m_clear(self, a: Obj, args: Rows[Any]) -> Any:
        a.data.clear()
        return UNDEF

    def m_forEach(self, a: Obj, args: Rows[Any]) -> Any:
        for key, value in a.data.through():
            self.call(args[0] if args else UNDEF, UNDEF, [value, key, a])
        return UNDEF

    def m_keys(self, a: Obj, args: Rows[Any]) -> Any:
        return Obj(kind="iterator", data=(k for k, _ in a.data.through()))

    def m_values(self, a: Obj, args: Rows[Any]) -> Any:
        return Obj(kind="iterator", data=(v for _, v in a.data.through()))

    def m_entries(self, a: Obj, args: Rows[Any]) -> Any:
        return Obj(kind="iterator", data=(List([k, v]) for k, v in a.data.through()))

    # -- what the language has ----------------------------------------------------------------------------------------------

    def of_language(self, name: str, this: Any, args: Rows[Any]) -> Any:
        """name(...args)"""
        first = args[0] if args else UNDEF
        does = _DOES.get(name)
        if does is not None:
            return does(self, first, args)
        if name in _BY_TEXT:
            said = [self.text(one) for one in args if one is not UNDEF]
            if not said or any(type(one) is Thing for one in said):
                return Thing()
            if name == "parseInt" and len(said) > 1:
                base = self.count(args[1])
                said = [said[0], base] if type(base) is int else said[:1]
            got = jh_jstext.function(name, said)
            got = math.nan if got is None else self.got(got)
            if type(got) in (int, float) and abs(got) > 1 << 53 and len(said) > 1 and said[1] not in (2, 4, 8, 10, 16, 32):
                return Thing()                                      # (how it is rounded is left to each engine)
            return got
        if name.startswith("Math."):
            return self.maths(name[5:], args)
        if name.startswith("path.") or name.startswith("path.posix."):
            what = name.rpartition(".")[2]
            return self.got(jh_jstext.path(what, args[:1] if what == "basename" and args[1:2] == [UNDEF] else args))
        if name in _TYPED or name in _ERRORS:
            return self.of_kind(Known(name), args) if name in _TYPED else self.error(name, self.text(first) if first is not UNDEF else "")
        return Thing()

    def maths(self, name: str, args: Rows[Any]) -> Any:
        given = [self.number(one) for one in args]
        if any(type(one) is Thing for one in given) or name == "random":
            return Thing()
        try:
            if name in ("max", "min"):
                if not given or any(one != one for one in given):
                    return math.nan if given else -math.inf if name == "max" else math.inf
                got = (max if name == "max" else min)(given)
                return signed(got, (all if name == "max" else any)(below(one) for one in given if not one)) if not got else got
            a, b = (given + [math.nan, math.nan])[:2]
            if name == "pow":
                return self.reckon("**", a, b)
            if a != a:
                return a
            if name in ("floor", "ceil", "trunc", "round", "abs", "sign"):
                if type(a) is float and not math.isfinite(a):
                    return abs(a) if name == "abs" else math.copysign(1, a) if name == "sign" else a
                return signed(num({"floor": math.floor, "ceil": math.ceil, "trunc": math.trunc, "round": lambda x: math.floor(x + 0.5), "abs": abs,
                                   "sign": lambda x: (x > 0) - (x < 0)}[name](a)), below(a) and name != "abs")
            if name == "imul":
                return to_int32(to_int32(a) * to_int32(b))
            if name == "clz32":
                return 32 - (to_int32(a) & 0xffffffff).bit_length()
            if name in ("sqrt", "log", "log2", "log10", "exp", "sin", "cos", "tan", "atan", "cbrt", "hypot", "fround"):
                return num(math.sqrt(a)) if name == "sqrt" and a >= 0 else num(math.log2(a)) if name == "log2" and a > 0 else \
                    num(math.log10(a)) if name == "log10" and a > 0 else Thing()
        except (ValueError, OverflowError):
            return math.nan
        return Thing()

    def poured_into(self, first: Any, args: Rows[Any]) -> Any:
        """Object.assign"""
        for one in args[1:]:
            if type(one) is Thing:
                if type(first) is Obj:
                    first.loose = True
            elif one is not None and one is not UNDEF:
                for key in self.names_in(one):
                    self.put(first, key, self.get(one, key))
        return first

    def described(self, of: Any, key: Any, how: Any) -> Any:
        """Object.defineProperty"""
        key = self.as_key(key)
        if type(how) is not Obj or type(key) is Thing:
            return of
        key = str(key) if type(key) is int and type(of) not in (List, Typed) else key
        if "get" in how.fields or "set" in how.fields:
            fields = of.fields if type(of) in (Obj, Fn, Bound) else self.added.setdefault(of.name, {}) if type(of) is Known else None
            self.shaped = self.shaped or type(of) is Known and of.name[-10:] == ".prototype"
            if fields is not None:
                fields[key] = Pair(how.fields.get("get"), how.fields.get("set"))
        else:
            value = self.get(how, "value")
            if type(of) in (Obj, Fn):
                of.fields[key] = value
            else:
                self.put(of, key, value)
        if type(of) in (Obj, Fn):
            of.hidden = of.hidden or set()
            if self.get(how, "enumerable") is True:
                of.hidden.discard(key)
            else:
                of.hidden.add(key)
        return of

    def all_of(self, first: Any, what: str) -> Any:
        """Object.keys, values, entries"""
        if type(first) is Thing or type(first) is Known and first.name in (_WHOLE, "process"):
            return Thing()
        names = self.names_in(first)
        return List([key if what == "keys" else self.get(first, key) if what == "values" else List([key, self.get(first, key)]) for key in names])

    def owned(self, first: Any, signs: bool = False) -> Any:
        """Object.getOwnPropertyNames; Reflect.ownKeys names those that are symbols too"""
        if type(first) is Known:
            return List([Thing(), *(k for k in self.looked_for if "." not in k)]) if first.name == _WHOLE else Thing()
        return Thing() if type(first) is Thing else List(self.names_in(first, hidden=True) + (["length"] if type(first) in (List, str) else []) +
                                                            ([one for one in first.fields if type(one) is Sym] if signs and type(first) is Obj else []))

    def in_a_list(self, first: Any, args: Rows[Any]) -> Any:
        """Array.from"""
        by = args[1] if len(args) > 1 else UNDEF
        if type(first) is Obj and first.kind in ("object", "frozen") and self.in_chain(first, _ITERATOR, first) is LACKS:
            size = self.count(self.get(first, "length"))
            items: Optional[Rows[Any]] = [self.get(first, i) for i in range(size)] if type(size) is int and size <= MOST_ITEMS else None
        else:
            items = self.items(first)
        if items is None:
            return Thing()
        return List(items) if by is UNDEF else List([self.call(by, UNDEF, [one, i]) for i, one in enumerate(items)])

    def buffer(self, first: Any, args: Rows[Any]) -> Any:
        """Buffer.from"""
        if type(first) is str:
            how = args[1] if len(args) > 1 and args[1] is not UNDEF else "utf8"
            try:
                return Typed(list(jh_jstext._held(first, jh_jstext._code(self.text(how)))), name="Buffer")
            except (jh_jstext.Unknown, ValueError, LookupError, TypeError):
                return Thing()
        items = self.like_a_list(first)
        made = Typed([], name="Buffer")
        made.items = [made.held(self.number(one)) for one in items or ()]
        return made if items is not None else Thing()

    def put_together(self, first: Any) -> Any:
        """Buffer.concat"""
        items = self.items(first)
        if items is None or any(type(one) is not Typed for one in items):
            return Thing()
        return Typed([x for one in items for x in one.items], name="Buffer")

    def copied(self, value: Any, deep: int = 0) -> Any:
        """structuredClone"""
        self.charge(1)
        kind = type(value)
        if deep > 40:
            return Thing()
        if kind is List:
            return List([self.copied(one, deep + 1) for one in value.items])
        if kind is Obj and value.kind in ("object", "frozen"):
            return Obj({k: self.copied(self.get(value, k), deep + 1) for k in self.names_in(value)})
        if kind is Obj and value.kind in ("map", "set"):
            made = Obj(kind=value.kind, data=Kept())
            for k, v in value.data.values():
                k, v = self.copied(k, deep + 1), self.copied(v, deep + 1)
                made.data.put(self.under(k), k, v)
            return made
        return Thing() if is_function(value) else value

    def in_json(self, value: Any, deep: int = 0) -> Any:
        """JSON.stringify without spaces; None for what it leaves out"""
        self.charge(1)
        kind = type(value)
        if kind is Obj or kind is List:
            own = self.get(value, "toJSON") if kind is Obj else UNDEF
            if type(own) is Fn:
                value = self.call(own, value, [])
                kind = type(value)
        if kind is str:
            self.charge(len(value) >> 8)
            if value.isascii():
                return json.dumps(value, ensure_ascii=False)
            self.charge(len(value) >> 3)
            out = ['"']
            for c in joined(value):
                out.append({'"': '\\"', "\\": "\\\\", "\n": "\\n", "\r": "\\r", "\t": "\\t", "\b": "\\b", "\f": "\\f"}.get(c) or
                           ("\\u%04x" % ord(c) if c < " " or "\ud800" <= c < "\ue000" else halves(c)))
            return "".join(out) + '"'
        if kind in (int, float):
            return in_figures(value) if math.isfinite(value) else "null"
        if kind is bool or value is None:
            return "null" if value is None else "true" if value else "false"
        if kind is Thing or deep > 40:
            return Thing()
        if value is UNDEF or value is HOLE or is_function(value) or kind is Sym:
            return None
        if kind is List:
            parts = [self.in_json(one, deep + 1) or "null" for one in value.items]
            return Thing() if any(type(one) is Thing for one in parts) else "[" + ",".join(parts) + "]"
        pairs = [(self.in_json(key), self.in_json(self.get(value, key), deep + 1)) for key in (self.names_in(value) if kind is Obj and value.kind not in ("map", "set") else ())]
        if any(type(one) is Thing for pair in pairs for one in pair):
            return Thing()
        return "{" + ",".join(k + ":" + v for k, v in pairs if v is not None) + "}"

    def written(self, first: Any, args: Rows[Any]) -> Any:
        if len(args) > 1 and args[1] not in (None, UNDEF):
            return Thing()
        got = self.in_json(first)
        if got is None or type(got) is Thing or len(args) < 3:
            return UNDEF if got is None else got
        return Thing()

    def by_time(self, args: Rows[Any], again: bool) -> Any:
        """setTimeout, setInterval"""
        number = len(self.timers) + len(self.gone) + 1000 + self.left
        if args and is_function(args[0]):
            wait = self.number(args[1]) if len(args) > 1 else 0
            wait = wait if type(wait) in (int, float) and wait == wait else 1
            self.timers.append((max(1, wait), number, args[0], args[2:], again))
            if again:
                self.gap[number] = max(1, wait)
        return number

    def ends(self, first: Any) -> Any:
        if type(first) is int:
            self.gone.add(first)
        return UNDEF

    def all_done(self, first: Any, how: str) -> Any:
        """Promise.all"""
        items = self.items(first)
        promise = Promise()
        if items is None:
            return promise
        out: Rows[Any] = []
        failed: Rows[Any] = []
        for one in items:
            try:
                got = self.awaited(one)
                out.append(Obj({"status": "fulfilled", "value": got}) if how == "allSettled" else got)
            except Thrown as thrown:
                if how in ("all", "race"):
                    self.settled(promise, thrown.value, True)
                    return promise
                if how == "any":                                    # (the first that goes well)
                    failed.append(thrown.value)
                    continue
                out.append(Obj({"status": "rejected", "reason": thrown.value}))
            if how in ("race", "any"):
                break
        if how == "any" and not out:
            error = self.error("AggregateError", "All promises were rejected")
            error.fields["errors"] = List(failed)
            self.settled(promise, error, True)
        else:
            self.settled(promise, List(out) if how in ("all", "allSettled") else out[0] if out else Thing())
        return promise

    def promise_of(self, value: Any, failed: bool = False) -> Any:
        if type(value) is Promise and not failed:
            return value
        promise = Promise()
        self.settled(promise, value, failed)
        return promise

    # -- statements ---------------------------------------------------------------------------------------------------------

    def block(self, body: Iterable[Any], f: Frame) -> Any:
        """The statements one after the other. What it gives: None, or how it was left: (break, label), (continue, label), (return, value)"""
        self.hoist(body, f)
        for one in body:
            try:
                got = self.ev(one, f)
            except (Thrown, _Enough):
                raise
            except Stop:
                self.go_on()
                continue
            except RecursionError:
                self.whole = False
                continue
            except Exception:                                       # (one statement that went wrong here does not take the rest with it)
                self.faulty = True
                continue
            if type(got) is tuple:
                return got
        return None

    def e_BlockStatement(self, node: Any, f: Frame) -> Any:
        return self.block(node.body, f)

    def e_ExpressionStatement(self, node: Any, f: Frame) -> Any:
        self.ev(node.expression, f)

    def e_EmptyStatement(self, node: Any, f: Frame) -> Any:
        return None
    e_DebuggerStatement = e_ImportDeclaration = e_InterfaceDeclaration = e_TypeAliasDeclaration = e_Type = e_EmptyStatement
    e_FunctionDeclaration = e_ExportAllDeclaration = e_NamespaceExportDeclaration = e_EmptyStatement

    def e_VariableDeclaration(self, node: Any, f: Frame) -> Any:
        for one in node.declarations:
            if one.init is not None:
                self.bind(one.id, self.named(one.init, one.id.name if one.id.kind == "Identifier" else "", f), f)
            elif node.declaration_kind != "var":
                self.bind(one.id, UNDEF, f)

    def e_ClassDeclaration(self, node: Any, f: Frame) -> Any:
        self.class_(node, f)

    def e_EnumDeclaration(self, node: Any, f: Frame) -> Any:
        made, count = Obj(), -1
        for one in node.members:
            name = self.as_key(self.ev(one.id, f)) if one.computed else one.id.value if one.id.kind == "Literal" else one.id.name
            value = self.ev(one.init, f) if one.init is not None else count + 1
            count = value if type(value) is int else count
            if type(name) is str:
                made.fields[name] = value
                if type(value) is int:
                    made.fields[str(value)] = name
        self.bind(node.id, made, f)

    def e_ModuleDeclaration(self, node: Any, f: Frame) -> Any:
        if node.body is not None:
            self.ev(node.body, f)

    def e_ExportNamedDeclaration(self, node: Any, f: Frame) -> Any:
        if node.declaration is not None:
            self.ev(node.declaration, f)

    def e_ExportDefaultDeclaration(self, node: Any, f: Frame) -> Any:
        one = node.declaration
        if one is not None and not (one.kind == "FunctionDeclaration" and one.id is not None):
            if one.kind == "FunctionDeclaration":
                self.function(one, f)
            elif one.kind == "ClassDeclaration":
                self.class_(one, f)
            else:
                self.ev(one, f)

    def e_ExportAssignment(self, node: Any, f: Frame) -> Any:
        self.ev(node.expression, f)

    def e_ReturnStatement(self, node: Any, f: Frame) -> Any:
        return "return", self.ev(node.argument, f) if node.argument is not None else UNDEF

    def e_ThrowStatement(self, node: Any, f: Frame) -> Any:
        raise Thrown(self.ev(node.argument, f))

    def e_BreakStatement(self, node: Any, f: Frame) -> Any:
        return _BREAK if node.label is None else ("break", node.label.name)

    def e_ContinueStatement(self, node: Any, f: Frame) -> Any:
        return _NEXT if node.label is None else ("continue", node.label.name)

    def e_LabeledStatement(self, node: Any, f: Frame) -> Any:
        name = node.label.name
        self.labels = (*self.labels, name)
        try:
            got = self.ev(node.body, f)
        finally:
            self.labels = ()
        return None if got == ("break", name) else got

    labels: Tuple[str, ...] = ()

    def e_IfStatement(self, node: Any, f: Frame) -> Any:
        if self.truthy(self.ev(node.test, f)):
            return self.ev(node.consequent, f)
        return self.ev(node.alternate, f) if node.alternate is not None else None

    def loop(self, node: Any, f: Frame, rounds: Iterable[Callable[[Frame], bool]]) -> Any:
        """Each of `rounds` makes the names of a round ready and says whether there is one"""
        labels, self.labels = self.labels, ()
        fresh = node in self.fresh
        least = self.left - max(4000, self.left // 3)
        asked, unsure = self.asked, 0
        for ready in rounds:
            if fresh:
                inner = Frame(node, f.up if f.node is node else f)
                inner.names = {one: value for one, value in f.names.items() if one.scope.node is node} if f.node is node else {}      # (not what its body declares)
                inner.this, inner.args, inner.function, inner.yields, inner.target = f.this, f.args, f.function, f.yields, f.target
                f = inner
            if not ready(f):
                return None
            got = self.ev(node.body, f)
            if got is not None and type(got) is tuple:
                if got[0] == "break" and got[1] is None:
                    return None
                if not (got[0] == "continue" and (got[1] is None or got[1] in labels)):
                    return got
            if self.asked != asked:
                asked, unsure = self.asked, unsure + 1
                if unsure > MOST_ASKED:
                    return None
            if self.left < least:                                   # it would go on for ever, or nearly so
                self.whole = False
                return None
        return None

    def goes_on_while(self, node: Any, before: Optional[Callable[[Frame], Any]] = None, first: bool = False) -> Iterable[Callable[[Frame], bool]]:
        """while (test) ...: when nobody knows the test, it is gone through once or twice"""
        count = unknown = 0

        def ready(f: Frame) -> bool:
            nonlocal unknown
            if count > 1 and before is not None:
                before(f)
            if node.test is None or first and count == 1:
                return True
            value = self.ev(node.test, f)
            if type(value) is Thing:
                unknown += 1
                return self.choose(value) and unknown < 3
            return self.truthy(value)
        while True:
            count += 1
            yield ready

    def e_WhileStatement(self, node: Any, f: Frame) -> Any:
        return self.loop(node, f, self.goes_on_while(node))

    def e_DoWhileStatement(self, node: Any, f: Frame) -> Any:
        return self.loop(node, f, self.goes_on_while(node, first=True))

    def e_ForStatement(self, node: Any, f: Frame) -> Any:
        if node in self.fresh:
            inner = Frame(node, f)
            f = inner
        if node.init is not None:
            self.ev(node.init, f)
        return self.loop(node, f, self.goes_on_while(node, (lambda f: self.ev(node.update, f)) if node.update is not None else None))

    def over(self, node: Any, f: Frame, items: Optional[Iterable[Any]]) -> Any:
        """for (left of items)"""
        target = node.left.declarations[0].id if node.left.kind == "VariableDeclaration" else node.left
        if items is None:                                           # (nobody knows what is in there: one of it, or nothing)
            items = [Thing()] if self.decide() else []

        def ready(one: Any) -> Callable[[Frame], bool]:
            def begin(f: Frame) -> bool:
                self.bind(target, one, f)
                return True
            return begin
        return self.loop(node, f, (ready(one) for one in items))

    def e_ForOfStatement(self, node: Any, f: Frame) -> Any:
        value = self.ev(node.right, f)
        items: Any = self.live(value)
        if items is None:
            items = self.items(value)
        got = self.over(node, f, (self.awaited(one) for one in items) if items is not None and node.await_ else items)
        if type(value) is Obj and value.kind == "iterator" and "%back" in value.fields:
            value.data, value.fields["%back"] = iter(()), UNDEF     # (what a function yields comes to its end with the loop)
        return got

    def e_ForInStatement(self, node: Any, f: Frame) -> Any:
        value = self.ev(node.right, f)
        if value is None or value is UNDEF:
            return None
        if type(value) is Thing or type(value) is Known:
            return self.over(node, f, None)

        def names() -> Iterable[Any]:
            for key in self.names_in(value, True):
                at = int(key) if type(value) in (List, Typed) and is_index(key) else -1
                if value.items[at] is not HOLE if 0 <= at < len(getattr(value, "items", ())) else at < 0 and (type(value) is not Obj or value.proto is not None or key in value.fields):
                    yield key                                       # (what has been taken out since is not gone through)
        return self.over(node, f, names())

    def e_SwitchStatement(self, node: Any, f: Frame) -> Any:
        value = self.ev(node.discriminant, f)
        begin = None
        for i, one in enumerate(node.cases):
            if one.test is None:
                continue
            got = self.reckon("===", value, self.ev(one.test, f))
            if self.truthy(got):
                begin = i
                break
        if begin is None:
            begin = next((i for i, one in enumerate(node.cases) if one.test is None), None)
        labels, self.labels = self.labels, ()
        for one in node.cases[begin:] if begin is not None else ():
            got = self.block(one.consequent, f)
            if got is not None:
                return None if got == _BREAK else got
        return None

    def e_TryStatement(self, node: Any, f: Frame) -> Any:
        got: Any = None
        caught = node.handler is not None
        self.guarded += caught
        try:
            got = self.ev(node.block, f)
        except Thrown as thrown:
            self.guarded -= caught
            caught, held = False, node.handler is not None
            if not held:
                if node.finalizer is not None:
                    last = self.ev(node.finalizer, f)
                    if last is not None:
                        return last
                raise
            got = self.handled(node, thrown.value, f)
        finally:
            self.guarded -= caught
        if node.handler is not None and node.handler not in self.entered:
            self.unneeded = self.unneeded or not self.pattern
        if node.handler is not None and node.handler not in self.entered and self.pattern % 2:      # (and once as if something had gone wrong)
            self.entered.add(node.handler)
            other = self.handled(node, Thing(), f)
            got = got if got is not None else other
        if node.finalizer is not None:
            last = self.ev(node.finalizer, f)
            got = last if last is not None else got
        return got

    def handled(self, node: Any, value: Any, f: Frame) -> Any:
        self.entered.add(node.handler)
        try:
            if node.handler.param is not None:
                self.bind(node.handler.param, value, f)
            return self.ev(node.handler.body, f)
        except Thrown:
            if node.finalizer is not None:
                last = self.ev(node.finalizer, f)
                if last is not None:
                    return last
            raise

    def e_WithStatement(self, node: Any, f: Frame) -> Any:
        self.ev(node.object, f)
        return self.ev(node.body, f)


class _Enough(Exception):
    """A function has handed out so many values that more are not needed"""


def _in_bits(run: Script, first: Any, args: Rows[Any], signs: bool) -> Any:
    """BigInt.asIntN(8, 200n)"""
    bits, value = run.count(first), run.simple(args[1], "number") if len(args) > 1 else Thing()
    value = run.no_number() if type(value) in (int, float) else run.as_big(value)
    if type(bits) is Thing or type(value) is Thing or not 0 <= bits <= MOST_BITS:
        return Thing()
    value = int(value) & (1 << bits) - 1
    return big(value - (1 << bits) if signs and bits and value >> bits - 1 else value)


def _of_text(run: Script, first: Any, args: Rows[Any]) -> Any:
    return run.text(first) if args else ""


def _of_array(run: Script, first: Any, args: Rows[Any]) -> Any:
    if len(args) == 1 and type(first) is int:
        return List([HOLE] * first) if 0 <= first <= MOST_ITEMS else Thing()
    return List(list(args)) if not (len(args) == 1 and type(first) is Thing) else Thing()


def _codes(run: Script, args: Rows[Any], name: str) -> Any:
    given = [run.number(one) for one in args]
    if any(type(one) is Thing for one in given):
        return Thing()
    try:
        return run.long("".join(chr(int(one) & 0xffff if math.isfinite(one) else 0) for one in given) if name == "String.fromCharCode" else
                        halves("".join(chr(int(one)) for one in given)))
    except (ValueError, OverflowError):
        return Thing()


def _frozen(run: Script, first: Any, args: Rows[Any]) -> Any:
    if type(first) is Obj and first.kind == "object":
        first.kind = "frozen"
    return first


def _made_like(run: Script, first: Any, args: Rows[Any]) -> Obj:
    made = Obj(proto=first, kind="null" if first is None else "object")
    if len(args) > 1 and type(args[1]) is Obj:
        for key in run.names_in(args[1]):
            run.described(made, key, run.get(args[1], key))
    return made


def _is(run: Script, a: Any, b: Any) -> bool:
    if type(a) in (int, float) and type(b) in (int, float):
        return bool(a != a and b != b or a == b and (a or below(a) == below(b)))
    return run.same(a, b)


def _set_proto(run: Script, first: Any, args: Rows[Any]) -> Any:
    if type(first) in (Obj, List) and len(args) > 1:
        first.proto = args[1]
    elif type(first) is Fn and len(args) > 1:
        first.parent = args[1]
    return first


def _all_described(run: Script, first: Any, args: Rows[Any]) -> Any:
    for key in run.names_in(args[1]) if len(args) > 1 else ():
        run.described(first, key, run.get(args[1], key))
    return first


def _from_pairs(run: Script, first: Any) -> Any:
    made = Obj()
    for one in run.items(first) or ():
        run.put(made, run.as_key(run.get(one, 0)), run.get(one, 1))
    return made if type(first) is not Thing else Thing()


def _by_key(run: Script, first: Any, args: Rows[Any], how: str) -> Any:
    """Reflect.get, set, has, deleteProperty; Object.hasOwn"""
    key = run.as_key(args[1]) if len(args) > 1 else "undefined"
    if how == "get":
        return run.get(first, key)
    if how == "set":
        run.put(first, key, args[2] if len(args) > 2 else UNDEF)
        return True
    if how == "delete":
        run.remove(first, key)
        return True
    return run.has(first, key) if how == "has" else run.owns(first, key)


def _described(run: Script, first: Any, args: Rows[Any]) -> Any:
    """Object.getOwnPropertyDescriptor"""
    key = run.as_key(args[1]) if len(args) > 1 else "undefined"
    fields = first.fields if type(first) in (Obj, Fn) else None
    got = fields.get(key) if fields else None
    if type(got) is Pair:
        return Obj({"get": got.get or UNDEF, "set": got.set or UNDEF, "enumerable": True, "configurable": True})
    owned = run.owns(first, key)
    if owned is not True and type(first) is not Known:
        return UNDEF if owned is False else Thing()
    plain = type(first) is not Obj or first.kind != "frozen" and not (first.hidden and key in first.hidden)     # (what defineProperty said of it is not kept)
    return Obj({"value": run.get(first, key), "writable": plain or Thing(), "enumerable": plain or Thing(), "configurable": plain or Thing()})


def _pattern(run: Script, first: Any, args: Rows[Any]) -> Any:
    flags = run.text(args[1]) if len(args) > 1 and args[1] is not UNDEF else first.raw.rpartition("/")[2] if type(first) is Rx else ""
    said = first.raw[1:].rpartition("/")[0] if type(first) is Rx else run.text(first) if first is not UNDEF else "(?:)"
    if type(flags) is Thing or type(said) is Thing:
        return Thing()
    return Rx("/" + (re.sub(r"(?<!\\)((?:\\\\)*)/", r"\1\\/", said) or "(?:)") + "/" + flags)


def _parsed(run: Script, first: Any, args: Rows[Any]) -> Any:
    said = run.text(first)
    if type(said) is Thing or len(args) > 1 and is_function(args[1]):
        return Thing()
    got = jh_jstext.function("JSON.parse", [said])
    if got is ...:
        if run.guarded:
            raise Thrown(run.error("SyntaxError", Thing()))
        return Thing()

    def shown(value: Any) -> Any:
        return List([shown(one) for one in value]) if type(value) is list else Obj({k: shown(v) for k, v in value.items()}) if type(value) is dict else \
            num(value) if type(value) in (int, float) else value
    return shown(got)


def _symbol(run: Script, first: Any, args: Rows[Any]) -> Any:
    return run.added.setdefault("%symbols", {}).setdefault(first if type(first) is str else "", Sym("Symbol(%s)" % (first if type(first) is str else "")))


_DOES: Dict[str, Callable[[Script, Any, Rows[Any]], Any]] = {
    "String": _of_text, "Array": _of_array, "Array.of": lambda run, first, args: List(list(args)), "Array.from": lambda run, first, args: run.in_a_list(first, args),
    "Array.isArray": lambda run, first, args: Thing() if type(first) is Thing else type(first) is List or type(first) is Known and first.name == "Array.prototype",
    "Number": lambda run, first, args: num(int(value)) if type(value := run.simple(first, "number")) is Big else run.number(value) if args else 0,
    "BigInt": lambda run, first, args: run.as_big(first),
    "BigInt.asUintN": lambda run, first, args: _in_bits(run, first, args, False), "BigInt.asIntN": lambda run, first, args: _in_bits(run, first, args, True),
    "Boolean": lambda run, first, args: run.truthy(first),
    "Object": lambda run, first, args: Obj() if first is UNDEF or first is None else first,
    "String.fromCharCode": lambda run, first, args: _codes(run, args, "String.fromCharCode"),
    "String.fromCodePoint": lambda run, first, args: _codes(run, args, "String.fromCodePoint"),
    "String.raw": lambda run, first, args: run.long("".join(x if type(x) is str else "" for i, one in enumerate(run.like_a_list(run.get(first, "raw")) or ())
                                                            for x in (one, run.text(args[i + 1]) if i + 1 < len(args) and i + 1 < len(run.like_a_list(run.get(first, "raw")) or ()) else "")))
    if not any(type(one) is Thing for one in args) else Thing(),
    "isNaN": lambda run, first, args: Thing() if type(run.number(first)) is Thing else run.number(first) != run.number(first),
    "Number.isNaN": lambda run, first, args: Thing() if type(first) is Thing else type(first) is float and first != first,
    "isFinite": lambda run, first, args: Thing() if type(run.number(first)) is Thing else math.isfinite(run.number(first)),
    "Number.isInteger": lambda run, first, args: Thing() if type(first) is Thing else type(first) is int,
    "parseFloat": lambda run, first, args: Thing() if type(run.text(first)) is Thing else
    (lambda m: num(float(m.group())) if m else math.nan)(_DECIMAL_RE.match(run.text(first).lstrip(BLANK))),
    "Object.keys": lambda run, first, args: run.all_of(first, "keys"), "Object.values": lambda run, first, args: run.all_of(first, "values"),
    "Object.entries": lambda run, first, args: run.all_of(first, "entries"), "Object.getOwnPropertyNames": lambda run, first, args: run.owned(first),
    "Reflect.ownKeys": lambda run, first, args: run.owned(first, True), "Object.assign": lambda run, first, args: run.poured_into(first, args),
    "Object.create": _made_like, "Object.freeze": _frozen, "Object.seal": lambda run, first, args: first,
    "Object.preventExtensions": lambda run, first, args: first, "Object.isFrozen": lambda run, first, args: True if type(first) is Obj and first.kind == "frozen" else Thing(),
    "Object.defineProperty": lambda run, first, args: run.described(first, args[1] if len(args) > 1 else UNDEF, args[2] if len(args) > 2 else UNDEF),
    "Reflect.defineProperty": lambda run, first, args: bool(run.described(first, args[1] if len(args) > 1 else UNDEF, args[2] if len(args) > 2 else UNDEF)) or True,
    "Object.defineProperties": lambda run, first, args: _all_described(run, first, args),
    "Object.fromEntries": lambda run, first, args: _from_pairs(run, first), "Object.getPrototypeOf": lambda run, first, args: run.above(first),
    "Reflect.getPrototypeOf": lambda run, first, args: run.above(first), "Object.setPrototypeOf": _set_proto, "Reflect.setPrototypeOf": lambda run, first, args: bool(_set_proto(run, first, args)) or True,
    "Object.is": lambda run, first, args: Thing() if any(type(one) is Thing for one in args) else _is(run, first, args[1] if len(args) > 1 else UNDEF),
    "Object.hasOwn": lambda run, first, args: _by_key(run, first, args, "own"), "Object.getOwnPropertyDescriptor": _described, "Reflect.getOwnPropertyDescriptor": _described,
    "Reflect.get": lambda run, first, args: _by_key(run, first, args, "get"), "Reflect.set": lambda run, first, args: _by_key(run, first, args, "set"),
    "Reflect.has": lambda run, first, args: _by_key(run, first, args, "has"), "Reflect.deleteProperty": lambda run, first, args: _by_key(run, first, args, "delete"),
    "Reflect.apply": lambda run, first, args: run.call(first, args[1] if len(args) > 1 else UNDEF, (run.like_a_list(args[2]) if len(args) > 2 else []) or []),
    "Reflect.construct": lambda run, first, args: run.construct(first, (run.like_a_list(args[1]) if len(args) > 1 else []) or [], args[2] if len(args) > 2 else first),
    "JSON.parse": _parsed, "JSON.stringify": lambda run, first, args: run.written(first, args), "RegExp": _pattern, "structuredClone": lambda run, first, args: run.copied(first),
    "Symbol": lambda run, first, args: Sym("Symbol(%s)" % (first if type(first) is str else "")), "Symbol.for": _symbol,
    "Buffer.from": lambda run, first, args: run.buffer(first, args), "Buffer": lambda run, first, args: run.buffer(first, args),
    "Buffer.alloc": lambda run, first, args: Thing() if len(args) > 1 and type(args[1]) is not int else Typed([args[1] & 255 if len(args) > 1 else 0] * first, name="Buffer") if type(first) is int and first <= MOST_ITEMS else Thing(),
    "Buffer.compare": lambda run, first, args: run.b_compare(first, args[1:]) if type(first) is Typed else Thing(),
    "ArrayBuffer.isView": lambda run, first, args: type(first) is Typed or type(first) is Obj and first.kind == "dataview" if type(first) is not Thing else Thing(),
    "Buffer.concat": lambda run, first, args: run.put_together(first), "Buffer.byteLength": lambda run, first, args: len(joined(first).encode("utf-8", "replace")) if type(first) is str else Thing(),
    "Uint8Array.from": lambda run, first, args: run.of_kind(Known("Uint8Array"), [run.in_a_list(first, args)]), "Uint8Array.of": lambda run, first, args: run.of_kind(Known("Uint8Array"), [List(list(args))]),
    "require": lambda run, first, args: run.module(first) if type(first) is str else Thing(), "process.mainModule.require": lambda run, first, args: run.module(first) if type(first) is str else Thing(),
    "module.require": lambda run, first, args: run.module(first) if type(first) is str else Thing(), "process.getBuiltinModule": lambda run, first, args: run.module(first) if type(first) is str else Thing(),
    "module.createRequire": lambda run, first, args: Known("require"), "util.promisify": lambda run, first, args: first,
    "setTimeout": lambda run, first, args: run.by_time(args, False), "setInterval": lambda run, first, args: run.by_time(args, True), "setImmediate": lambda run, first, args: run.by_time([first, 0, *args[1:]], False),
    "requestAnimationFrame": lambda run, first, args: run.by_time([first, 16], False), "clearTimeout": lambda run, first, args: run.ends(first), "clearInterval": lambda run, first, args: run.ends(first),
    "queueMicrotask": lambda run, first, args: run.jobs.append(lambda: run.call(first, UNDEF, [])) or UNDEF, "process.nextTick": lambda run, first, args: run.jobs.append(lambda: run.call(first, UNDEF, args[1:])) or UNDEF,
    "Promise.resolve": lambda run, first, args: run.promise_of(first), "Promise.reject": lambda run, first, args: run.promise_of(first, True),
    **{"Promise." + name: (lambda run, first, args, name=name: run.all_done(first, name)) for name in ("all", "allSettled", "race", "any")},
    **{"console." + name: (lambda run, first, args: UNDEF) for name in ("log", "error", "warn", "info", "debug")},
    "Map.groupBy": lambda run, first, args: Thing(),
}
