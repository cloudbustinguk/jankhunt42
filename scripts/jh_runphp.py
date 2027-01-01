"""What a PHP file does with the values it holds itself: jh_run, for PHP. Loops with a counter, arrays filled by place, references, classes and
closures are worked out in their order, as far as everything about them is known.

Nothing of the file is run. The tree of the small parser (jh_wordparse) is gone through with own functions on texts, numbers and arrays; no
road leads from here to a file, a process or the network. A text is what it is to PHP: a row of bytes, one letter for each (jh_phptext).
What comes from elsewhere is a Thing, of which nothing is known but what the file itself puts into it."""
from __future__ import annotations

import hashlib
import json
import math
import re
import sys
import zlib
from typing import Any, Callable, Dict, Iterable, Iterator, List as Rows, Optional, Set, Tuple
from urllib.parse import quote

import jh_jsparse
import jh_patterns
import jh_phptext
from jh_run import MANY_ITEMS, MOST_ASKED, MOST_ITEMS, MOST_TEXT, Known, Run, Stop, Thing, Thrown
from jh_texts import Either, as_bytes

_FUNCTIONS = frozenset(("FunctionDeclaration", "FunctionExpression", "ArrowFunctionExpression"))
_CLASSES = frozenset(("ClassDeclaration", "ClassExpression"))
_SUPERS = frozenset(("$_GET", "$_POST", "$_COOKIE", "$_FILES", "$_SERVER", "$_REQUEST", "$_ENV", "$_SESSION", "$GLOBALS", "$argv", "$argc", "$http_response_header"))
_KEY_RE = re.compile(r"0|-?[1-9][0-9]{0,18}")
_NUMBER_RE = re.compile(r"[ \t\n\r\v\f]*([+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?)([ \t\n\r\v\f]*)")
_MOST_YIELDS = 1000
_WHOLE = 1 << 63

# the classes that PHP has: name, the one above, what kind of thing it is
_KINDS: Dict[str, Tuple[str, str, str]] = {name.lower(): (name, above, "exception") for above, names in (
    ("", ("Exception", "Error")), ("exception", ("ErrorException", "RuntimeException", "LogicException", "JsonException")),
    ("logicexception", ("InvalidArgumentException", "DomainException", "LengthException", "OutOfRangeException", "BadFunctionCallException")),
    ("badfunctioncallexception", ("BadMethodCallException",)),
    ("runtimeexception", ("OutOfBoundsException", "RangeException", "OverflowException", "UnderflowException", "UnexpectedValueException")),
    ("error", ("TypeError", "ValueError", "ArithmeticError", "AssertionError", "UnhandledMatchError")), ("typeerror", ("ArgumentCountError",)), ("arithmeticerror", ("DivisionByZeroError",)),
) for name in names}
_KINDS.update({"stdclass": ("stdClass", "", "plain"), "arrayobject": ("ArrayObject", "", "array"), "arrayiterator": ("ArrayIterator", "", "array"),
               "spldoublylinkedlist": ("SplDoublyLinkedList", "", "row"), "splqueue": ("SplQueue", "spldoublylinkedlist", "row"), "splstack": ("SplStack", "spldoublylinkedlist", "stack"),
               "splobjectstorage": ("SplObjectStorage", "", "storage"), "splfixedarray": ("SplFixedArray", "", "fixed"), "closure": ("Closure", "", "closure"),
               "generator": ("Generator", "", "generator"), "reflectionfunction": ("ReflectionFunction", "", "reflection"), "reflectionmethod": ("ReflectionMethod", "", "reflection"),
               "reflectionclass": ("ReflectionClass", "", "reflection"), "reflectionobject": ("ReflectionObject", "reflectionclass", "reflection")})
_MEANS = {"exception": ("throwable", "stringable"), "array": ("iteratoraggregate", "traversable", "arrayaccess", "countable"), "row": ("iterator", "traversable", "countable", "arrayaccess"),
          "stack": ("iterator", "traversable", "countable", "arrayaccess"), "storage": ("countable", "iterator", "traversable", "arrayaccess"),
          "fixed": ("iteratoraggregate", "traversable", "arrayaccess", "countable"), "generator": ("iterator", "traversable")}


class _Nothing:
    __slots__ = ()


LACKS = _Nothing()                                                  # there is no such name


class Many(Rows[Any]):
    """Arguments of which nobody knows how many there are: f(...$x)"""

    __slots__ = ()


class Ended(Exception):
    """exit"""


class _Enough(Exception):
    """A generator has given more than anybody will ask for"""


class Cell:
    """What two names hold together: $a = &$b"""
    __slots__ = ("value",)

    def __init__(self, value: Any = None) -> None:
        self.value = value


_refs: Callable[[Any], int] = getattr(sys, "getrefcount", lambda one: 0)


def _holders(items: Dict[Any, Any]) -> Rows[int]:
    return [_refs(one) if type(one) is Cell else 0 for one in items.values()]


def _alone(items: Dict[Any, Any]) -> Set[Any]:
    """The places where a Cell stands that nobody else holds. In PHP that is a value again as soon as the array is copied. It counts who
    holds one, and so does Python: how much one that is only there comes to is asked in the same way, before and after"""
    while any([type(one) is Cell for one in items.values()]):
        once = {None: Cell()}
        before, many = _holders(once), _holders(items)
        if before == _holders(once):
            return {k for k, n in zip(items, many) if 0 < n <= before[0]}
    return set()


class Arr:
    """An array. It is a value: when somebody else holds it too (shared) it is copied before it is changed. loose: there is more in it than
    this file says"""
    __slots__ = ("items", "next", "shared", "loose", "at")

    def __init__(self, items: Optional[Dict[Any, Any]] = None, next_: Optional[int] = None) -> None:
        self.items: Dict[Any, Any] = {} if items is None else items
        self.next = (1 + max((k for k in self.items if type(k) is int), default=-1)) if next_ is None else next_
        self.shared = self.loose = False
        self.at = 0

    def push(self, value: Any) -> None:
        self.items[self.next] = value
        self.next += 1

    def set(self, key: Any, value: Any) -> None:
        """This item, and not what a name holds together with the one before"""
        self.items[key] = value
        if type(key) is int and key >= self.next:
            self.next = key + 1

    def values(self) -> Rows[Any]:
        return [one.value if type(one) is Cell else one for one in self.items.values()]

    def pairs(self) -> Rows[Tuple[Any, Any]]:
        return [(k, one.value if type(one) is Cell else one) for k, one in self.items.items()]

    def handed_on(self) -> Dict[Any, Any]:
        """The items as another array gets them: what a name holds together with this one ($x = &$a[0]), it holds together with both"""
        alone, out = _alone(self.items), {}
        for k, one in self.items.items():
            if k in alone:
                one = one.value
            if type(one) is Arr:
                one.shared = True
            out[k] = one
        return out


def row_of(values: Iterable[Any]) -> Arr:
    items = dict(enumerate(values))
    return Arr(items, len(items))


class Late:
    """What a constant or a static field begins with: worked out when somebody asks"""
    __slots__ = ("node",)

    def __init__(self, node: Any) -> None:
        self.node = node


class Class:
    __slots__ = ("name", "node", "parent", "loose", "kind", "consts", "statics", "methods", "fields", "others", "cases", "last", "hidden", "enum", "hooks", "space",
                 "split", "alone")

    def __init__(self, name: str, node: Any = None, parent: Optional["Class"] = None, kind: str = "") -> None:
        self.name, self.node, self.parent = name, node, parent
        self.kind = kind or (parent.kind if parent is not None else "")
        self.loose = parent is not None and parent.loose
        self.consts: Dict[str, Any] = {}
        self.statics: Dict[str, Cell] = {}
        self.methods: Dict[str, Fn] = {}
        self.fields: Rows[Tuple[str, Any]] = []
        self.others: Rows[str] = []
        self.cases: Dict[str, Any] = {}
        self.hidden: Set[str] = set()
        self.alone: Set[str] = set()                                # private $x
        self.split: Set[str] = set()                                # private $x here and another $x in a class above: which one is asked for is not followed
        self.hooks: Dict[Tuple[str, str], Fn] = {}                  # public $a { get => ...; }
        self.last: Any = None
        self.enum = False
        self.space = ""

    def full(self) -> Any:
        """The name as PHP says it, with its namespace"""
        return Thing() if self.name[-10:] == "@anonymous" else self.space + "\\" + self.name if self.space else self.name

    def above(self) -> Iterator["Class"]:
        cls: Optional[Class] = self
        while cls is not None:
            yield cls
            cls = cls.parent


class Obj:
    __slots__ = ("cls", "fields", "data", "asked")

    def __init__(self, cls: Class, fields: Optional[Dict[str, Any]] = None, data: Any = None) -> None:
        self.cls, self.data = cls, data
        self.fields: Dict[str, Any] = {} if fields is None else fields
        self.asked: Set[Tuple[str, str]] = set()                    # names for which __get is being asked


class Fn:
    """A function of the file: a closure with what it took along, or a method of a class"""
    __slots__ = ("node", "cls", "this", "held", "name", "static", "late", "private", "trait")

    def __init__(self, node: Any, name: str = "", cls: Optional[Class] = None, this: Any = None) -> None:
        self.node, self.name, self.cls, self.this = node, name, cls, this
        self.held: Optional[Dict[Any, Any]] = None
        self.static = self.private = False
        self.late: Optional[Class] = None
        self.trait: Any = None                                      # where it is written, when a class only uses it


class Bound:
    """[$object, "name"], and what $object->name(...) gives"""
    __slots__ = ("of", "name", "cls")

    def __init__(self, of: Any, name: str, cls: Optional[Class] = None) -> None:
        self.of, self.name, self.cls = of, name, cls


class Frame:
    """The names of one call of a function"""
    __slots__ = ("vars", "this", "cls", "late", "fn", "yields", "named", "count", "loose")

    def __init__(self, fn: Any = None, this: Any = None, cls: Optional[Class] = None, late: Optional[Class] = None) -> None:
        self.vars: Dict[Any, Any] = {}
        self.fn, self.this, self.cls, self.late = fn, this, cls, late if late is not None else cls
        self.yields: Optional[Rows[Tuple[Any, Any]]] = None
        self.named: Optional[Dict[str, Any]] = None                 # names that are put together: $$a
        self.count = 0
        self.loose = False                                          # may there be names of which this file says nothing?


def key_of(value: Any) -> Any:
    """What a value is as a key: "12" is 12, true is 1, null is "" """
    kind = type(value)
    if kind is int:
        return value
    if kind is str:
        if value and value[0] in "-0123456789" and _KEY_RE.fullmatch(value):
            number = int(value)
            return number if -_WHOLE <= number < _WHOLE else value
        return value
    if value is None:
        return ""
    if kind is bool:
        return int(value)
    if kind is float:
        return wrapped(value)
    return LACKS


def letter_at(key: Any) -> Any:
    """Which letter $text[$key] means: "1", " 1" and "1x" are 1; "1.5" and "x" are none"""
    kind = type(key)
    if kind is int:
        return key
    if kind is str:
        at = jh_phptext.number(key) if _NUMBER_RE.match(key) else LACKS
        return at if type(at) is int and -_WHOLE <= at < _WHOLE else LACKS
    return int(bool(key)) if key is None or kind is bool else wrapped(key) if kind is float else LACKS


def wrapped(value: Any) -> int:
    """(int) $value: a number of 64 bits"""
    if type(value) is float and not math.isfinite(value):
        return 0
    number = int(value) & (1 << 64) - 1
    return number - (1 << 64) if number >= _WHOLE else number


def held_as(value: Any) -> Any:
    """What a whole number that has grown too large becomes"""
    return value if type(value) is not int or -_WHOLE <= value < _WHOLE else float(value) if abs(value) < 1 << 1023 else math.inf if value > 0 else -math.inf


def next_text(said: str) -> str:
    """$a++ for a text: "Az" is "Ba", "zz" is "aaa" """
    letters, i, last = list(said), len(said) - 1, ""
    while i >= 0:
        one = letters[i]
        if one in "zZ9":
            letters[i], last = {"z": ("a", "a"), "Z": ("A", "A"), "9": ("0", "1")}[one]
            i -= 1
            continue
        if one.isascii() and one.isalnum():
            letters[i] = chr(ord(one) + 1)
        return "".join(letters)
    return last + "".join(letters)


class PhpRun(Run):
    """One PHP file"""

    def __init__(self, tree: Any, names: Any, looked_for: Iterable[str] = ()) -> None:
        super().__init__(tree, looked_for)
        self.everywhere = frozenset(names.root.names.values())
        self.inner: Dict[Any, bool] = {}
        self.told_here: Optional[Set[Any]] = None                   # names that get a value somewhere in this file

    def begin(self) -> None:
        self.top = Frame()
        self.linked_to: Optional[Cell] = None                       # what a  function &f()  gave last
        self.functions: Dict[str, Fn] = {}
        self.classes: Dict[str, Class] = {}
        self.waiting: Dict[str, Any] = {}
        self.consts: Dict[str, Any] = {}
        self.supers: Dict[str, Thing] = {}
        self.set_before: Dict[str, Any] = {}
        self.made: Rows[Fn] = []
        self.hooked = False                                         # is there a class with public $a { get => ...; }?
        self.entered: Set[Any] = set()
        self.active: Dict[Any, int] = {}
        self.unasked: Dict[Any, int] = {}
        self.since: Dict[Any, int] = {}
        self.buffers: Rows[Rows[Any]] = []
        self.guarded = self.numbered = 0
        self.refused = False
        self.strict = bool(self.tree._fields.get("strict"))

    def go(self) -> None:
        self.hoist(self.tree.body, self.top)
        rows, i = self.tree.body, 0
        while i < len(rows):
            got = self.one_of_many(lambda: self.apart(lambda: self.ev(rows[i], self.top)))
            to = self.place_of(rows, got[1]) if type(got) is tuple and got[0] == "goto" else None
            i = i + 1 if to is None else to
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
        except (Thrown, RecursionError, Ended, _Enough):
            return None
        except Stop:
            raise
        except Exception:
            self.faulty = True
            return None
        finally:
            self.guarded = 0

    @staticmethod
    def place_of(rows: Any, label: str) -> Optional[int]:
        """Where goto leads, in this row of statements"""
        return next((i for i, one in enumerate(rows) if one._fields.get("label") == label), None)

    def from_outside(self, fn: Fn) -> None:
        this = fn.this
        if fn.cls is not None and not fn.static and this is None:
            this = self.some_object(fn.cls)
        self.enter(fn, self.strangers(fn.node), {}, this, fn.cls)

    def some_object(self, cls: Class) -> Any:
        """An object of this class, as somebody else would make it"""
        if cls.last is None:
            cls.last = Obj(cls)
            build = self.method_of(cls, "__construct")
            made = Obj(cls)
            self.fill(cls, made)
            cls.last = made
            if build is not None and build.node is not None:
                self.share(2, 1000, lambda: self.quietly(lambda: self.enter(build, self.strangers(build.node), {}, made, build.cls)))
        return cls.last

    def quietly(self, do: Callable[[], Any]) -> Any:
        try:
            return do()
        except (Thrown, Ended):
            return Thing()

    @staticmethod
    def strangers(node: Any) -> Rows[Any]:
        return [Thing() for one in node.params if one.kind != "RestElement"]

    def hoist(self, body: Iterable[Any], f: Frame) -> None:
        for one in body:
            if one.kind == "FunctionDeclaration":
                self.e_FunctionDeclaration(one, f)
            elif one.kind == "ClassDeclaration" and one.id is not None:
                self.waiting.setdefault(one.id.name.lower(), one)
            elif one.kind == "BlockStatement" and not one._fields.get("said"):          # namespace X { ... }
                self.hoist(one.body, f)

    # -- expressions ----------------------------------------------------------------------------------------------------------

    def ev(self, node: Any, f: Any) -> Any:
        self.left -= 1
        if self.left < self.floor:
            raise Stop
        kind = node.kind
        do = self.how.get(kind)
        if do is None:
            do = self.how[kind] = getattr(self, "e_" + kind, self.other)
        value = do(node, f)
        if "cast" in node._fields:
            value = self.cast(node._fields["cast"], value)
        of = type(value)
        if of is str:
            self.note(node, value)
        elif of is Arr:
            if len(value.items) > MOST_ITEMS:                       # ($x = [...$x, ...$x] in a loop: more than are followed)
                value.items, value.loose = {}, True
            elif len(value.items) > MANY_ITEMS:
                self.pay(value, len(value.items))
        elif of is Obj and type(value.data) is Arr and len(value.data.items) > MANY_ITEMS:
            self.pay(value, len(value.data.items))
        elif of is Known:
            self.paths.setdefault(node, {})[value.name] = None
        return value

    def wrong(self, name: str, message: str = "") -> Any:
        """The program stops here with this error: when somebody waits for it, it is thrown"""
        if self.guarded:
            raise Thrown(self.error(name, message))
        return Thing()

    def error(self, name: str, message: str = "") -> Obj:
        cls = self.class_named(name)
        assert cls is not None
        return Obj(cls, {"message": message, "code": 0, "previous": None})

    def cast(self, how: str, value: Any) -> Any:
        if type(value) is Thing:
            return value
        if how in ("string", "binary"):
            return self.text(value)
        if how in ("bool", "boolean"):
            return self.truth(value)
        if how in ("float", "double"):
            return self.decimal(value)
        if how == "number":
            got = self.numeric(value)
            return self.wrong("TypeError") if got is LACKS else got
        if how == "clone":
            return self.cloned(value)
        if how == "array":
            return self.as_array(value)
        return self.as_object(value)

    def as_array(self, value: Any) -> Any:
        kind = type(value)
        if kind is Arr:
            return value
        if value is None:
            return Arr()
        if kind is Obj:
            if value.cls.kind in ("array", "row", "stack", "fixed") and value.data is not None:
                rows = self.rows_of(value)
                return Thing() if rows is None else Arr(dict(rows))
            if value.cls.loose:
                return Thing()
            return Arr({key_of(k): v for k, v in value.fields.items()})
        return row_of([value])

    def as_object(self, value: Any) -> Any:
        kind = type(value)
        if kind in (Obj, Fn, Bound, Known):
            return value
        cls = self.class_named("stdClass")
        assert cls is not None
        if kind is Arr:
            return Obj(cls, {str(k): v for k, v in value.pairs()}) if not value.loose else Thing()
        return Obj(cls, {} if value is None else {"scalar": value})

    def cloned(self, value: Any) -> Any:
        if type(value) is not Obj:
            return value
        made = Obj(value.cls, {k: self.put_away(v.value if type(v) is Cell else v) for k, v in value.fields.items()})
        made.data = Arr(dict(value.data.items), value.data.next) if type(value.data) is Arr else list(value.data) if type(value.data) is list else value.data
        does = self.method_of(value.cls, "__clone")
        if does is not None:
            self.enter(does, [], {}, made, does.cls)
        return made

    def e_Copy(self, node: Any, f: Frame) -> Any:
        return self.ev(node.argument, f)                            # (arrays are values here in any case; a cast is done in ev)

    def e_ParenthesizedExpression(self, node: Any, f: Frame) -> Any:
        return self.ev(node.expression, f)

    def e_Valued(self, node: Any, f: Frame) -> Any:
        """clone($a, ["b" => 1])"""
        one, changes = node.clones
        value, rows = self.ev(one, f), self.ev(changes, f) if changes is not None else Arr()
        made = self.cloned(value)
        if type(made) is not Obj:
            return self.wrong("TypeError") if type(made) is not Thing else made
        if type(rows) is not Arr:
            return Thing()
        for key, item in rows.pairs():
            self.put_field(made, str(key), self.put_away(item), f)
        return made

    def e_Literal(self, node: Any, f: Frame) -> Any:
        value = node.value
        if value is None:
            return {"true": True, "false": False}.get(node.raw)
        return held_as(value)

    def e_Joined(self, node: Any, f: Frame) -> Any:
        def parts() -> Iterator[Any]:
            rest = iter(node.parts)
            if node.dots and len(node.parts) > 1 and self.is_name(node.parts[0]):                  # ($a . f(): $a is looked up when f is done)
                first, second = next(rest), self.ev(next(rest), f)
                yield self.text(self.ev(first, f))
                yield self.text(second)
            for one in rest:
                yield self.text(self.ev(one, f))
        said = self.put_side_by_side(parts())
        return Thing() if said is None else self.long(said)

    @staticmethod
    def is_name(node: Any) -> bool:
        return node.kind == "Identifier" and node.name[:1] == "$" and "cast" not in node._fields

    def e_ThisExpression(self, node: Any, f: Frame) -> Any:
        if node._fields.get("said"):
            cls = self.class_at(node, f)
            return cls.full() if cls is not None else Thing()
        return f.this if f.this is not None else Thing()

    # -- names ------------------------------------------------------------------------------------------------------------------

    def home(self, bind: Any, f: Frame) -> Dict[Any, Any]:
        if bind in f.vars:
            return f.vars
        top = self.top.vars
        return top if bind in top or bind in self.everywhere else f.vars

    def e_Identifier(self, node: Any, f: Frame) -> Any:
        name = node.name
        if name[:1] == "$":
            bind = node.bind
            value = f.vars.get(bind, LACKS)
            if value is LACKS and f is not self.top:
                value = self.top.vars.get(bind, LACKS)
            if type(value) is Cell:
                value = value.value
            if value is LACKS:
                if name in _SUPERS:
                    return self.super(name)
                return Thing() if self.is_open(bind, f) else None
            return value
        if name == "..." and node._fields.get("bind") is not None:  # func_get_args()
            return f.vars.get(node.bind, None)
        return self.constant(name, f, node._fields.get("space", ""))

    def is_open(self, bind: Any, f: Frame) -> bool:
        """A name that has no value: may another file have given it one?"""
        if f.loose or f is not self.top and bind not in self.everywhere:
            return f.loose
        if self.told_here is None:
            self.told_here = told = set()
            for one in jh_jsparse.walk(self.tree):
                todo = [one.left if one.kind == "AssignmentExpression" else one.id if one.kind == "VariableDeclarator" else one.argument] \
                    if one.kind in ("AssignmentExpression", "VariableDeclarator", "UpdateExpression") else []
                while todo:
                    target = todo.pop()
                    if target is not None and target.kind == "Identifier":
                        told.add(target._fields.get("bind"))
                    elif target is not None and target.kind in ("ArrayPattern", "ObjectPattern", "MemberExpression", "Push"):
                        todo += target.elements if target.kind == "ArrayPattern" else [x.value for x in target.properties if x.kind == "Property"] if target.kind == "ObjectPattern" else \
                            [target.object if target.kind == "MemberExpression" else target.argument]
        return bind not in self.told_here

    def super(self, name: str) -> Thing:
        if name not in self.supers:
            self.supers[name] = Thing()
        return self.supers[name]

    def constant(self, name: str, f: Frame, space: str = "") -> Any:
        name = name.rpartition("\\")[2]
        if name in self.consts:
            return self.consts[name]
        if name in _CONSTANTS:
            return _CONSTANTS[name]
        up = name.upper()
        if up in ("__CLASS__", "__FUNCTION__", "__METHOD__", "__NAMESPACE__"):
            if up == "__NAMESPACE__":
                return space
            cls = f.cls.full() if f.cls is not None else ""
            fn = self.as_written(f.fn) if f.fn is not None else ""
            if up == "__CLASS__" or type(cls) is Thing:
                return cls
            cls = getattr(f.fn, "trait", None) or cls               # (__METHOD__ names the trait, __CLASS__ the class that uses it)
            return (cls + "::" if cls and up == "__METHOD__" and fn != "{closure}" else space + "\\" if space and not cls and fn else "") + fn
        if up in ("EXIT", "DIE"):
            raise Ended
        return Thing()

    def put_away(self, value: Any) -> Any:
        """An array that a second one holds from now on"""
        if type(value) is Arr:
            value.shared = True
        return value

    def set_name(self, bind: Any, value: Any, f: Frame) -> None:
        names = self.home(bind, f)
        held = names.get(bind)
        if type(held) is Cell:
            held.value = value
        else:
            names[bind] = value

    def mine(self, value: Arr) -> Arr:
        """The same array, when nobody else holds it, or a copy"""
        if not value.shared:
            return value
        self.charge(len(value.items) >> 4)
        made = Arr(value.handed_on(), value.next)
        made.loose, made.at = value.loose, value.at
        return made

    def ready(self, value: Any) -> Any:
        """What something is that is going to be put into"""
        if value is None or value is LACKS or value is False:
            return Arr()
        return self.mine(value) if type(value) is Arr else value

    def early(self, node: Any, f: Frame, out: Dict[Any, Any]) -> Dict[Any, Any]:
        """$a[f()] = g(): f is called first; but $a[$i] = $i++ takes the new $i"""
        while node.kind in ("MemberExpression", "ParenthesizedExpression", "Push"):
            if node.kind == "MemberExpression" and node.computed and node.property.kind not in ("Literal", "Identifier"):
                out[node.property] = self.ev(node.property, f)
            node = node.object if node.kind == "MemberExpression" else node.argument if node.kind == "Push" else node.expression
        return out

    def key_at(self, node: Any, f: Frame, early: Dict[Any, Any]) -> Any:
        return early[node.property] if node.property in early else self.ev(node.property, f) if node.computed else node.property.name

    def box(self, node: Any, f: Frame, early: Dict[Any, Any]) -> Any:
        """What stands here, ready to be put into: an array that nobody else holds, or an object"""
        kind = node.kind
        if kind == "ParenthesizedExpression":
            return self.box(node.expression, f, early)
        if kind == "Identifier" and node.name[:1] == "$":
            if node.name in _SUPERS:
                return self.super(node.name)
            names = self.home(node.bind, f)
            held = names.get(node.bind, LACKS)
            value = held.value if type(held) is Cell else held
            got = self.ready(value)
            if got is not value:
                self.set_name(node.bind, got, f)
            return got
        if kind == "MemberExpression":
            if node._fields.get("item"):
                return self.box_in(self.box(node.object, f, early), self.key_at(node, f, early))
            if node._fields.get("by") == "::$":
                cell = self.static_at(node, f)
                if cell is None:
                    return Thing()
                cell.value = self.ready(cell.value)
                return cell.value
            of = self.ev(node.object, f)
            name = self.key_at(node, f, early)
            if type(of) is not Obj:
                return self.field(of, name, f)
            held = of.fields.get(name, LACKS) if type(name) is str else LACKS
            if held is LACKS and (self.method_of(of.cls, "__get") is not None or of.cls.loose):
                return self.field(of, name, f)
            value = held.value if type(held) is Cell else held
            got = self.ready(value)
            if type(held) is Cell:
                held.value = got
            elif got is not value and type(name) is str:
                of.fields[name] = got
            return got
        if kind == "Push":
            outer, made = self.box(node.argument, f, early), Arr()
            if type(outer) is Arr:
                outer.push(made)
            return made
        if kind == "NameOf":
            bind = self.named_bind(node, f)
            if bind is None:
                return Thing()
            names = self.home(bind, f)
            held = names.get(bind, LACKS)
            got = self.ready(held.value if type(held) is Cell else held)
            self.set_name(bind, got, f)
            return got
        return self.ev(node, f)

    def box_in(self, outer: Any, key: Any) -> Any:
        """The same for an item"""
        if type(outer) is Arr:
            name = key_of(key) if type(key) is not Thing else LACKS
            if name is LACKS:
                if type(key) is not Thing:
                    return self.wrong("TypeError")
                outer.loose = True
                return Thing()
            held = outer.items.get(name, LACKS)
            value = held.value if type(held) is Cell else held
            if value is LACKS and outer.loose:
                value = Thing()
            got = self.ready(value)
            if type(held) is Cell:
                held.value = got
            elif got is not value or held is LACKS:
                self.under(outer, name, got)
            return got
        if type(outer) is str:
            return self.wrong("TypeError" if type(key) is not Thing and letter_at(key) is LACKS else "Error")
        got = self.item(outer, key) if type(outer) in (Obj, Thing) else self.wrong("Error")
        return got if type(got) in (Arr, Obj, Thing) else Thing()

    @staticmethod
    def under(outer: Arr, name: Any, value: Any) -> None:
        held = outer.items.get(name)
        if type(held) is Cell:
            held.value = value
            return
        outer.items[name] = value
        if type(name) is int and name >= outer.next:
            outer.next = name + 1

    def assign(self, target: Any, value: Any, f: Frame, early: Dict[Any, Any]) -> Any:
        """target = value. What it gives: the value that is held then"""
        kind = target.kind
        if type(value) is Arr:
            value.shared = True
        if kind == "Identifier":
            if target.name[:1] == "$":
                self.set_name(target.bind, value, f)
            else:
                self.consts.setdefault(target.name, value)
        elif kind == "MemberExpression":
            self.put_member(target, value, f, early)
        elif kind == "ParenthesizedExpression":
            return self.assign(target.expression, value, f, early)
        elif kind == "ArrayPattern":
            for i, one in enumerate(target.elements):
                if one is not None:
                    self.assign(one, self.part(value, i), f, self.early(one, f, {}))
        elif kind == "ObjectPattern":
            for one in target.properties:
                if one.kind == "Property":
                    key = self.ev(one.key, f)
                    self.assign(one.value, self.part(value, key), f, self.early(one.value, f, {}))
        elif kind == "NameOf":
            bind = self.named_bind(target, f)
            if bind is not None:
                self.set_name(bind, value, f)
            else:
                f.loose = True
        elif kind == "Push":
            outer = self.box(target.argument, f, early)
            self.put_behind(outer, value)
        return value

    def part(self, value: Any, key: Any) -> Any:
        """[$a, $b] = $value"""
        if type(value) in (Arr, Obj, Thing):
            return self.item(value, key)
        return None

    def put_member(self, target: Any, value: Any, f: Frame, early: Dict[Any, Any]) -> None:
        if target._fields.get("item"):
            outer = self.box(target.object, f, early)
            key = self.key_at(target, f, early)
            if type(outer) is str:
                self.put_letter(target.object, outer, key, value, f, early)
            else:
                self.put_item(outer, key, value)
            return
        if target._fields.get("by") == "::$":
            cell = self.static_at(target, f)
            if cell is not None:
                cell.value = value
            return
        of = self.ev(target.object, f)
        self.put_field(of, self.key_at(target, f, early), value, f)

    def put_letter(self, target: Any, text: str, key: Any, value: Any, f: Frame, early: Dict[Any, Any]) -> None:
        """$text[2] = "x" """
        said, at = self.text(value), letter_at(key) if type(key) is not Thing else LACKS
        if at is LACKS and type(key) is not Thing or said == "":
            self.wrong("TypeError" if at is LACKS else "Error")
            return
        if type(said) is not str or at is LACKS or at > MOST_TEXT:
            self.assign(target, Thing(), f, early)
            return
        if at < -len(text):
            return
        at = at + len(text) if at < 0 else at
        text = text.ljust(at)
        self.assign(target, text[:at] + said[0] + text[at + 1:], f, early)

    def put_item(self, outer: Any, key: Any, value: Any) -> None:
        kind = type(outer)
        if kind is Arr:
            name = key_of(key) if type(key) is not Thing else LACKS
            if name is LACKS:
                if type(key) is not Thing:
                    self.wrong("TypeError")
                    return
                outer.loose = True
                return
            self.under(outer, name, value)
            if len(outer.items) > MOST_ITEMS:
                raise Stop
        elif kind is Obj:
            does = self.method_of(outer.cls, "offsetset")
            if does is not None:
                self.enter(does, [key, value], {}, outer, does.cls)
            elif outer.cls.kind in ("array", "fixed", "row", "stack", "storage"):
                self.of_kind(outer, "offsetset", [key, value])
            else:
                self.no_items(outer)
        elif kind is Thing:
            if type(key) in (str, int):
                if outer.fields is None:
                    outer.fields = {}
                outer.fields[key_of(key)] = value
        else:
            self.wrong("Error")                                     # (a number or true holds no items)

    def put_behind(self, outer: Any, value: Any) -> None:
        """$a[] = value"""
        if type(value) is Arr:
            value.shared = True
        if type(outer) is Arr:
            outer.push(value)
            if len(outer.items) > MOST_ITEMS:
                raise Stop
        elif type(outer) is Obj:
            self.put_item(outer, None, value)
        elif type(outer) is not Thing:
            self.wrong("Error")

    def put_field(self, of: Any, name: Any, value: Any, f: Frame) -> None:
        if type(name) is not str:
            name = self.text(name)
        if type(of) is Obj and type(name) is str:
            does = self.hook_of(of, "set", name, f) if self.hooked else None
            if does is not None:
                self.enter(does, [value], {}, of, does.cls)
                return
            if name not in of.fields or self.is_hidden(of, name, f):
                does = self.method_of(of.cls, "__set")
                if does is not None and ("set", name) not in of.asked:
                    of.asked.add(("set", name))
                    try:
                        self.enter(does, [name, value], {}, of, does.cls)
                    finally:
                        of.asked.discard(("set", name))
                    return
            held = of.fields.get(name)
            if type(held) is Cell:
                held.value = value
            elif name not in of.cls.split:
                of.fields[name] = value
        elif type(of) is Thing and type(name) is str:
            if of.fields is None:
                of.fields = {}
            of.fields["->" + name] = value
        elif type(of) is not Thing and type(name) is str:
            self.wrong("Error")

    @staticmethod
    def is_hidden(of: Obj, name: str, f: Frame) -> bool:
        """private $name, and we stand outside"""
        return any(name in cls.hidden and (f.cls is None or all(one is not cls for one in f.cls.above()) and all(one is not f.cls for one in cls.above())) for cls in of.cls.above())

    def cell(self, node: Any, f: Frame) -> Cell:
        """&$a, &$a["b"], &$a->b: what two names can hold together"""
        kind = node.kind
        if kind == "ParenthesizedExpression":
            return self.cell(node.expression, f)
        if kind == "Identifier" and node.name[:1] == "$" and node.name not in _SUPERS:
            return self.shared_name(node.bind, f)
        if kind == "MemberExpression":
            if node._fields.get("item"):
                outer = self.box(node.object, f, {})
                key = self.key_at(node, f, {})
                name = key_of(key) if type(key) is not Thing else LACKS
                if type(outer) is Arr and name is not LACKS:
                    held = outer.items.get(name)
                    if type(held) is not Cell:
                        held = Cell(held)
                        self.under(outer, name, held)
                    return held
                return Cell(self.item(outer, key))
            if node._fields.get("by") == "::$":
                return self.static_at(node, f) or Cell(Thing())
            of, name = self.ev(node.object, f), self.key_at(node, f, {})
            if type(of) is Obj and type(name) is str:
                held = of.fields.get(name)
                if type(held) is not Cell:
                    held = of.fields[name] = Cell(held)
                return held
            return Cell(self.field(of, name, f))
        if kind == "Push":
            outer, made = self.box(node.argument, f, {}), Cell()
            if type(outer) is Arr:
                outer.push(made)
            return made
        if kind == "NameOf":
            bind = self.named_bind(node, f)
            return self.shared_name(bind, f) if bind is not None else Cell(Thing())
        self.linked_to = None
        value, held = self.ev(node, f), self.linked_to
        self.linked_to = None
        return held if held is not None and held.value is value else Cell(value)

    def shared_name(self, bind: Any, f: Frame) -> Cell:
        names = self.home(bind, f)
        held = names.get(bind)
        if type(held) is not Cell:
            held = names[bind] = Cell(held)
        return held

    def named_bind(self, node: Any, f: Frame) -> Any:
        """$$a: which name that is"""
        said = self.text(self.ev(node.argument, f))
        if type(said) is not str:
            return None
        return node.scope.names.get("$" + said) or self.loose_name(said, f)

    def loose_name(self, said: str, f: Frame) -> Any:
        """A name that stands nowhere in the function as it is"""
        if f.named is None:
            f.named = {}
        return f.named.setdefault(said, ("$" + said, id(f)))

    def e_NameOf(self, node: Any, f: Frame) -> Any:
        bind = self.named_bind(node, f)
        if bind is None:
            return Thing()
        value = self.home(bind, f).get(bind, LACKS)
        if value is LACKS:
            return Thing() if self.is_open(bind, f) else None
        return value.value if type(value) is Cell else value

    # -- arrays and objects ---------------------------------------------------------------------------------------------------

    def e_ArrayExpression(self, node: Any, f: Frame) -> Any:
        made = Arr()
        for one in node.elements:
            if one is None:
                continue
            if one.kind == "SpreadElement":
                self.poured(made, self.ev(one.argument, f))
            elif one._fields.get("linked"):
                made.push(self.cell(one, f))
            else:
                made.push(self.put_away(self.ev(one, f)))
        return made

    def e_ObjectExpression(self, node: Any, f: Frame) -> Any:
        """["a" => 1, 2]"""
        made = Arr()
        for one in node.properties:
            if one.kind == "SpreadElement":
                self.poured(made, self.ev(one.argument, f))
                continue
            if one.key.start == one.value.start and one.key.kind == "Literal" and type(one.key.value) is int and one.key.end == one.value.end and one.key is not one.value:
                made.push(self.cell(one.value, f) if one.value._fields.get("linked") else self.put_away(self.ev(one.value, f)))       # (it has no key of its own)
                continue
            key = self.ev(one.key, f)
            value = self.cell(one.value, f) if one.value._fields.get("linked") else self.put_away(self.ev(one.value, f))
            name = key_of(key) if type(key) is not Thing else LACKS
            if name is LACKS:
                made.loose = True
            else:
                made.items[name] = value
                if type(name) is int and name >= made.next:
                    made.next = name + 1
        return made

    def poured(self, made: Arr, value: Any) -> None:
        rows = value.handed_on().items() if type(value) is Arr and not value.loose else self.rows_of(value)
        if rows is None:
            made.loose = True
            return
        for key, one in rows:
            if type(key) is str:
                made.items[key] = self.put_away(one)
            else:
                made.push(self.put_away(one))

    def rows_of(self, value: Any) -> Optional[Rows[Tuple[Any, Any]]]:
        """What a loop goes through: keys and values. None: it is not known"""
        kind = type(value)
        if kind is Arr:
            self.charge(len(value.items) >> 4)
            return None if value.loose else value.pairs()
        if kind is Obj:
            if value.cls.kind == "generator":
                return list(value.data or ())
            does = self.method_of(value.cls, "getiterator")
            if does is not None:
                return self.rows_of(self.enter(does, [], {}, value, does.cls))
            if self.method_of(value.cls, "valid") is not None:
                return self.by_steps(value)
            if value.cls.kind in ("array", "row", "fixed", "stack") and value.data is not None:
                rows = value.data.pairs() if type(value.data) is Arr else list(enumerate(value.data))
                return rows[::-1] if value.cls.kind == "stack" else rows
            return None if value.cls.loose or value.cls.kind not in ("", "plain") else [(k, v.value if type(v) is Cell else v) for k, v in value.fields.items()]
        return None if kind is Thing else []

    def by_steps(self, one: Obj) -> Optional[Rows[Tuple[Any, Any]]]:
        """An object with current, key, next, rewind and valid"""
        out: Rows[Tuple[Any, Any]] = []
        self.method(one, "rewind", [])
        while len(out) < _MOST_YIELDS:
            goes_on = self.method(one, "valid", [])
            if type(goes_on) is Thing:
                return None
            if not self.truth(goes_on):
                return out
            value = self.method(one, "current", [])
            out.append((self.method(one, "key", []), value))
            self.method(one, "next", [])
        return None

    def e_MemberExpression(self, node: Any, f: Frame) -> Any:
        if node._fields.get("item"):
            return self.item(self.ev(node.object, f), self.ev(node.property, f))
        by = node._fields.get("by")
        if by in ("::", "::$"):
            if by == "::$":
                cell = self.static_at(node, f)
                return Thing() if cell is None else cell.value
            cls = self.class_at(node.object, f)
            name = self.ev(node.property, f) if node.computed else node.property.name
            return self.const_of(cls, name) if cls is not None and type(name) is str else Thing()
        of = self.ev(node.object, f)
        name = self.ev(node.property, f) if node.computed else node.property.name
        if of is None and by == "?->":
            return None
        return self.field(of, name, f)

    def item(self, of: Any, key: Any) -> Any:
        """of[key]"""
        kind = type(of)
        if kind is Thing or type(key) is Thing:
            if kind is Thing and type(key) is not Thing:
                name = key_of(key)
                if name is LACKS:
                    return Thing()
                if of.fields is None:
                    of.fields = {}
                if name not in of.fields:
                    of.fields[name] = Thing()
                return of.fields[name]
            return Thing()
        if kind is Arr:
            name = key_of(key)
            if name is LACKS:
                return self.wrong("TypeError")
            got = of.items.get(name, LACKS)
            if type(got) is Cell:
                got = got.value
            return got if got is not LACKS else Thing() if of.loose else None
        if kind is str:
            at = letter_at(key)
            if at is LACKS:
                return self.wrong("TypeError")
            return of[at] if -len(of) <= at < len(of) else ""
        if kind is Obj:
            does = self.method_of(of.cls, "offsetget")
            if does is not None:
                return self.enter(does, [key], {}, of, does.cls)
            return self.of_kind(of, "offsetget", [key]) if of.cls.kind in ("array", "fixed", "row", "stack", "storage") else self.no_items(of)
        return self.no_items(of) if kind in (Fn, Bound, Known) else None

    def no_items(self, of: Any) -> Any:
        """An object is used as an array"""
        return Thing() if type(of) is Obj and of.cls.loose else self.wrong("Error")

    def field(self, of: Any, name: Any, f: Optional[Frame]) -> Any:
        """of->name"""
        if type(name) is not str:
            name = self.text(name)
        if type(name) is not str:
            return Thing()
        if type(of) is Obj:
            does = self.hook_of(of, "get", name, f) if self.hooked else None
            if does is not None:
                return self.enter(does, [], {}, of, does.cls)
            got = of.fields.get(name, LACKS)
            if type(got) is Cell:
                got = got.value
            if got is not LACKS and (f is None or not of.cls.hidden or not self.is_hidden(of, name, f)):
                return got
            does = self.method_of(of.cls, "__get")
            if does is not None and ("get", name) not in of.asked:
                of.asked.add(("get", name))
                try:
                    return self.enter(does, [name], {}, of, does.cls)
                finally:
                    of.asked.discard(("get", name))
            return got if got is not LACKS else Thing() if of.cls.loose or of.cls.kind == "reflection" else None
        if type(of) is Thing:
            if of.fields is None:
                of.fields = {}
            if "->" + name not in of.fields:
                of.fields["->" + name] = Thing()
            return of.fields["->" + name]
        return None if of is None or type(of) is not Arr else None

    def static_at(self, node: Any, f: Frame) -> Optional[Cell]:
        """K::$name"""
        cls, name = self.class_at(node.object, f), node.property.name
        for one in cls.above() if cls is not None else ():
            if name in one.statics:
                cell = one.statics[name]
                if type(cell.value) is Late:
                    late, cell.value = cell.value, None
                    cell.value = self.put_away(self.ev(late.node, Frame(cls=one)))
                return cell
        return None

    @staticmethod
    def as_written(fn: Any) -> str:
        """The name of a function with its large and small letters"""
        said = getattr(fn.node, "id", None) if type(fn) is Fn else None
        name = said.name.split("\x01")[0].lstrip("->") if said is not None else fn.name
        for one in fn.cls.node.body.body if type(fn) is Fn and fn.cls is not None and fn.cls.node is not None else ():
            if one.kind == "MethodDefinition" and one.value is fn.node:
                return str(one._fields.get("written", name))
        return str(name)

    def const_of(self, cls: Class, name: str) -> Any:
        if name.lower() == "class":
            return cls.full()
        for one in self.with_others(cls):
            if name in one.cases:
                return one.cases[name]
            if name in one.consts:
                value = one.consts[name]
                if type(value) is Late:
                    one.consts[name] = Thing()                      # (it asks for itself)
                    value = one.consts[name] = self.put_away(self.ev(value.node, Frame(cls=one)))
                return value
        return Thing()

    def with_others(self, cls: Class) -> Iterator[Class]:
        """The class, those above it and the interfaces"""
        todo, met = [cls], set()
        while todo:
            one = todo.pop(0)
            if one in met:
                continue
            met.add(one)
            yield one
            if one.parent is not None:
                todo.append(one.parent)
            todo += [x for x in map(self.class_named, one.others) if x is not None]

    # -- classes ----------------------------------------------------------------------------------------------------------------

    def class_named(self, name: str) -> Optional[Class]:
        low = name.lower().lstrip("\\")
        for key in (low, low.rpartition("\\")[2]):
            if key in self.classes:
                return self.classes[key]
            if key in self.waiting:
                return self.declare(self.waiting.pop(key))
            if key in _KINDS and "\\" not in low:                   # (Faker\Generator is not the one that PHP has)
                said, above, kind = _KINDS[key]
                made = self.classes[key] = Class(said, None, self.class_named(above) if above else None, kind)
                return made
        return None

    def class_at(self, node: Any, f: Frame) -> Optional[Class]:
        """What stands before ::, or behind new"""
        while node.kind == "ParenthesizedExpression":
            node = node.expression
        if node.kind == "ThisExpression" and node._fields.get("said"):
            said = node.said
            return f.cls if said == "self" else f.late if said == "static" else f.cls.parent if f.cls is not None else None
        if node.kind == "Identifier" and node.name[:1] != "$":
            return self.class_named(node.name)
        if node.kind in _CLASSES:
            return self.declare(node)
        value = self.ev(node, f)
        return value.cls if type(value) is Obj else self.class_named(value) if type(value) is str else self.class_named("Closure") if type(value) in (Fn, Bound, Known) else None

    def e_ClassDeclaration(self, node: Any, f: Frame) -> None:
        if node.id is not None and node.id.name.lower() not in self.classes:
            self.waiting.pop(node.id.name.lower(), None)
            self.declare(node)

    def declare(self, node: Any) -> Class:
        name = node.id.name if node.id is not None else "class@anonymous"
        parent = self.class_named(node.parent.name) if node.parent is not None else None
        cls = Class(name, node, parent)
        if node.id is not None:
            self.classes[name.lower()] = cls
        cls.loose = cls.loose or node.parent is not None and parent is None
        cls.others = [one for one in node._fields.get("others", ())]
        cls.enum = node._fields.get("begins") == "enum"
        cls.space = node._fields.get("space", "")
        whose = node._fields.get("whose", ())
        for said in node._fields.get("traits", ()):
            trait = self.class_named(said)
            if trait is None:
                cls.loose = True
                continue
            for key, fn in trait.methods.items():
                if (said, key, "") in whose:                        # (another trait's is taken instead)
                    continue
                made = cls.methods[key] = Fn(fn.node, fn.name, cls)
                made.static, made.private, made.trait = fn.static, fn.private, fn.trait or trait.full()
            cls.fields += trait.fields
            cls.hooks.update({k: Fn(fn.node, fn.name, cls) for k, fn in trait.hooks.items()})
            cls.hidden |= trait.hidden
            cls.consts.update(trait.consts)
            cls.statics.update({k: Cell(v.value) for k, v in trait.statics.items()})
        for said, old, new in whose:
            trait = self.class_named(said) if said and new else None
            if trait is not None and old in trait.methods:
                cls.methods[new] = Fn(trait.methods[old].node, trait.methods[old].name, cls)
                cls.methods[new].static, cls.methods[new].trait = trait.methods[old].static, trait.methods[old].trait or trait.full()
            elif new and old in cls.methods:
                cls.methods[new] = cls.methods[old]
        own: Set[str] = set()                                       # the names of fields that stand in this class itself, and those of them that are private
        alone: Set[str] = set()
        for said, marks in node._fields.get("declared", ()):
            if said[:7] == "static ":
                cls.statics[said[7:]] = Cell(None)
            elif said[:5] != "case ":
                cls.fields.append((said, None))
                own.add(said)
                if "private" in marks:
                    alone.add(said)
                if marks & {"private", "protected"}:
                    cls.hidden.add(said)
            else:
                cls.cases[said[5:]] = Obj(cls, {"name": said[5:]})
        for one in node.body.body:
            marks = one._fields.get("marks", ())
            if one.kind == "MethodDefinition" and one.method_kind in ("get", "set"):
                fn = cls.hooks[one.method_kind, one.key.name] = Fn(one.value, "$%s::%s" % (one.key.name, one.method_kind), cls)
                self.made.append(fn)
                self.hooked = True
            elif one.kind == "MethodDefinition":
                fn = Fn(one.value, one.key.name, cls)
                fn.static, fn.private = "static" in marks, "private" in marks
                cls.methods[one.key.name.lower()] = fn
                if one.value.body.body or one.value.params:
                    self.made.append(fn)
            elif one.kind == "PropertyDefinition":
                said, how = one.key.name, one._fields.get("how")
                if how == "case":
                    cls.cases[said] = Obj(cls, {"name": said, "value": Late(one.value)})
                elif how == "const":
                    cls.consts[said] = Late(one.value)
                elif "static" in marks:
                    cls.statics[said] = Cell(Late(one.value))
                else:
                    cls.fields.append((said, one.value))
                    own.add(said)
                    if "private" in marks:
                        alone.add(said)
                    if "private" in marks or "protected" in marks:
                        cls.hidden.add(said)
        cls.alone = alone
        if parent is not None:
            cls.split = parent.split | {said for one in parent.above() for said in one.alone & own}
        for case in cls.cases.values():
            if type(case.fields.get("value")) is Late:
                late, case.fields["value"] = case.fields["value"], None
                case.fields["value"] = self.ev(late.node, Frame(cls=cls))
        return cls

    def hook_of(self, of: Obj, how: str, name: str, f: Optional[Frame]) -> Optional[Fn]:
        """What does it when $of->name is read or written? Not within such a function of this name: there it is the field itself."""
        if f is not None and f.this is of and type(f.fn) is Fn and f.fn.name.partition("::")[0] == "$" + name:
            return None
        for one in of.cls.above():
            if (how, name) in one.hooks:
                return one.hooks[how, name]
        return None

    @staticmethod
    def method_of(cls: Class, name: str) -> Optional[Fn]:
        for one in cls.above():
            if name in one.methods:
                return one.methods[name]
        return None

    def is_a(self, value: Any, name: str) -> Any:
        low = name.lower().lstrip("\\").rpartition("\\")[2]
        if type(value) in (Fn, Bound, Known):
            return low == "closure"
        if type(value) is not Obj:
            return False
        if any(one.name.lower() == low or low in one.others or low in _MEANS.get(one.kind, ()) for one in self.with_others(value.cls)):
            return True
        if value.cls.enum and low in ("unitenum", "backedenum"):
            return True
        return low == "stringable" and self.method_of(value.cls, "__tostring") is not None or (Thing() if value.cls.loose else False)

    def fill(self, cls: Class, made: Obj) -> None:
        """What each object of the class begins with"""
        for one in reversed(list(cls.above())):
            for name, node in one.fields:
                made.fields[name] = self.put_away(self.ev(node, Frame(cls=one))) if node is not None else None
        made.fields.update((name, Thing()) for name in cls.split)
        if cls.kind == "exception":
            made.fields.setdefault("message", "")
            made.fields.setdefault("code", 0)
            made.fields.setdefault("previous", None)
        elif cls.kind in ("array", "fixed"):
            made.data = Arr()
        elif cls.kind in ("row", "stack", "storage"):
            made.data = []

    def instance(self, cls: Class, args: Rows[Any], named: Dict[str, Any]) -> Any:
        if cls.kind == "closure" or cls.enum:
            return Thing()
        made = Obj(cls)
        cls.last = made
        self.fill(cls, made)
        build = self.method_of(cls, "__construct")
        if build is not None:
            self.enter(build, args, named, made, build.cls)
        elif cls.kind and cls.kind != "plain":
            self.built(made, [self.plain(one) for one in args], named)
        return made

    def built(self, made: Obj, args: Rows[Any], named: Dict[str, Any]) -> None:
        """The constructor of a class that PHP has"""
        kind = made.cls.kind
        if kind == "exception":
            for name, value in zip(("message", "code", "previous"), args):
                made.fields[name] = value
            made.fields.update({k: v for k, v in named.items() if k in ("message", "code", "previous")})
        elif kind == "array":
            given = args[0] if args else None
            got = self.as_array(given) if given is not None else Arr()
            made.data = self.mine(self.put_away(got)) if type(got) is Arr else _loose()
        elif kind == "fixed":
            size = args[0] if args else 0
            made.data = row_of([None] * size) if type(size) is int and 0 <= size <= MOST_ITEMS else _loose()
        elif kind == "reflection":
            made.data = args

    def e_NewExpression(self, node: Any, f: Frame) -> Any:
        cls = self.class_at(node.callee, f)
        build = self.method_of(cls, "__construct") if cls is not None else None
        args, named = self.given(node.arguments, build, f)
        if cls is None:
            for one in args:
                self.handed_out(one)
            return Thing()
        return self.instance(cls, args, named)

    # -- calls --------------------------------------------------------------------------------------------------------------------

    def function(self, node: Any, f: Frame, name: str = "{closure}") -> Fn:
        fn = Fn(node, name, f.cls, f.this)
        fn.late = f.late
        taken, shared = node._fields.get("taken") or (), node._fields.get("shared") or ()
        if taken or shared:
            held: Dict[Any, Any] = {}
            for bind in taken:
                value = f.vars.get(bind, LACKS)
                if value is LACKS:
                    value = self.top.vars.get(bind, LACKS)
                if type(value) is Cell:
                    value = value.value
                held[bind] = self.put_away(value) if value is not LACKS else Thing() if self.is_open(bind, f) else None
            for bind in shared:
                held[bind] = self.shared_name(bind, f)
            fn.held = held
        if node._fields.get("lasting"):                             # static $a = 1: each closure has its own
            fn.held = {**(fn.held or {}), **{one.left.bind: Cell(self.put_away(self.ev(one.right, f))) for one in node._fields["lasting"]}}
        self.made.append(fn)
        return fn

    def e_FunctionExpression(self, node: Any, f: Frame) -> Any:
        return self.function(node, f)

    e_ArrowFunctionExpression = e_FunctionExpression

    def e_FunctionDeclaration(self, node: Any, f: Frame) -> None:
        name = node.id.name
        if name[-1:] != "\x01" and name.lower() not in self.functions:
            fn = self.functions[name.lower()] = Fn(node, name)
            self.made.append(fn)

    def refs_of(self, fn: Any) -> Callable[[int], bool]:
        """Which arguments are handed over as names: function f(&$a)"""
        if type(fn) is Bound:
            fn = self.method_of(fn.cls or fn.of.cls, fn.name.lower()) if type(fn.of) is Obj or fn.cls is not None else None
        if type(fn) is Known:
            which = _BY_REF.get(fn.name, ())
            return lambda i: i in which
        if type(fn) is not Fn:
            return lambda i: False
        params = fn.node.params
        if not any(one._fields.get("ref") for one in params):
            return lambda i: False
        last = len(params) - 1
        return lambda i: bool(params[min(i, last)]._fields.get("ref")) and (i <= last or params[last].kind == "RestElement")

    def given(self, args: Iterable[Any], fn: Any, f: Frame) -> Tuple[Rows[Any], Dict[str, Any]]:
        out: Rows[Any] = []
        named: Dict[str, Any] = {}
        by_ref = self.refs_of(fn)
        for one in args:
            if one.kind == "SpreadElement":
                rows = self.rows_of(self.ev(one.argument, f))
                if rows is None:
                    out = Many([*out, Thing()])
                    continue
                for key, value in rows:
                    if type(key) is str:
                        named[key] = self.put_away(value)
                    else:
                        out.append(self.put_away(value))
            elif one._fields.get("named"):
                named[one._fields["named"]] = self.put_away(self.ev(one, f))
            elif by_ref(len(out)) and one.kind in ("Identifier", "MemberExpression", "Push", "NameOf"):
                self.left -= 1
                out.append(self.cell(one, f))
            else:
                out.append(self.put_away(self.ev(one, f)))
        return out, named

    def e_CallExpression(self, node: Any, f: Frame) -> Any:
        callee = node.callee
        if node._fields.get("adds"):                                # $a[] = x
            value = self.put_away(self.ev(node.arguments[0], f))
            self.put_behind(self.box(callee.object, f, {}), value)
            return value
        if node._fields.get("pipe"):                                # $a |> f(...): $a is worked out first
            value = self.put_away(self.ev(node.arguments[0], f))
            fn: Any = self.callable(self.ev(node.pipe[0], f), f)
            if type(fn) is Known:
                self.paths.setdefault(callee, {})[fn.name] = None
            return self.call(fn, [value], {}) if fn is not None else self.wrong("Error")
        itself = node._fields.get("itself")
        if callee.kind == "Identifier" and callee.name[:1] != "$":
            name = callee.name.lower()
            fn = self.functions.get(name)
            if fn is None:
                if name in _SCOPED:
                    return _SCOPED[name](self, node, f)
                fn = Known(name)
                self.paths.setdefault(callee, {})[name] = None
            if itself:
                return fn
            args, named = self.given(node.arguments, fn, f)
            return self.call(fn, args, named)
        if callee.kind == "MemberExpression" and not callee._fields.get("item"):
            return self.sent(node, callee, itself, f)
        fn = self.callable(self.ev(callee, f), f)
        if type(fn) is Known:
            self.paths.setdefault(callee, {})[fn.name] = None
        if itself:
            return fn if fn is not None else Thing()
        args, named = self.given(node.arguments, fn, f)
        return self.call(fn, args, named) if fn is not None else self.wrong("Error")

    def sent(self, node: Any, callee: Any, itself: Any, f: Frame) -> Any:
        """$a->b(...), K::b(...)"""
        if callee._fields.get("by") == "::":
            cls = self.class_at(callee.object, f)
            name = self.ev(callee.property, f) if callee.computed else callee.property.name
            if type(name) in (Fn, Bound, Known):                    # K::{$f}() with a closure in it
                fn: Any = name
            elif cls is None or type(name) is not str:
                self.given(node.arguments, None, f)
                return Thing()
            else:
                fn = self.static_method(cls, name, callee.object, f)
            if itself:
                return fn if fn is not None else Thing()
            args, named = self.given(node.arguments, fn if type(fn) is not Bound or fn.name.lower() in _names_of(cls) else None, f)
            return self.call(fn, args, named) if fn is not None else Thing()
        of = self.ev(callee.object, f)
        name = self.ev(callee.property, f) if callee.computed else callee.property.name
        if of is None and callee._fields.get("by") == "?->":
            return None
        if type(name) in (Fn, Bound, Known):
            args, named = self.given(node.arguments, name, f)
            return self.call(name, args, named)
        name = self.text(name)
        if type(name) is not str:
            self.given(node.arguments, None, f)
            return Thing()
        if itself:
            return Bound(of, name)
        does = self.method_of(of.cls, name.lower()) if type(of) is Obj else None
        near = f.cls.methods.get(name.lower()) if f.cls is not None and type(of) is Obj else None
        if near is not None and near.private and near is not does and f.cls in of.cls.above():     # (a class sees its own private function first)
            args, named = self.given(node.arguments, near, f)
            return self.enter(near, args, named, None if near.static else of, near.cls)
        args, named = self.given(node.arguments, does, f)
        return self.method(of, name, args, named)

    def static_method(self, cls: Class, name: str, whose: Any, f: Frame) -> Any:
        low = name.lower()
        fn = self.method_of(cls, low)
        keeps = whose.kind == "ThisExpression"                      # parent::f() is still called for the same object
        this = f.this if f.this is not None and type(f.this) is Obj and any(one is cls for one in f.this.cls.above()) else None
        if fn is not None:
            made = Fn(fn.node, fn.name, fn.cls, None if fn.static else this)
            made.static, made.held = fn.static, fn.held
            made.late = f.late if keeps and f.late is not None else cls
            return made
        if this is not None and cls.kind:
            return Bound(this, "\0" + name, cls)                    # parent::__construct() of a class that PHP has
        does = self.method_of(cls, "__callstatic")
        if does is not None:
            made = Fn(does.node, does.name, does.cls)
            made.static, made.late = True, cls
            return _Named(made, name)
        return Bound(None, name, cls)

    def callable(self, value: Any, f: Optional[Frame] = None) -> Any:
        """What a value is when it is called: a closure, "strrev", "K::f", [$object, "f"]"""
        kind = type(value)
        if kind in (Fn, Bound, Known, Thing, _Named):
            return value
        if kind is str:
            owner, two, name = value.partition("::")
            if two:
                cls = self.class_named(owner)
                return self.class_method(cls, name) if cls is not None else Thing()
            low = value.lower().lstrip("\\")
            return self.functions.get(low) or self.functions.get(low.rpartition("\\")[2]) or (Known(low) if re.fullmatch(r"[a-z_\x80-\xff][\w\x80-\xff\\]*", low) else None)
        if kind is Arr:
            row = [self.plain(value.items.get(i)) for i in (0, 1)]
            if len(value.items) != 2 or type(row[1]) is not str:
                return Thing() if value.loose or any(type(one) is Thing for one in row) else None
            if type(row[0]) is str:
                name = row[1]
                cls = self.class_named(row[0])
                if cls is not None and name[:8].lower() == "parent::":
                    cls, name = cls.parent, name[8:]
                return self.class_method(cls, name) if cls is not None else Thing()
            return Bound(row[0], row[1])
        if kind is Obj:
            return Bound(value, "__invoke") if self.method_of(value.cls, "__invoke") is not None else None
        return None

    def class_method(self, cls: Class, name: str) -> Any:
        fn = self.method_of(cls, name.lower())
        if fn is None:
            does = self.method_of(cls, "__callstatic")
            return _Named(does, name) if does is not None else Bound(None, name, cls)
        made = Fn(fn.node, fn.name, fn.cls)
        made.static, made.late = fn.static, cls
        return made

    def call(self, fn: Any, args: Rows[Any], named: Optional[Dict[str, Any]] = None) -> Any:
        kind = type(fn)
        if kind is Fn:
            return self.enter(fn, args, named or {}, fn.this, fn.cls)
        if kind is Known:
            return self.library(fn.name, args, named or {})
        if kind is Bound:
            if fn.of is None and fn.cls is not None:
                return self.of_class(fn.cls, fn.name, [self.plain(one) for one in args])
            if fn.name[:1] == "\0":                                 # parent::f(), and PHP itself has it
                name = fn.name[1:].lower()
                if name == "__construct":
                    self.built(fn.of, [self.plain(one) for one in args], named or {})
                    return None
                return self.of_kind(fn.of, name, [self.plain(one) for one in args])
            return self.method(fn.of, fn.name, args, named or {})
        if kind is _Named:
            return self.enter(fn.fn, [fn.name, row_of([self.put_away(self.plain(one)) for one in args])], {}, fn.of, fn.fn.cls)
        for one in args:
            self.handed_out(one)
        return Thing()

    def handed_out(self, value: Any) -> None:
        """What somebody else gets: what stands in such a name is not known afterwards"""
        if type(value) is Cell:
            value.value = Thing()

    @staticmethod
    def plain(value: Any) -> Any:
        return value.value if type(value) is Cell else value

    def calls(self, value: Any, args: Rows[Any]) -> Any:
        """A function that another one was given is called"""
        fn = self.callable(value)
        return self.call(fn, [self.put_away(one) if type(one) is not Cell else one for one in args]) if fn is not None else self.wrong("TypeError")

    def method(self, of: Any, name: str, args: Rows[Any], named: Optional[Dict[str, Any]] = None) -> Any:
        kind, low = type(of), name.lower()
        if kind is Obj:
            fn = self.method_of(of.cls, low)
            if fn is not None:
                return self.enter(fn, args, named or {}, None if fn.static else of, fn.cls)
            if of.cls.kind and of.cls.kind != "plain":
                got = self.of_kind(of, low, [self.plain(one) for one in args])
                if got is not LACKS:
                    return got
            does = self.method_of(of.cls, "__call")
            if does is not None:
                return self.enter(does, [name, row_of([self.put_away(self.plain(one)) for one in args])], {}, of, does.cls)
            return Thing() if of.cls.loose else self.wrong("Error", "Call to undefined method " + of.cls.name + "::" + name + "()")
        if kind in (Fn, Bound, Known, _Named):
            return self.of_closure(of, low, args, named or {})
        for one in args:
            self.handed_out(one)
        return Thing() if kind is Thing else self.wrong("Error")

    def of_closure(self, of: Any, name: str, args: Rows[Any], named: Dict[str, Any]) -> Any:
        if name == "__invoke":
            return self.call(of, args, named)
        if name in ("call", "bindto") and args and type(of) is Fn:
            made = self.bound_to(of, args[0], args[1:] if name == "bindto" else [args[0]])
            return made if name == "bindto" else self.call(made, args[1:], named)
        return Thing()

    def bound_to(self, fn: Fn, this: Any, scope: Rows[Any]) -> Fn:
        made = Fn(fn.node, fn.name, fn.cls, this if type(this) is Obj else None)
        made.held, made.static, made.late = fn.held, fn.static, this.cls if type(this) is Obj else fn.late
        if scope:
            cls = scope[0].cls if type(scope[0]) is Obj else self.class_named(scope[0]) if type(scope[0]) is str else None
            made.cls = cls or made.cls
            made.late = made.late or cls
        return made

    def enter(self, fn: Fn, args: Rows[Any], named: Dict[str, Any], this: Any, cls: Optional[Class]) -> Any:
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
        f = Frame(fn, this, cls, this.cls if type(this) is Obj else fn.late)
        if fn.held:
            f.vars.update(fn.held)
        self.active[node], before = deep + 1, self.since.get(node)
        self.since[node] = asked
        try:
            self.refused = False
            if not self.hand_over(node, args, named, f):
                return self.wrong("TypeError" if self.refused else "ArgumentCountError")
            if self.gives_rows(node):
                return self.generator(node, f)
            body = node.body
            if body.kind != "BlockStatement":
                value = self.ev(body, f)
            else:
                got = self.ev(body, f)
                value = got[1] if type(got) is tuple and got[0] == "return" else None
            if type(value) is Cell:
                self.linked_to, value = value, value.value
            if node._fields.get("gives") and node.gives[0] not in ("void", "never"):
                value = self.own_fit(value, node.gives)
                if value is LACKS:
                    return self.wrong("TypeError")
            return value
        finally:
            self.active[node] = deep
            if before is None:
                self.since.pop(node, None)
            else:
                self.since[node] = before

    def hand_over(self, node: Any, args: Rows[Any], named: Dict[str, Any], f: Frame) -> bool:
        whole = node._fields.get("all_given")
        if whole is not None:
            f.vars[whole.bind] = row_of([self.put_away(self.plain(one)) for one in args])
        names = [(one.left if one.kind == "AssignmentPattern" else one).name[1:] for one in node.params if one.kind != "RestElement"] if named else []
        f.count = max([len(args)] + [i + 1 for i, name in enumerate(names) if name in named])
        for i, param in enumerate(node.params):
            ref = param._fields.get("ref")
            if param.kind == "RestElement":
                inner = param.argument
                target = inner.left if inner.kind == "AssignmentPattern" else inner
                rest = Arr()
                for one in args[i:]:
                    rest.push(one if ref else self.put_away(self.plain(one)))
                rest.items.update({k: self.put_away(v) for k, v in named.items()})
                f.vars[target.bind] = rest
                break
            target = param.left if param.kind == "AssignmentPattern" else param
            ref = ref or target._fields.get("ref")
            kinds = param._fields.get("fits") or ()
            if i < len(args) or target.name[1:] in named:
                value = args[i] if i < len(args) else named.pop(target.name[1:])
                if kinds and not ref:
                    held = self.plain(value)
                    if not (held is None and param.kind == "AssignmentPattern" and param.right.kind == "Literal" and param.right.value is None and param.right.raw == "null"):
                        value = self.own_fit(held, kinds)
                    if value is LACKS:
                        self.refused = True
                        if self.guarded:
                            return False
                        value = Thing()
                f.vars[target.bind] = value if ref else self.put_away(self.plain(value))
            elif param.kind == "AssignmentPattern" and type(args) is not Many:
                f.vars[target.bind] = self.put_away(self.ev(param.right, f))
            else:
                if self.guarded and type(args) is not Many:
                    return False
                f.vars[target.bind] = Thing()
        if whole is not None and f.count > len(args):               # f(b: 5): what stands before it counts as given, too
            for param in node.params[len(args):f.count]:
                f.vars[whole.bind].push(self.put_away(self.plain(f.vars[(param.left if param.kind == "AssignmentPattern" else param).bind])))
        return True

    def gives_rows(self, node: Any) -> bool:
        """Is there a yield in this function?"""
        got = self.inner.get(node)
        if got is None:
            todo, got = [node.body], False
            while todo and not got:
                one = todo.pop()
                got = one.kind == "Unknown" and str(one._fields.get("how", ""))[:5] == "yield"
                if one.kind not in _FUNCTIONS and one.kind not in _CLASSES or one is node.body:
                    todo += jh_jsparse.children(one)
            self.inner[node] = got
        return got

    def generator(self, node: Any, f: Frame) -> Obj:
        """All that a generator gives, at once: nobody else changes what it sees"""
        f.yields = []
        value: Any = None
        try:
            got = self.ev(node.body, f)
            value = got[1] if type(got) is tuple and got[0] == "return" else None
        except _Enough:
            pass
        cls = self.class_named("Generator")
        assert cls is not None
        return Obj(cls, {"\0at": 0, "\0value": value}, f.yields)

    def e_Unknown(self, node: Any, f: Frame) -> Any:
        how, parts = node._fields.get("how", ""), node._fields.get("parts") or []
        if not parts and how != "yield":                            # (broken off:  print;)
            return Thing()
        if how == "throw":
            raise Thrown(self.ev(parts[0], f))
        if how[:5] == "yield":
            if f.yields is None:
                return Thing()
            if how == "yield from":
                inner = self.ev(parts[0], f)
                rows = self.rows_of(inner)
                f.yields += [(Thing(), Thing())] if rows is None else rows
                return inner.fields.get("\0value") if type(inner) is Obj and inner.cls.kind == "generator" else None
            values = [self.ev(one, f) for one in parts]
            count = sum(1 for k, _ in f.yields if type(k) is int)
            f.yields.append((values[0], values[1]) if len(values) > 1 else (count, values[0] if values else None))
            if len(f.yields) >= _MOST_YIELDS:
                raise _Enough
            return Thing() if self.is_handed_in("send") else None
        values = [self.ev(one, f) for one in parts]
        if how == "print":
            self.say(values[0])
            return 1
        return Thing()

    def say(self, value: Any) -> None:
        """echo"""
        said = self.text(value)
        if self.buffers:
            self.buffers[-1].append(said)

    # -- statements -----------------------------------------------------------------------------------------------------------------

    def e_BlockStatement(self, node: Any, f: Frame) -> Any:
        said = node._fields.get("said")
        if said:
            for one in node.body:
                value = self.ev(one.expression, f)
                if said == "throw":
                    raise Thrown(value)
                self.say(value)
            return None
        return self.block(node.body, f)

    def block(self, body: Any, f: Frame, i: int = 0) -> Any:
        """The statements one after the other. What it gives: None, or how it was left: ("break", n), ("continue", n), ("return", value),
        ("goto", label)"""
        while i < len(body):
            one = body[i]
            i += 1
            try:
                got = self.ev(one, f)
            except (Thrown, Ended, _Enough):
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
                to = self.place_of(body, got[1]) if got[0] == "goto" else None
                if to is None:
                    return got
                i = to
        return None

    def e_ExpressionStatement(self, node: Any, f: Frame) -> None:
        self.ev(node.expression, f)

    def e_EmptyStatement(self, node: Any, f: Frame) -> None:
        return None

    def e_GotoStatement(self, node: Any, f: Frame) -> Any:
        return "goto", node._fields.get("to", "")

    def e_ReturnStatement(self, node: Any, f: Frame) -> Any:
        given = node.argument
        if given is not None and f.fn is not None and f.fn.node._fields.get("linked") and given.kind in ("Identifier", "MemberExpression", "NameOf"):
            return "return", self.cell(given, f)
        return "return", self.put_away(self.ev(given, f)) if given is not None else None

    def e_BreakStatement(self, node: Any, f: Frame) -> Any:
        return "break", node._fields.get("many", 1)

    def e_ContinueStatement(self, node: Any, f: Frame) -> Any:
        return "continue", node._fields.get("many", 1)

    def e_IfStatement(self, node: Any, f: Frame) -> Any:
        if self.sure(self.ev(node.test, f)):
            return self.ev(node.consequent, f)
        return self.ev(node.alternate, f) if node.alternate is not None else None

    def rounds(self, body: Any, f: Frame, goes_on: Callable[[bool], bool]) -> Any:
        """A loop: goes_on says whether there is another round, and makes it ready"""
        least = self.left - max(4000, self.left // 3)
        asked, unsure, first = self.asked, 0, True
        while goes_on(first):
            first = False
            got = self.ev(body, f)
            if type(got) is tuple:
                how, many = got
                if how in ("return", "goto"):
                    return got
                if many > 1:
                    return how, many - 1
                if how == "break":
                    return None
            if self.asked != asked:
                asked, unsure = self.asked, unsure + 1
                if unsure > MOST_ASKED:
                    return None
            if self.left < least:                                   # it would go on for ever, or nearly so
                self.whole = False
                return None
        return None

    def e_WhileStatement(self, node: Any, f: Frame) -> Any:
        more = node._fields.get("more") or ()

        def goes_on(first: bool) -> bool:
            for one in () if first else more:
                self.ev(one, f)
            return node.test is None or self.sure(self.ev(node.test, f))
        return self.rounds(node.body, f, goes_on)

    def e_DoWhileStatement(self, node: Any, f: Frame) -> Any:
        return self.rounds(node.body, f, lambda first: first or self.sure(self.ev(node.test, f)))

    def e_ForStatement(self, node: Any, f: Frame) -> Any:
        self.ev(node.init, f)

        def goes_on(first: bool) -> bool:
            if not first:
                self.ev(node.update, f)
            return self.sure(self.ev(node.test, f))
        return self.rounds(node.body, f, goes_on)

    def e_VariableDeclaration(self, node: Any, f: Frame) -> None:
        for one in node.declarations:
            if one.init is not None:
                self.assign(one.id, self.ev(one.init, f), f, {})

    def e_ForOfStatement(self, node: Any, f: Frame) -> Any:
        target, row = node.left.declarations[0].id, node.right
        pairs = row.kind == "Pairs"
        if node._fields.get("linked") and pairs and row.argument.kind in ("Identifier", "MemberExpression", "NameOf"):
            return self.linked_loop(node, target, row.argument, f)
        source = self.ev(row.argument, f)
        whole = source.items if type(source) is Arr and not source.loose else None
        if whole is not None:
            source.shared = True                                    # (who changes it meanwhile changes a copy)
        rows = self.rows_of(source) if whole is None else [(k, None) for k in whole]
        if rows is None:                                            # (nothing is known of what it goes through)
            rows = source.pairs() if type(source) is Arr else []
            rows = rows + [(Thing(), Thing())] * (1 + (self.pattern % 3 == 0))
            if type(source) is not Arr and not self.decide():
                return None
        at = iter(rows)

        def goes_on(first: bool) -> bool:
            one = next(at, None)
            if one is None:
                return False
            self.left -= 1
            value = one[1] if whole is None else self.plain(whole[one[0]])          # (as it is by now)
            if pairs:
                self.assign(target.elements[1], value, f, {})
                self.assign(target.elements[0], one[0], f, {})
            else:
                self.assign(target, value, f, {})
            return True
        return self.rounds(node.body, f, goes_on)

    def linked_loop(self, node: Any, target: Any, row: Any, f: Frame) -> Any:
        """foreach ($a as $k => &$v): it goes through the array as it is now, and sees what is put behind it meanwhile"""
        key, value = target.elements
        body = node.body.body[0] if node.body._fields.get("back") else node.body
        if type(self.quiet(row, f, {})) not in (Arr, Obj, Thing):
            return None
        outer = self.box(row, f, {})
        if type(outer) is Obj:
            for name in [k for k, _ in self.rows_of(outer) or ()]:
                if name in outer.fields:
                    self.linked(value, self.cell_of(outer.fields, name), f)
                    self.assign(key, name, f, {})
                    self.ev(body, f)
            return None
        if type(outer) is not Arr or outer.loose:
            self.linked(value, Cell(Thing()), f)
            self.assign(key, Thing(), f, {})
            return self.ev(body, f) if self.decide() else None
        at, names = 0, list(outer.items)

        def goes_on(first: bool) -> bool:
            nonlocal at, names, outer
            now = outer if first else self.quiet(row, f, {})
            if now is not outer:                                    # (a copy that was made meanwhile is changed as well: so does PHP)
                now = self.box(row, f, {})
            if type(now) is not Arr:
                return False
            if now is not outer or len(now.items) != len(names):
                last = names[at - 1] if 0 < at <= len(names) else None
                self.charge(len(now.items) >> 4)
                names, outer = list(now.items), now
                at = names.index(last) + 1 if last in now.items and at else at
            if at >= len(names):
                return False
            name = names[at]
            at += 1
            self.left -= 1
            self.linked(value, self.cell_of(now.items, name), f)
            self.assign(key, name, f, {})
            return True
        return self.rounds(body, f, goes_on)

    @staticmethod
    def cell_of(items: Dict[Any, Any], name: Any) -> Cell:
        held = items.get(name)
        if type(held) is not Cell:
            held = items[name] = Cell(held)
        return held

    def e_SwitchStatement(self, node: Any, f: Frame) -> Any:
        value, begins = self.ev(node.discriminant, f), None
        for i, one in enumerate(node.cases):
            if not one.default and one.body and self.sure(self.equal(value, self.ev(one.body[0].expression, f))):
                begins = i
                break
        if begins is None:
            begins = next((i for i, one in enumerate(node.cases) if one.default), len(node.cases))
        for one in node.cases[begins:]:
            got = self.block(one.body[not one.default:], f)
            if got is not None:
                if got[0] in ("return", "goto"):
                    return got
                return None if got[1] == 1 else (got[0], got[1] - 1)
        return None

    def e_TryStatement(self, node: Any, f: Frame) -> Any:
        got: Any = None
        caught = bool(node.handlers)
        try:
            self.guarded += 1
            try:
                got = self.ev(node.block, f)
            finally:
                self.guarded = max(0, self.guarded - 1)
        except Thrown as thrown:
            which = next((i for i, (kinds, _) in enumerate(node.which) if any(self.fits(thrown.value, kind) for kind in kinds)), None)
            try:
                if which is None:
                    raise
                got = self.handled(node, which, thrown.value, f)
            except Thrown:
                last = self.ev(node.finalizer, f) if node.finalizer is not None else None
                if last is not None:
                    return last
                raise
        if any(one not in self.entered for one in node.handlers):
            self.unneeded = self.unneeded or not self.pattern
        for i in range(len(node.handlers) if caught and self.pattern % 2 else 0):               # (and once as if something had gone wrong)
            if node.handlers[i] not in self.entered:
                other = self.quietly(lambda i=i: self.handled(node, i, Thing(), f))
                got = got if got is not None or type(other) is not tuple else other
        if node.finalizer is not None:
            last = self.ev(node.finalizer, f)
            got = last if last is not None else got
        return got

    def fits(self, value: Any, kind: str) -> bool:
        if type(value) is not Obj:
            return True
        got = self.is_a(value, kind)
        return self.sure(got)

    def handled(self, node: Any, which: int, value: Any, f: Frame) -> Any:
        self.entered.add(node.handlers[which])
        name = node.which[which][1]
        if name is not None:
            self.set_name(name.bind, value, f)
        return self.ev(node.handlers[which], f)

    # -- what is reckoned ----------------------------------------------------------------------------------------------------------

    def e_AssignmentExpression(self, node: Any, f: Frame) -> Any:
        if "called" in node._fields:                                # sort($a) is no  $a = sort($a)
            return self.ev(node._fields["called"][0], f)
        left, how = node.left, node.operator
        if how == "=":
            if left.kind in ("ArrayPattern", "ObjectPattern") and self.has_links(left):
                self.linked_parts(left, self.box(node.right, f, {}), f)
                return self.ev(node.right, f)
            if node._fields.get("same") and node.right.kind in ("Identifier", "MemberExpression", "NameOf", "Push", "CallExpression"):
                return self.linked(left, self.cell(node.right, f), f)
            early = self.early(left, f, {}) if left.kind in ("MemberExpression", "Push") else {}
            return self.assign(left, self.ev(node.right, f), f, early)
        early = self.early(left, f, {})
        if how == "??=":
            held = self.quiet(left, f, early)
            if type(held) is Thing:
                held = held if self.decide() else None
            return held if held is not None else self.assign(left, self.ev(node.right, f), f, early)
        value = self.ev(node.right, f)
        held = self.quiet(left, f, early)
        if how == "+=" and node._fields.get("sum"):
            made = self.reckon("plus", held, value)
        elif how == "+=":
            a, b = self.text(held), self.text(value)
            made = self.long(a + b) if type(a) is str and type(b) is str else Thing()
        else:
            made = self.reckon(how[:-1], held, value)
        self.assign(left, made, f, early)
        return made

    @staticmethod
    def parts_of(target: Any) -> Rows[Any]:
        return [one for one in target.elements if one is not None] if target.kind == "ArrayPattern" else [one.value for one in target.properties if one.kind == "Property"]

    def has_links(self, target: Any) -> bool:
        return any(one._fields.get("linked") or one.kind in ("ArrayPattern", "ObjectPattern") and self.has_links(one) for one in self.parts_of(target))

    def linked_parts(self, target: Any, outer: Any, f: Frame) -> None:
        """[&$a, [$b, &$c]] = $d"""
        rows = [(i, one) for i, one in enumerate(target.elements) if one is not None] if target.kind == "ArrayPattern" else \
            [(self.ev(one.key, f), one.value) for one in target.properties if one.kind == "Property"]
        for key, one in rows:
            name = key_of(key) if type(key) is not Thing else LACKS
            if type(outer) is not Arr or name is LACKS:
                self.assign(one, self.part(outer, key), f, {})
            elif one.kind in ("ArrayPattern", "ObjectPattern") and self.has_links(one):
                self.linked_parts(one, self.box_in(outer, key), f)
            elif one._fields.get("linked"):
                self.under(outer, name, None) if name not in outer.items else None
                self.linked(one, self.cell_of(outer.items, name), f)
            else:
                self.assign(one, self.part(outer, key), f, self.early(one, f, {}))

    def linked(self, left: Any, cell: Cell, f: Frame) -> Any:
        """$a = &$b"""
        if left.kind == "Identifier":
            self.home(left.bind, f)[left.bind] = cell
        elif left.kind == "MemberExpression" and left._fields.get("item"):
            outer, key = self.box(left.object, f, {}), self.key_at(left, f, {})
            name = key_of(key) if type(key) is not Thing else LACKS
            if type(outer) is Arr and name is not LACKS:
                outer.items.pop(name, None) if type(outer.items.get(name)) is Cell else None
                self.under(outer, name, cell)
        elif left.kind == "MemberExpression":
            of, name = self.ev(left.object, f), self.key_at(left, f, {})
            if type(of) is Obj and type(name) is str:
                of.fields[name] = cell
        return cell.value

    def quiet(self, node: Any, f: Frame, early: Dict[Any, Any]) -> Any:
        """What stands here now; a name that is not there yet is nothing"""
        kind = node.kind
        if kind == "Identifier" and node.name[:1] == "$":
            value = self.home(node.bind, f).get(node.bind, LACKS)
            value = value.value if type(value) is Cell else value
            return value if value is not LACKS else self.super(node.name) if node.name in _SUPERS else Thing() if self.is_open(node.bind, f) else None
        if kind == "MemberExpression" and node._fields.get("item"):
            of = self.quiet(node.object, f, early)
            key = self.key_at(node, f, early)
            if type(of) is Obj:
                does = self.method_of(of.cls, "offsetexists")
                there = self.enter(does, [key], {}, of, does.cls) if does is not None else self.of_kind(of, "offsetexists", [key])
                if there is not LACKS and not self.sure(there):
                    return None
            if type(of) is str and type(key) not in (Thing, Arr, Obj, Fn, Bound, Known) and letter_at(key) is LACKS:
                return None
            got = self.item(of, key)
            return got if got != "" or type(of) is not str else None
        if kind == "MemberExpression" and node._fields.get("by") not in ("::", "::$"):
            of = self.quiet(node.object, f, early)
            name = self.key_at(node, f, early)
            if type(of) is Obj and type(name) is str and name not in of.fields:
                does = self.method_of(of.cls, "__isset")
                if does is not None:
                    return self.field(of, name, f) if self.sure(self.enter(does, [name], {}, of, does.cls)) else None
                if not of.cls.loose:
                    return None
            return self.field(of, name, f)
        return self.ev(node, f)

    def e_UpdateExpression(self, node: Any, f: Frame) -> Any:
        early = self.early(node.argument, f, {})
        held = self.quiet(node.argument, f, early)
        up, kind = node.operator == "++", type(held)
        made: Any = Thing()
        if kind is int:
            made = held_as(held + 1 if up else held - 1)
        elif kind is float:
            made = held + 1 if up else held - 1
        elif held is None:
            made = 1 if up else None
        elif kind is bool:
            made = held
        elif kind is not Thing and kind is not str:
            return self.wrong("TypeError")
        elif kind is str:
            number = self.numeric(held) if self.is_numeric(held) else None
            made = held_as(number + (1 if up else -1)) if number is not None else "1" if up and not held else -1 if not held else next_text(held) if up else held
        self.assign(node.argument, made, f, early)
        if type(made) is str:
            self.note(node, made)
        return made if node.prefix else held

    def e_LogicalExpression(self, node: Any, f: Frame) -> Any:
        sign = node.operator
        if sign == "??":
            value = self.quiet(node.left, f, {})
            if type(value) is Thing and not self.choose(value):
                return self.ev(node.right, f)
            return value if value is not None else self.ev(node.right, f)
        value = self.ev(node.left, f)
        if node._fields.get("short"):                               # a ?: b
            return value if self.sure(value) else self.ev(node.right, f)
        if self.sure(value) is (sign == "||"):
            return sign == "||"
        other = self.ev(node.right, f)
        return Thing() if type(other) is Thing else self.truth(other)

    def e_ConditionalExpression(self, node: Any, f: Frame) -> Any:
        return self.ev(node.consequent if self.sure(self.ev(node.test, f)) else node.alternate, f)

    def e_Either(self, node: Any, f: Frame) -> Any:
        """match ($x) { 1, 2 => "a", default => "b" }"""
        value, other = self.ev(node.parts[0], f), None
        for option, which in zip(node.options, node.when or [()] * len(node.options)):
            if not which:
                other = option
            for i in which:
                if self.sure(self.same(value, self.ev(node.parts[i], f))):
                    return self.ev(option, f)
        return self.ev(other, f) if other is not None else self.wrong("UnhandledMatchError")

    def e_UnaryExpression(self, node: Any, f: Frame) -> Any:
        value, sign = self.ev(node.argument, f), node.operator
        if type(value) is Thing:
            return Thing()
        if sign == "!":
            return not self.truth(value)
        if sign == "-":
            return self.reckon("*", value, -1)
        if type(value) is str:
            return "".join(chr(~ord(one) & 255) for one in value)
        return ~value if type(value) is int else ~wrapped(value) if type(value) is float else self.wrong("TypeError")

    def e_BinaryExpression(self, node: Any, f: Frame) -> Any:
        sign = node._fields.get("said") or node.operator
        sign = "plus" if sign == "+" else sign
        if sign == "instanceof":
            value, right = self.ev(node.left, f), node.right
            if type(value) is Thing:
                return Thing()
            if right.kind == "Identifier" and right.name[:1] != "$":
                return self.is_a(value, right.name)
            cls = self.class_at(right, f)
            return self.is_a(value, cls.name) if cls is not None else Thing()
        if self.is_name(node.left):                                 # ($a + f(): $a is looked up when f is done)
            b = self.ev(node.right, f)
            return self.reckon(sign, self.ev(node.left, f), b)
        a = self.ev(node.left, f)
        return self.reckon(sign, a, self.ev(node.right, f))

    def reckon(self, sign: str, a: Any, b: Any) -> Any:
        if sign == "xor":
            return Thing() if type(a) is Thing or type(b) is Thing else self.truth(a) != self.truth(b)
        if type(a) is Thing or type(b) is Thing:
            return Thing()
        if sign in ("==", "!=", "<>"):
            got = self.equal(a, b)
            return got if type(got) is Thing else got == (sign == "==")
        if sign in ("===", "!=="):
            got = self.same(a, b)
            return got if type(got) is Thing else got == (sign == "===")
        if sign in ("<", ">", "<=", ">=", "<=>"):
            if type(a) is float and a != a or type(b) is float and b != b:
                return 1 if sign == "<=>" else False
            order = self.order(a, b) if sign not in (">", ">=") else self.order(b, a)
            if order is None:
                return Thing()
            return order if sign == "<=>" else order < 0 if sign in ("<", ">") else order <= 0
        if sign == "plus" and type(a) is Arr and type(b) is Arr:
            made = Arr(a.handed_on(), a.next)
            for k, v in b.handed_on().items():
                if k not in made.items:
                    made.items[k] = v
            made.next = max(a.next, b.next) if len(made.items) > len(a.items) else a.next
            made.loose = a.loose or b.loose
            return made
        if sign in ("|", "&", "^") and type(a) is str and type(b) is str:
            size = max(len(a), len(b)) if sign == "|" else min(len(a), len(b))
            do = {"|": lambda x, y: x | y, "&": lambda x, y: x & y, "^": lambda x, y: x ^ y}[sign]
            x, y = (one.ljust(size, "\0") if sign == "|" else one for one in (a, b))
            return "".join(chr(do(ord(p), ord(q))) for p, q in zip(x, y))
        p, q = self.numeric(a), self.numeric(b)
        if p is LACKS or q is LACKS:
            return self.wrong("TypeError")
        if type(p) is Thing or type(q) is Thing:
            return Thing()
        if sign in ("%", "<<", ">>", "|", "&", "^"):
            p, q = self.whole_of(a), self.whole_of(b)
        try:
            return self.of_numbers(sign, p, q)
        except OverflowError:
            return Thing()

    def of_numbers(self, sign: str, p: Any, q: Any) -> Any:
        if sign == "plus":
            return held_as(p + q)
        if sign == "-":
            return held_as(p - q)
        if sign == "*":
            return held_as(p * q)
        if sign == "/":
            if not q:
                return self.wrong("DivisionByZeroError", "Division by zero")
            return held_as(p // q) if type(p) is int and type(q) is int and not p % q else p / q
        if sign == "**":
            if type(p) is int and p in (0, 1) and type(q) is int and q > 0:
                return p
            if type(p) is int and type(q) is int and q >= 0:
                return held_as(p ** q) if q * max(1, abs(p).bit_length()) < 1100 else float(p) ** q
            if not p and q < 0 or p < 0 and q != int(q):
                return math.nan if p else math.inf
            return float(p) ** q
        p, q = wrapped(p), wrapped(q)
        if sign == "%":
            if not q:
                return self.wrong("DivisionByZeroError", "Modulo by zero")
            return abs(p) % abs(q) * (-1 if p < 0 else 1)
        if sign in ("<<", ">>"):
            if q < 0:
                return self.wrong("ArithmeticError", "Bit shift by negative number")
            return (wrapped(p << q) if q < 64 else 0) if sign == "<<" else p >> min(q, 64)
        return wrapped(p & q if sign == "&" else p | q if sign == "|" else p ^ q) if sign in ("&", "|", "^") else Thing()

    # -- what a value is as something else ---------------------------------------------------------------------------------------

    def text(self, value: Any) -> Any:
        """(string) $value; a Thing when that is not known"""
        kind = type(value)
        if kind is str:
            return value
        if kind is int:
            return str(value)
        if value is None or value is False:
            return ""
        if value is True:
            return "1"
        if kind is float:
            return jh_phptext.in_figures(value)
        if kind is Arr:
            return "Array"
        if kind is Obj:
            does = self.method_of(value.cls, "__tostring")
            if does is not None:
                got = self.enter(does, [], {}, value, does.cls)
                return got if type(got) in (str, Thing) else self.text(got)
        return Thing()

    @staticmethod
    def is_numeric(value: Any) -> bool:
        return type(value) in (int, float) or type(value) is str and _NUMBER_RE.fullmatch(value) is not None

    def numeric(self, value: Any) -> Any:
        """A value where a number is wanted: "12 apples" is 12; LACKS: the program stops there"""
        kind = type(value)
        if kind is int or kind is float:
            return value
        if value is None or kind is bool:
            return int(bool(value))
        if kind is str:
            return held_as(jh_phptext.number(value)) if _NUMBER_RE.match(value) else LACKS
        return Thing() if kind is Thing or kind is Obj else LACKS

    def whole_of(self, value: Any) -> Any:
        """(int) $value"""
        kind = type(value)
        if kind is int:
            return value
        if kind is str:
            return jh_phptext.whole(value)
        if kind is Arr:
            return int(bool(value.items))
        return wrapped(value) if kind in (float, bool) else 0 if value is None else Thing() if kind is Thing else 1

    def decimal(self, value: Any) -> Any:
        if type(value) is str:
            m = _NUMBER_RE.match(value)
            return float(m.group(1)) if m is not None else 0.0
        got = self.whole_of(value) if type(value) is not float else value
        return float(got) if type(got) in (int, float) else got

    @staticmethod
    def truth(value: Any) -> bool:
        kind = type(value)
        if kind is str:
            return value not in ("", "0")
        if kind is Arr:
            return bool(value.items) or value.loose
        return bool(value) if kind in (int, float, bool) else value is not None

    def sure(self, value: Any) -> bool:
        """Which way does it go?"""
        if type(value) is Thing:
            return self.choose(value)
        if type(value) is Arr and value.loose and not value.items:
            return self.decide()
        return self.truth(value)

    def same(self, a: Any, b: Any) -> Any:
        """a === b"""
        kind = type(a)
        if kind is Thing or type(b) is Thing:
            return Thing()
        if kind is not type(b):
            return False
        if kind is Arr:
            if a is b:
                return True
            if a.loose or b.loose:
                return Thing()
            if list(a.items) != list(b.items):
                return False
            self.charge(1)
            for x, y in zip(a.values(), b.values()):
                got = self.same(x, y)
                if got is not True:
                    return got
            return True
        if kind in (Obj, Fn, Bound, Known):
            return a is b
        return a == b

    def equal(self, a: Any, b: Any) -> Any:
        """a == b"""
        kinds = {type(a), type(b)}
        if Thing in kinds:
            return Thing()
        if kinds <= {int, float}:
            return a == b
        if a is None and type(b) is str or b is None and type(a) is str:
            return not a and not b if a in (None, "") and b in (None, "") else False
        if bool in kinds or type(None) in kinds:
            return self.truth(a) == self.truth(b)
        if kinds == {Arr}:
            if a is b:
                return True
            if a.loose or b.loose:
                return Thing()
            if len(a.items) != len(b.items) or set(a.items) != set(b.items):
                return False
            self.charge(1)
            for key, one in a.pairs():
                got = self.equal(one, self.plain(b.items[key]))
                if got is not True:
                    return got
            return True
        if Arr in kinds:
            return False
        if kinds == {Obj}:
            if a is b:
                return True
            if a.cls is not b.cls or a.cls.enum:
                return False
            if a.cls.loose or a.data is not None or b.data is not None:
                return Thing()
            if set(a.fields) != set(b.fields):
                return False
            for name, one in a.fields.items():
                got = self.equal(self.plain(one), self.plain(b.fields[name]))
                if got is not True:
                    return got
            return True
        if Obj in kinds:
            of, other = (a, b) if type(a) is Obj else (b, a)
            order = self.order(of, other) if type(other) in (str, int, float) else None
            return Thing() if order is None else order == 0
        if kinds & {Fn, Bound, Known, _Named} and not kinds & {str, int, float}:
            return a is b
        order = self.order(a, b)
        return Thing() if order is None else order == 0

    def order(self, a: Any, b: Any) -> Optional[int]:
        """a <=> b; None: it is not known"""
        x, y = type(a), type(b)
        if x is Thing or y is Thing:
            return None
        if x is str and y is str:
            p, q = _NUMBER_RE.fullmatch(a), _NUMBER_RE.fullmatch(b)
            if p is not None and q is not None:
                a, b = self.numeric(a), self.numeric(b)
            return (a > b) - (a < b)
        if a is None and y is str or b is None and x is str:
            a, b = a or "", b or ""
            return (a > b) - (a < b)
        if x is bool or y is bool or a is None or b is None:
            return self.truth(a) - self.truth(b)
        if x is str and y in (int, float) or y is str and x in (int, float):
            said, number = (a, b) if x is str else (b, a)
            if _NUMBER_RE.fullmatch(said) is None:
                other = self.text(number)
                got = (said > other) - (said < other)
            else:
                held = self.numeric(said)
                got = (held > number) - (held < number)
            return got if x is str else -got
        if x in (int, float) and y in (int, float):
            return (a > b) - (a < b)
        if x is Arr and y is Arr:
            if a.loose or b.loose:
                return None
            if len(a.items) != len(b.items):
                return 1 if len(a.items) > len(b.items) else -1
            self.charge(1)
            for key, one in a.pairs():
                if key not in b.items:
                    return 1
                got_ = self.order(one, self.plain(b.items[key]))
                if got_ is None or got_:
                    return got_
            return 0
        if x is Arr and y in (str, int, float) or y is Arr and x in (str, int, float):
            return 1 if x is Arr else -1
        for one, other, turned in ((a, b, 1), (b, a, -1)):
            if type(one) in (Fn, Bound, Known, Obj) and type(other) in (Arr, str, int, float):      # (the objects of the language count as 1)
                if type(one) is Obj and type(other) is str and (one.cls.loose or self.method_of(one.cls, "__tostring") is not None or one.cls.kind):
                    got = self.text(one)
                    order = self.order(got, other) if type(got) is str else None
                else:
                    order = 1 if type(other) in (Arr, str) else self.order(1, other) if type(one) is not Obj or not one.cls.loose else None
                return order if order is None else order * turned
        return 0 if a is b else None

    # -- the classes that PHP has ---------------------------------------------------------------------------------------------------

    def of_kind(self, of: Obj, name: str, args: Rows[Any]) -> Any:
        do = getattr(self, "k_" + of.cls.kind, None)
        got = do(of, name, args) if do is not None else LACKS
        return got

    def k_exception(self, of: Obj, name: str, args: Rows[Any]) -> Any:
        if name in ("getmessage", "getcode", "getprevious"):
            return self.plain(of.fields.get(name[3:]))
        return Thing() if name in ("getfile", "getline", "gettrace", "gettraceasstring", "__tostring") else LACKS

    def k_array(self, of: Obj, name: str, args: Rows[Any]) -> Any:
        data = of.data
        if name == "offsetget":
            return self.item(data, args[0])
        if name in ("offsetset", "append"):
            if name == "append" or args[0] is None:
                self.put_behind(data, args[-1])
            else:
                self.put_item(data, args[0], self.put_away(args[1]))
            return None
        if name == "offsetexists":
            return self.has(data, args[0])
        if name == "offsetunset":
            data.items.pop(key_of(args[0]), None)
            return None
        if name == "count":
            return Thing() if data.loose else len(data.items)
        if name in ("getarraycopy", "exchangearray"):
            held = data
            if name[0] == "e":
                of.data = self.mine(self.put_away(args[0])) if type(args[0]) is Arr else _loose()
            return self.put_away(held) if name[0] == "e" else self.mine_too(held)
        if name == "getiterator":
            cls = self.class_named("ArrayIterator")
            assert cls is not None
            return Obj(cls, None, self.mine_too(data))
        if name in ("ksort", "asort", "uasort", "uksort"):
            return self.library(name, [Cell(data), *args], {})
        if name in ("current", "key", "next", "rewind", "valid"):
            rows = data.pairs()
            if name in ("next", "rewind"):
                data.at = data.at + 1 if name == "next" else 0
                return None
            return data.at < len(rows) if name == "valid" else (rows[data.at][name == "current"] if data.at < len(rows) else None)
        return LACKS

    def mine_too(self, value: Arr) -> Arr:
        """A copy in any case"""
        held, value.shared = value.shared, True
        made = self.mine(value)
        value.shared = held
        return made

    def k_fixed(self, of: Obj, name: str, args: Rows[Any]) -> Any:
        if name == "toarray":
            return self.mine_too(of.data)
        if name == "getsize":
            return len(of.data.items)
        if name == "setsize" and type(args[0]) is int and 0 <= args[0] <= MOST_ITEMS:
            row = of.data.values()[:args[0]]
            of.data = row_of(row + [None] * (args[0] - len(row)))
            return True
        return self.k_array(of, name, args)

    def k_row(self, of: Obj, name: str, args: Rows[Any]) -> Any:
        row = of.data
        if name in ("push", "enqueue", "unshift"):
            row.insert(0 if name == "unshift" else len(row), self.put_away(args[0]))
            return None
        if name in ("pop", "shift", "dequeue", "top", "bottom"):
            if not row:
                return self.wrong("RuntimeException")
            return row.pop(-1 if name == "pop" else 0) if name in ("pop", "shift", "dequeue") else row[-1 if name == "top" else 0]
        if name in ("count", "isempty"):
            return len(row) if name == "count" else not row
        if name == "toarray":
            return row_of(row)
        if name in ("offsetget", "offsetset", "offsetexists", "offsetunset"):
            at = args[0]
            if name == "offsetset" and at is None:
                row.append(self.put_away(args[1]))
                return None
            if type(at) is not int:
                return Thing()
            at = len(row) - 1 - at if of.cls.kind == "stack" else at
            if name == "offsetexists":
                return 0 <= at < len(row)
            if not 0 <= at < len(row):
                return self.wrong("OutOfRangeException")
            if name == "offsetset":
                row[at] = self.put_away(args[1])
            elif name == "offsetunset":
                del row[at]
            return row[at] if name == "offsetget" else None
        if name in ("rewind", "next", "valid", "current", "key"):
            at = of.fields.get("\0at", 0)
            if name in ("rewind", "next"):
                of.fields["\0at"] = 0 if name == "rewind" else at + 1
                return None
            held = row[::-1] if of.cls.kind == "stack" else row
            return at < len(held) if name == "valid" else (len(held) - 1 - at if of.cls.kind == "stack" else at) if name == "key" else held[at] if at < len(held) else None
        return None if name == "setiteratormode" else LACKS

    k_stack = k_row

    def k_storage(self, of: Obj, name: str, args: Rows[Any]) -> Any:
        """SplObjectStorage: rows of [object, value]"""
        at = next((i for i, one in enumerate(of.data) if args and one[0] is args[0]), None)
        if name in ("attach", "offsetset"):
            if at is not None:
                of.data.pop(at)
            of.data.insert(len(of.data) if at is None else at, [args[0], args[1] if len(args) > 1 else None])
            return None
        if name in ("contains", "offsetexists"):
            return at is not None
        if name in ("detach", "offsetunset"):
            if at is not None:
                of.data.pop(at)
            return None
        if name == "offsetget":
            return of.data[at][1] if at is not None else self.wrong("UnexpectedValueException")
        return len(of.data) if name == "count" else LACKS

    def k_generator(self, of: Obj, name: str, args: Rows[Any]) -> Any:
        if "\0at" not in of.fields:                                 # (nobody can make one like that)
            return Thing()
        at, rows = of.fields["\0at"], of.data
        if name in ("next", "rewind"):
            of.fields["\0at"] = at + 1 if name == "next" else at
            return None
        if name in ("current", "key"):
            return rows[at][name == "current"] if at < len(rows) else None
        if name == "valid":
            return at < len(rows)
        if name == "send":                                          # (what it would do with the value is not followed)
            of.fields["\0at"] = at + 1
            return Thing()
        return of.fields["\0value"] if name == "getreturn" else LACKS

    def k_reflection(self, of: Obj, name: str, args: Rows[Any]) -> Any:
        about, kind = of.data or [], of.cls.name
        if not about:
            return Thing()
        if kind == "ReflectionFunction":
            if name in ("invoke", "invokeargs"):
                given = args if name == "invoke" else args[0].values() if args and type(args[0]) is Arr else []
                return self.calls(about[0], given)
            return self.text(about[0]) if name == "getname" and type(about[0]) is str else self.callable(about[0]) if name == "getclosure" else Thing()
        if kind == "ReflectionMethod":
            if len(about) < 2:
                about = str(about[0]).split("::")[:2] if type(about[0]) is str else about
            if len(about) < 2 or type(about[1]) is not str:
                return Thing()
            if name in ("invoke", "invokeargs"):
                given = args[1:] if name == "invoke" else args[1].values() if len(args) > 1 and type(args[1]) is Arr else []
                if args and type(args[0]) is Obj:
                    return self.method(args[0], about[1], given)
                return self.calls(row_of([about[0].cls.name if type(about[0]) is Obj else about[0], about[1]]), given)
            return about[1] if name == "getname" else None if name == "setaccessible" else Thing()
        cls = about[0].cls if type(about[0]) is Obj else self.class_named(about[0]) if type(about[0]) is str else None
        if cls is None:
            return Thing()
        if name in ("newinstance", "newinstanceargs", "newinstancewithoutconstructor"):
            if name == "newinstancewithoutconstructor":
                made = Obj(cls)
                self.fill(cls, made)
                return made
            return self.instance(cls, args if name == "newinstance" else args[0].values() if args and type(args[0]) is Arr else [], {})
        if name in ("getname", "getshortname", "getnamespacename", "innamespace"):
            return cls.full() if name == "getname" or cls.name[-10:] == "@anonymous" else cls.name if name == "getshortname" else cls.space if name[0] == "g" else bool(cls.space)
        if name == "getconstant" and args and type(args[0]) is str:
            return self.const_of(cls, args[0])
        if name == "getconstants":
            return Arr({k: self.const_of(cls, k) for one in cls.above() for k in one.consts})
        if name in ("hasmethod", "hasproperty") and args and type(args[0]) is str:
            return self.method_of(cls, args[0].lower()) is not None if name == "hasmethod" else any(args[0] in (k for k, _ in one.fields) for one in cls.above())
        return Thing()

    def of_class(self, cls: Class, name: str, args: Rows[Any]) -> Any:
        """K::name() of a class of which PHP, or the kind of the class, has the method"""
        low = name.lower()
        if cls.enum and low in ("cases", "from", "tryfrom"):
            if low == "cases":
                return row_of(cls.cases.values())
            for one in cls.cases.values():
                if args and self.equal(one.fields.get("value"), args[0]) is True:
                    return one
            return self.wrong("ValueError") if low == "from" else None
        if cls.kind == "closure":
            if low == "fromcallable" and args:
                got = self.callable(args[0])
                return got if got is not None else self.wrong("TypeError")
            if low == "bind" and len(args) > 1 and type(args[0]) is Fn:
                return self.bound_to(args[0], args[1], args[2:])
        if cls.kind == "fixed" and low == "fromarray" and args and type(args[0]) is Arr:
            return Obj(cls, None, row_of(args[0].values()))
        return Thing() if cls.loose or cls.kind else self.wrong("Error", "Call to undefined method " + cls.name + "::" + name + "()")

    # -- the functions that PHP has --------------------------------------------------------------------------------------------------

    def fitted(self, value: Any, kind: str, own: bool) -> Any:
        """A value as a parameter of this kind takes it (see _TAKES); LACKS: it takes none like that. own: of a function of this file"""
        of = type(value)
        if of is Thing or "m" in kind:
            return value
        if of is Arr:
            return value if "a" in kind or "c" in kind else LACKS
        if of in (Fn, Bound, Known, Class):
            return value if "c" in kind or "o" in kind else LACKS
        if of is Obj:
            if "o" in kind or "T" in kind or "C" in kind or "c" in kind and self.method_of(value.cls, "__invoke") is not None:
                return value
            return self.text(value) if "s" in kind and (value.cls.loose or self.method_of(value.cls, "__tostring") is not None or value.cls.kind) else LACKS
        if value is None:
            return None if "n" in kind else LACKS if own else "" if "s" in kind else 0 if "i" in kind else 0.0 if "f" in kind else False if "b" in kind else LACKS
        if (of is str and ("s" in kind or "c" in kind) or of is int and "i" in kind or of is float and "f" in kind or of is bool and "b" in kind):
            return value
        if self.strict:
            return float(value) if of is int and "f" in kind else LACKS
        number = value if of is not str else self.numeric(value) if self.is_numeric(value) else LACKS
        if "i" in kind and number is not LACKS and not (type(number) is float and "f" in kind):
            if type(number) is not float or math.isfinite(number) and -_WHOLE <= number < _WHOLE:
                return int(number)
        if "f" in kind and number is not LACKS:
            return float(number)
        return self.text(value) if "s" in kind else self.truth(value) if "b" in kind else LACKS

    def own_fit(self, value: Any, kinds: Tuple[str, ...], cls: Optional[Class] = None) -> Any:
        """function f(?int $a): string"""
        if not kinds or type(value) is Thing or "mixed" in kinds:
            return value
        said = "".join(_KINDS_OF.get(one, "") for one in kinds)
        if any(one not in _KINDS_OF for one in kinds):              # (the name of a class, or something newer)
            if type(value) in (Obj, Fn, Bound, Known, Class):
                return value
            said += "x"
        if "callable" in kinds and type(value) in (str, Arr) and "s" not in said and "a" not in said and self.callable(value) is None:
            return LACKS
        return self.fitted(value, said, True)

    def handed(self, name: str, args: Rows[Any], named: Dict[str, Any]) -> Optional[Rows[Any]]:
        """What a function of PHP makes of its arguments before it begins (None: that cannot be said)"""
        takes = _takes().get(name)
        if takes is None:
            return None if named else args
        if named:
            names = [one[1] for one in takes]
            args = args + [LACKS] * (max(names.index(k) for k in named) + 1 - len(args)) if all(k in names for k in named) else []
            for k, v in named.items():
                if not args or args[names.index(k)] is not LACKS:
                    return self.stopped("Error")
                args[names.index(k)] = v
            if any(one is LACKS for one in args):
                return None if not any(one is LACKS and not takes[i][2] for i, one in enumerate(args)) else self.stopped("ArgumentCountError")
        many = bool(takes) and takes[-1][2] == "*"
        if type(args) is Many and len(args) < len(takes):
            return None
        if len(args) < sum(not one[2] for one in takes) or len(args) > len(takes) and not many:
            return self.stopped("ArgumentCountError")
        out = []
        for i, one in enumerate(args):
            value = self.plain(one)
            got = self.fitted(value, takes[min(i, len(takes) - 1)][0], False)
            if got is LACKS or "c" in takes[min(i, len(takes) - 1)][0] and got is not None and self.callable(got) is None:
                return self.stopped("TypeError")
            if takes[min(i, len(takes) - 1)][1] == "encoding" and type(got) is str and got.lower() not in ("utf-8", "utf8") and name[:3] == "mb_":
                return self.stopped("ValueError") if got.lower() not in _ENCODINGS else None
            out.append(one if got is value else got)
        return out

    def stopped(self, name: str) -> None:
        self.wrong(name)                                            # (when somebody waits for it, this does not come back)

    def library(self, name: str, args: Rows[Any], named: Dict[str, Any]) -> Any:
        self.left -= 1
        do = _DOES.get(name)
        if do is not None or name in _TEXTS:
            fit = self.handed(name, args, named)
            if fit is None:
                return Thing()
            args = fit
        if do is not None:
            by_ref = _BY_REF.get(name, ())
            values = [(one if type(one) is Cell else Cell(one)) if i in by_ref else self.plain(one) for i, one in enumerate(args)]
            self.charge(sum(len(one) for one in values if type(one) is str) >> 8)
            try:
                return do(self, *values)
            except (TypeError, ValueError, IndexError, KeyError, AttributeError, OverflowError, UnicodeError, ZeroDivisionError, re.error):
                return Thing()                                      # (it is not called like that)
        values = [self.plain(one) for one in args]
        if name in _TEXTS:
            return self.of_texts(name, values)
        for one in args:
            self.handed_out(one)
        return Thing()

    def of_texts(self, name: str, args: Rows[Any]) -> Any:
        """One of the functions on texts that jh_phptext works out"""
        given: Rows[Any] = []
        if name in ("sprintf", "vsprintf"):                         # (null and false are an empty text there)
            args = [Arr({k: self.text(v) if v is None or type(v) is bool else v for k, v in one.pairs()}) if type(one) is Arr and not one.loose else
                    self.text(one) if one is None or type(one) is bool else one for one in args]
        for one in args:
            kind = type(one)
            if kind is Arr:
                if one.loose:
                    return Thing()
                rows = [(k, self.text(v)) for k, v in one.pairs()]
                if any(type(v) is Thing for _, v in rows):
                    return Thing()
                given.append({str(k): v for k, v in rows} if name == "strtr" else [v for _, v in rows])
            elif kind in (str, int, float):
                given.append(one)
            elif one is None or kind is bool:
                given.append(int(one) if kind is bool else None if given else "")
            else:
                got = self.text(one)
                if type(got) is Thing:
                    return Thing()
                given.append(got)
        if not given:
            return Thing()
        if type(given[0]) is float:
            given[0] = jh_phptext.in_figures(given[0])
        got = jh_phptext.worked_out(name, given)
        return self.back(got, name)

    def back(self, got: Any, name: str = "") -> Any:
        """What jh_phptext gives, as a value"""
        if got is ... or isinstance(got, Either):
            return Thing()
        if got is None:
            return False if name in _OR_FALSE else Thing()
        if type(got) is list:
            row = [self.back(one) for one in got]
            return row_of(row) if not any(one is ... for one in got) else Thing()
        if type(got) is dict:
            return Arr({key_of(k): self.back(v) for k, v in got.items()})
        return self.long(got) if type(got) is str else held_as(got)

    def arr(self, value: Any) -> Arr:
        """An array of which everything is known, or none of this is worked out"""
        if type(value) is not Arr or value.loose:
            raise TypeError
        self.charge(len(value.items) >> 4)
        return value

    def said(self, value: Any) -> str:
        got = self.text(value)
        if type(got) is not str:
            raise TypeError
        return got

    def number(self, value: Any) -> int:
        got = self.whole_of(value)
        if type(got) is not int:
            raise TypeError
        return got

    def has(self, of: Any, key: Any) -> Any:
        """isset($of[$key])"""
        got = self.item(of, key)
        return got if type(got) is Thing else got is not None

    def compare(self, flags: Any = 0) -> Callable[[Any, Any], int]:
        """How sort() compares"""
        flags = flags if type(flags) is int else 0
        kind, any_case = flags & ~8, flags & 8
        kind = kind if kind in (1, 2, 5, 6) else 0

        def one(a: Any, b: Any) -> int:
            if kind == 2:
                a, b = self.said(a), self.said(b)
                a, b = (a.lower(), b.lower()) if any_case else (a, b)
                return (a > b) - (a < b)
            if kind == 1:
                a, b = self.decimal(a), self.decimal(b)
            elif kind:
                raise TypeError
            got = self.order(a, b)
            if got is None:
                raise TypeError
            return got
        return one

    def by(self, fn: Any) -> Callable[[Any, Any], int]:
        """How usort() compares: true and false are no numbers, and then it asks the other way round"""
        def one(a: Any, b: Any) -> int:
            got = self.calls(fn, [a, b])
            if type(got) is Thing:
                raise TypeError
            if type(got) is bool:
                return 1 if got else -1 if self.truth(self.calls(fn, [b, a])) else 0
            return self.number(got)
        return one

    def sorted_by(self, cell: Cell, order: Callable[[Any, Any], int], turned: bool = False, keys: bool = False, keep: bool = False) -> Any:
        rows = self.arr(cell.value).pairs()
        if not rows:
            return True
        at = 0 if keys else 1

        def above(one: Tuple[int, Any], other: Tuple[int, Any]) -> bool:
            a, b = one[1][at], other[1][at]
            got = order(b, a) if turned else order(a, b)
            return got > 0 or not got and one[0] > other[0]
        numbered = list(enumerate(rows))
        _in_order(numbered, 0, len(numbered), above)
        held = self.arr(cell.value).handed_on()
        rows = [(one[0], held[one[0]]) for _, one in numbered]
        cell.value = Arr(dict(rows), self.arr(cell.value).next) if keep or keys else row_of(v for _, v in rows)
        return True

    def pattern_of(self, said: Any, text: str) -> jh_patterns.Pattern:
        got = jh_phptext.pattern_of(self.said(said), text)
        if got is None:
            raise TypeError
        return got

    def in_steps(self, texts: Any, change: Callable[[str], Any]) -> Any:
        """For a text, or for each one of an array"""
        if type(texts) is not Arr:
            return change(self.said(texts))
        return Arr({k: change(self.said(v)) for k, v in self.arr(texts).pairs()})

    def shown(self, value: Any, deep: int = 0) -> str:
        """var_export"""
        kind = type(value)
        if value is None or kind is bool:
            return "NULL" if value is None else "true" if value else "false"
        if kind is int:
            return str(value)
        if kind is float:
            said = jh_phptext.in_figures(value, 17)
            return said if not said.lstrip("-").isdigit() else said + ".0"
        if kind is str:
            self.charge(len(value) >> 8)
            return "'" + value.replace("\\", "\\\\").replace("'", "\\'").replace("\0", "' . \"\\0\" . '") + "'"
        self.charge(1)
        rows, room = self.arr(value).pairs(), "  " * deep
        out = [room + "  " + (str(k) if type(k) is int else self.shown(k)) + " => " + ("\n" + room + "  " if type(v) is Arr else "") + self.shown(v, deep + 1) + ",\n" for k, v in rows]
        return "array (\n" + "".join(out) + room + ")"

    def printed(self, value: Any, deep: int = 0) -> str:
        """print_r"""
        if type(value) is not Arr:
            said = self.said(value)
            self.charge(len(said) >> 8)
            return said
        self.charge(1)
        room = " " * 8 * deep
        rows = ["%s    [%s] => %s\n" % (room, k, self.printed(v, deep + 1)) for k, v in self.arr(value).pairs()]
        return "Array\n" + room + "(\n" + "".join(rows) + room + ")\n" + ("" if not deep else "")

    def as_json(self, value: Any, flags: int = 0) -> str:
        kind = type(value)
        if value is None or kind is bool:
            return "null" if value is None else "true" if value else "false"
        if kind is int:
            return str(value)
        if kind is float:
            return jh_phptext.in_figures(value, 17).replace("E", "e")
        if kind is str:
            self.charge(len(value) >> 8)
            said = json.dumps(value.encode("latin-1").decode("utf-8"), ensure_ascii=not flags & 256)
            return as_bytes(said if flags & 64 else said.replace("/", "\\/"))
        self.charge(1)                                              # ($x = [$x, $x] in a loop: each of them is gone through)
        rows = self.arr(value).pairs() if kind is Arr else [(k, self.plain(v)) for k, v in value.fields.items()] if kind is Obj and not value.cls.loose and value.data is None and \
            not value.cls.hidden and self.method_of(value.cls, "jsonserialize") is None else self.arr(value).pairs()
        if flags & ~(64 | 256 | 16):
            raise TypeError
        if kind is Arr and [k for k, _ in rows] == list(range(len(rows))) and not flags & 16:
            return "[" + ",".join(self.as_json(v, flags) for _, v in rows) + "]"
        return "{" + ",".join(self.as_json(str(k), flags) + ":" + self.as_json(v, flags) for k, v in rows) + "}"

    def from_json(self, value: Any, tables: Any) -> Any:
        if type(value) is list:
            return row_of(self.from_json(one, tables) for one in value)
        if type(value) is dict:
            made = {key_of(k) if tables is True else k: self.from_json(v, tables) for k, v in value.items()}
            return Arr(made) if tables is True else Obj(self.classes.get("stdclass") or self.class_named("stdClass"), made)      # type: ignore[arg-type]
        return held_as(value)

    def written_out(self, value: Any) -> str:
        """serialize"""
        kind = type(value)
        if value is None:
            return "N;"
        if kind is bool or kind is int:
            return "%s:%d;" % ("b" if kind is bool else "i", value)
        if kind is float:
            return "d:" + jh_phptext.in_figures(value, 17) + ";"
        if kind is str:
            self.charge(len(value) >> 8)
            return 's:%d:"%s";' % (len(value), value)
        self.charge(1)
        rows = self.arr(value).pairs()
        return "a:%d:{%s}" % (len(rows), "".join(self.written_out(k) + self.written_out(v) for k, v in rows))


class _Named:
    """__callStatic, and the name with which it is called"""
    __slots__ = ("fn", "name", "of")

    def __init__(self, fn: Fn, name: str, of: Any = None) -> None:
        self.fn, self.name, self.of = fn, name, of


def _names_of(cls: Optional[Class]) -> Set[str]:
    return {name for one in cls.above() for name in one.methods} if cls is not None else set()


def _loose() -> Arr:
    made = Arr()
    made.loose = True
    return made


# ---------------------------------------------------------------------------------------------------------------------------
# The functions that ask for the names around them, and those that are no functions at all
# ---------------------------------------------------------------------------------------------------------------------------

def _is_set(run: PhpRun, node: Any, f: Frame) -> Any:
    for one in node.arguments:
        got = run.quiet(one, f, {})
        if type(got) is Thing:
            if not run.choose(got):
                return False
        elif got is None:
            return False
    return True


def _is_empty(run: PhpRun, node: Any, f: Frame) -> Any:
    got = run.quiet(node.arguments[0], f, {}) if node.arguments else None
    return not run.sure(got)


def _unset(run: PhpRun, node: Any, f: Frame) -> None:
    for one in node.arguments:
        while one.kind == "ParenthesizedExpression":
            one = one.expression
        if one.kind == "Identifier":
            f.vars.pop(one.bind, None)
        elif one.kind == "MemberExpression" and one._fields.get("item"):
            of, key = run.quiet(one.object, f, {}), run.key_at(one, f, {})
            if type(of) is Arr:
                name = key_of(key) if type(key) is not Thing else LACKS
                if name is LACKS and type(key) is not Thing:
                    run.wrong("TypeError")
                    continue
                of = run.box(one.object, f, {})
                of.items.pop(name, None)
                of.loose = of.loose or name is LACKS
            elif type(of) is Obj:
                does = run.method_of(of.cls, "offsetunset")
                if does is None and of.cls.kind not in ("array", "fixed", "row", "stack", "storage"):
                    run.no_items(of)
                    continue
                run.enter(does, [key], {}, of, does.cls) if does is not None else run.of_kind(of, "offsetunset", [key])
            elif type(of) is not Thing and of is not None and of is not False:
                run.wrong("Error")
        elif one.kind == "MemberExpression":
            of, key = run.ev(one.object, f), run.key_at(one, f, {})
            if type(of) is Obj and type(key) is str:
                if key not in of.fields:
                    does = run.method_of(of.cls, "__unset")
                    if does is not None:
                        run.enter(does, [key], {}, of, does.cls)
                of.fields.pop(key, None)
        elif one.kind == "NameOf":
            bind = run.named_bind(one, f)
            f.vars.pop(bind, None)


def _compact(run: PhpRun, node: Any, f: Frame) -> Any:
    made, todo = Arr(), [run.ev(one, f) for one in node.arguments]
    while todo:
        one = todo.pop(0)
        if type(one) is Arr and not one.loose:
            todo[:0] = one.values()
        elif type(one) is str:
            bind = node.scope.names.get("$" + one) or (f.named or {}).get(one)
            value = run.home(bind, f).get(bind, LACKS) if bind is not None else LACKS
            if value is not LACKS:
                made.items[key_of(one)] = run.put_away(run.plain(value))
        else:
            made.loose = True
    return made


def _extract(run: PhpRun, node: Any, f: Frame) -> Any:
    values = [run.ev(one, f) for one in node.arguments]
    if not values or type(values[0]) is not Arr or values[0].loose:
        f.loose = True
        return Thing()
    how, before = values[1] if len(values) > 1 else 0, values[2] if len(values) > 2 else ""
    if how not in (0, 1, 2, 3) or type(before) is not str:
        return Thing()
    count = 0
    for key, value in values[0].pairs():
        name = str(key)
        bind = node.scope.names.get("$" + name) or run.loose_name(name, f)
        there = run.home(bind, f).get(bind, LACKS) is not LACKS
        if how == 1 and there:
            continue
        if how == 3 or how == 2 and there:
            name = before + "_" + name
            bind = node.scope.names.get("$" + name) or run.loose_name(name, f)
        if re.fullmatch(r"[A-Za-z_\x80-\xff][\w\x80-\xff]*", name):
            run.set_name(bind, run.put_away(value), f)
            count += 1
    return count


def _all_names(run: PhpRun, node: Any, f: Frame) -> Any:
    made = Arr()
    for name, bind in node.scope.names.items():
        value = f.vars.get(bind, LACKS)
        if name[:1] == "$" and value is not LACKS:
            made.items[name[1:]] = run.put_away(run.plain(value))
    return made


def _ends(run: PhpRun, node: Any, f: Frame) -> Any:
    for one in node.arguments:
        run.ev(one, f)
    raise Ended


def _class_of(run: PhpRun, node: Any, f: Frame) -> Any:
    if not node.arguments:
        return f.cls.full() if f.cls is not None else run.wrong("Error", "get_class() without arguments must be called from within a class")
    got = run.ev(node.arguments[0], f)
    return got.cls.full() if type(got) is Obj else "Closure" if type(got) in (Fn, Bound, Known) else Thing() if type(got) is Thing else run.wrong("TypeError")


def _object_vars(run: PhpRun, node: Any, f: Frame) -> Any:
    of = run.ev(node.arguments[0], f) if node.arguments else None
    if type(of) is not Obj or of.cls.loose:
        return Thing()
    return Arr({key_of(k): run.put_away(run.plain(v)) for k, v in of.fields.items() if k[:1] != "\0" and not run.is_hidden(of, k, f)})


def _class_methods(run: PhpRun, node: Any, f: Frame) -> Any:
    of = run.ev(node.arguments[0], f) if node.arguments else None
    cls = of.cls if type(of) is Obj else run.class_named(of) if type(of) is str else None
    if cls is None or any(one.loose or one.kind or one.node is None or one.node._fields.get("traits") for one in cls.above()):
        return Thing()
    out: Dict[str, str] = {}
    for one in cls.above():
        for member in one.node.body.body:
            if member.kind != "MethodDefinition" or member.method_kind in ("get", "set") or type(member.key.name) is not str:
                continue
            marks = member._fields.get("marks") or ()
            if "private" in marks and f.cls is not one or "protected" in marks and (f.cls is None or one not in f.cls.above() and f.cls not in one.above()):
                continue
            fn = one.methods.get(member.key.name.lower())
            out.setdefault(member.key.name.lower(), run.as_written(fn) if fn is not None else member.key.name)
    return row_of(list(out.values()))


def _set_before(name: str) -> Callable[..., Any]:
    """set_error_handler(f) gives back the one that was set before"""
    def one(run: PhpRun, handler: Any = None, *_: Any) -> Any:
        before = run.set_before.get(name, LACKS)
        run.set_before[name] = handler
        return Thing() if before is LACKS else before
    return one


def _define(run: PhpRun, node: Any, f: Frame) -> Any:
    values = [run.ev(one, f) for one in node.arguments]
    if len(values) > 1 and type(values[0]) is str:
        run.consts.setdefault(values[0].rpartition("\\")[2], run.put_away(values[1]))
        return True
    return Thing()


def _constant(run: PhpRun, node: Any, f: Frame) -> Any:
    name = run.ev(node.arguments[0], f) if node.arguments else None
    if type(name) is not str:
        return Thing()
    owner, two, last = name.partition("::")
    if two:
        cls = run.class_named(owner)
        return run.const_of(cls, last) if cls is not None else Thing()
    return run.constant(name.lstrip("\\"), f)


def _defined(run: PhpRun, node: Any, f: Frame) -> Any:
    name = run.ev(node.arguments[0], f) if node.arguments else None
    name = name.rpartition("\\")[2] if type(name) is str else ""
    return True if name in run.consts or name in _CONSTANTS else Thing()


_SCOPED: Dict[str, Callable[[PhpRun, Any, Frame], Any]] = {
    "isset": _is_set, "empty": _is_empty, "unset": _unset, "compact": _compact, "extract": _extract, "get_defined_vars": _all_names, "exit": _ends, "die": _ends, "get_class": _class_of,
    "define": _define, "constant": _constant, "defined": _defined, "func_num_args": lambda run, node, f: f.count, "get_called_class": lambda run, node, f: f.late.full() if f.late is not None else False,
    "get_object_vars": _object_vars, "get_class_methods": _class_methods}


# ---------------------------------------------------------------------------------------------------------------------------
# What the functions do. Each is given values; what one cannot do with what it is given gives a Thing
# ---------------------------------------------------------------------------------------------------------------------------

def _map(run: PhpRun, fn: Any, first: Any, *more: Any) -> Any:
    rows = run.arr(first)
    if not more:
        if fn is None:
            return first
        made = Arr({k: run.put_away(run.calls(fn, [v])) for k, v in rows.pairs()}, rows.next)
        return made
    columns = [run.arr(one).values() for one in (first, *more)]
    lines = [[column[i] if i < len(column) else None for column in columns] for i in range(max(map(len, columns)))]
    return row_of(row_of(line) if fn is None else run.put_away(run.calls(fn, line)) for line in lines)


def _filter(run: PhpRun, rows: Any, fn: Any = None, how: Any = 0) -> Any:
    out, held = {}, run.arr(rows).handed_on()
    for k, v in run.arr(rows).pairs():
        got = run.truth(v) if fn is None else run.calls(fn, [v] if not how else [k] if how == 2 else [v, k])
        if run.sure(got):
            out[k] = held[k]
    return Arr(out)


def _reduce(run: PhpRun, rows: Any, fn: Any, begins: Any = None) -> Any:
    for one in run.arr(rows).values():
        begins = run.calls(fn, [begins, one])
    return begins


def _walk(run: PhpRun, cell: Any, fn: Any, *more: Any) -> Any:
    held = cell.value
    if type(held) is Obj:
        return Thing()
    rows = cell.value = run.mine(run.arr(held))
    for k in list(rows.items):
        one = rows.items[k]
        inner = rows.items[k] = one if type(one) is Cell else Cell(one)
        run.calls(fn, [inner, k, *more])
    return True


def _merge(run: PhpRun, *rows: Any) -> Any:
    made = Arr()
    for one in rows:
        for k, v in run.arr(one).handed_on().items():
            if type(k) is str:
                made.items[k] = v
            else:
                made.push(v)
    return made


def _replace(run: PhpRun, *rows: Any) -> Any:
    made = Arr()
    for one in rows:
        for k, v in run.arr(one).handed_on().items():
            made.set(k, v)
    return made


def _push(run: PhpRun, cell: Any, *values: Any) -> Any:
    if type(cell.value) is not Arr:
        return Thing()
    cell.value = run.mine(cell.value)
    for one in values:
        run.put_behind(cell.value, one)
    return len(cell.value.items)


def _unshift(run: PhpRun, cell: Any, *values: Any) -> Any:
    rows = run.arr(cell.value)
    made = row_of(values)
    for k, v in rows.handed_on().items():
        if type(k) is str:
            made.items[k] = v
        else:
            made.push(v)
    cell.value = made
    return len(made.items)


def _pop(run: PhpRun, cell: Any) -> Any:
    rows = cell.value = run.mine(run.arr(cell.value))
    if not rows.items:
        return None
    key = next(reversed(rows.items))
    got = run.plain(rows.items.pop(key))
    rows.next -= key == rows.next - 1
    return got


def _shift(run: PhpRun, cell: Any) -> Any:
    rows = list(run.arr(cell.value).handed_on().items())
    if not rows:
        return None
    made = Arr()
    for k, v in rows[1:]:
        if type(k) is str:
            made.items[k] = v
        else:
            made.push(v)
    cell.value = made
    return run.plain(rows[0][1])


def _cased(key: str, how: Any) -> str:
    return "".join([one.upper() if how else one.lower() for one in key]) if key.isascii() else "".join([(one.upper() if how else one.lower()) if one.isascii() else one for one in key])


def _deep_merge(run: PhpRun, *rows: Any) -> Any:
    """array_merge_recursive: what stands under the same name comes one behind the other"""
    made = Arr()
    for one in rows:
        _merged_into(run, made, run.arr(one), 0)
    return made


def _merged_into(run: PhpRun, made: Arr, more: Arr, deep: int) -> None:
    run.charge(1 + len(more.items) // 8)
    for k, v in more.handed_on().items():
        if type(k) is not str:
            made.push(v)
        elif k not in made.items:
            made.items[k] = v
        elif deep > 20 or type(run.plain(v)) in (Obj, Thing) or type(run.plain(made.items[k])) in (Obj, Thing):
            raise TypeError
        else:
            old, new = run.plain(made.items[k]), run.plain(v)
            linked = old is None and type(made.items[k]) is Cell    # (and then PHP forgets that it was there)
            both = run.mine(run.put_away(old)) if type(old) is Arr else row_of([] if linked else [old])
            if type(new) is Arr:
                _merged_into(run, both, new, deep + 1)
            else:
                both.push(new)
            made.items[k] = both


def _deep_replace(run: PhpRun, *rows: Any) -> Any:
    """array_replace_recursive"""
    made = Arr()
    for one in rows:
        _replaced_in(run, made, run.arr(one), 0)
    return made


def _replaced_in(run: PhpRun, made: Arr, more: Arr, deep: int) -> None:
    run.charge(1 + len(more.items) // 8)
    for k, v in more.handed_on().items():
        old, new = run.plain(made.items.get(k)), run.plain(v)
        if type(old) is Arr and type(new) is Arr:
            if deep > 20:
                raise TypeError
            both = run.mine(run.put_away(old))
            _replaced_in(run, both, new, deep + 1)
            v = both
        made.set(k, v)


def _slice(run: PhpRun, rows: Any, begin: Any, size: Any = None, keep: Any = False) -> Any:
    held = list(run.arr(rows).handed_on().items())
    part = held[jh_phptext.cut(len(held), [run.number(begin), None if size is None else run.number(size)])]
    made = Arr()
    for k, v in part:
        if type(k) is str or keep:
            run.under(made, k, v)
        else:
            made.push(v)
    return made


def _splice(run: PhpRun, cell: Any, begin: Any, size: Any = None, new: Any = ()) -> Any:
    held = list(run.arr(cell.value).handed_on().items())
    part = jh_phptext.cut(len(held), [run.number(begin), None if size is None else run.number(size)])
    a, b = min(part.start, len(held)), len(held) if part.stop is None else min(max(part.start, part.stop), len(held))
    values = list(run.arr(new).handed_on().values()) if type(new) is Arr else [new] if new != () else []
    made, gone = Arr(), Arr()
    for i, (k, v) in enumerate(held[:a] + [(0, one) for one in values] + held[b:]):
        if type(k) is str:
            made.items[k] = v
        else:
            made.push(v)
    for k, v in held[a:b]:
        if type(k) is str:
            gone.items[k] = v
        else:
            gone.push(v)
    cell.value = made
    return gone


def _search(run: PhpRun, what: Any, rows: Any, exactly: Any = False) -> Any:
    unsure = False
    for k, v in run.arr(rows).pairs():
        got = run.same(what, v) if exactly else run.equal(what, v)
        if got is True:
            return k if not unsure else Thing()
        unsure = unsure or type(got) is Thing
    return False if not unsure else Thing()


def _inside(run: PhpRun, what: Any, rows: Any, exactly: Any = False) -> Any:
    got = _search(run, what, rows, exactly)
    return got if type(got) is Thing else got is not False


def _keys(run: PhpRun, rows: Any, *what: Any) -> Any:
    return row_of(k for k, v in run.arr(rows).pairs() if not what or run.sure(run.equal(v, what[0])))


def _unique(run: PhpRun, rows: Any, flags: Any = 2) -> Any:
    out: Dict[Any, Any] = {}
    met: Set[str] = set()
    for k, v in run.arr(rows).handed_on().items():
        said = run.said(run.plain(v))
        if said not in met:
            met.add(said)
            out[k] = v
    if flags != 2:
        raise TypeError
    return Arr(out)


def _against(keep: bool, by_key: bool, by_value: bool) -> Callable[..., Any]:
    """array_diff, array_intersect and their kin"""
    def one(run: PhpRun, rows: Any, *others: Any) -> Any:
        out = {}
        tables = [{((k,) if by_key else ()) + ((run.said(v),) if by_value else ()) for k, v in run.arr(other).pairs()} for other in others]
        for k, v in run.arr(rows).handed_on().items():
            this = ((k,) if by_key else ()) + ((run.said(run.plain(v)),) if by_value else ())
            if (all(this in table for table in tables) if keep else not any(this in table for table in tables)):
                out[k] = v
        return Arr(out)
    return one


def _range(run: PhpRun, a: Any, b: Any, step: Any = 1) -> Any:
    if type(a) is str and type(b) is str and a and b and not any(run.is_numeric(one) and len(one) > 1 for one in (a, b)) and int(step) == step:
        if a[0] == b[0]:
            return row_of([a[0]])
        x, y, by = ord(a[0]), ord(b[0]), int(step)
        if not by or by < 0 and x < y or abs(by) > abs(y - x):
            return run.wrong("ValueError")
        return row_of(chr(i) for i in range(x, y + (1 if y >= x else -1), abs(by) if y >= x else -abs(by)))
    given = [run.numeric(one) if type(one) is not str or run.is_numeric(one) else 0 for one in (a, b)] + [step]
    x, y, by = given
    if not all(math.isfinite(one) for one in given):
        return run.wrong("ValueError")
    broken = any(type(one) is float and one != int(one) for one in given)
    if x == y:
        return row_of([float(x) if broken or type(x) is float or type(y) is float else x])
    if not by or by < 0 and x < y or abs(by) > abs(y - x):
        return run.wrong("ValueError")
    if not broken and type(x) is not float and type(y) is not float:
        x, y, by = int(x), int(y), abs(int(by))
        if (abs(y - x)) // by > MOST_ITEMS:
            raise TypeError
        return row_of(range(x, y + (1 if y >= x else -1), by if y >= x else -by))
    many = int(math.floor(abs(y - x) / abs(by) + 1e-9))
    if many > MOST_ITEMS:
        raise TypeError
    return row_of(x + i * abs(by) * (1.0 if y >= x else -1.0) for i in range(many + 1))


def _chunk(run: PhpRun, rows: Any, size: Any, keep: Any = False) -> Any:
    held = list(run.arr(rows).handed_on().items())
    size = run.number(size)
    if size < 1:
        raise TypeError
    parts = [held[i:i + size] for i in range(0, len(held), size)]
    return row_of(Arr(dict(part)) if keep else row_of(v for _, v in part) for part in parts)


def _column(run: PhpRun, rows: Any, name: Any, by: Any = None) -> Any:
    made = Arr()
    for one in run.arr(rows).values():
        of = one.items if type(one) is Arr else one.fields if type(one) is Obj else {}
        value = one if name is None else run.plain(of.get(key_of(name), LACKS))
        if value is LACKS:
            continue
        key = run.plain(of.get(key_of(by), LACKS)) if by is not None else LACKS
        if key is LACKS:
            made.push(value)
        else:
            run.under(made, key_of(key), value)
    return made


def _pad(run: PhpRun, rows: Any, size: Any, value: Any) -> Any:
    held, size = [(k, run.put_away(v)) for k, v in run.arr(rows).items.items()], run.number(size)        # (this one takes them as they are)
    if abs(size) <= len(held):
        return rows
    more = [(0, value)] * (abs(size) - len(held)) if abs(size) <= MOST_ITEMS else None
    if more is None:
        raise TypeError
    made = Arr()
    for k, v in more + held if size < 0 else held + more:
        if type(k) is str:
            made.items[k] = v
        else:
            made.push(v)
    return made


def _turned(run: PhpRun, rows: Any, keep: Any = False) -> Any:
    made = Arr()
    for k, v in reversed(list(run.arr(rows).handed_on().items())):
        if type(k) is str or keep:
            run.under(made, k, v)
        else:
            made.push(v)
    return made


def _sum(run: PhpRun, rows: Any) -> Any:
    total: Any = 0
    for one in run.arr(rows).values():
        got = run.numeric(one)
        if type(got) not in (int, float):
            raise TypeError
        total = held_as(total + got)
    return total


def _product(run: PhpRun, rows: Any) -> Any:
    total: Any = 1
    for one in run.arr(rows).values():
        got = run.numeric(one)
        if type(got) not in (int, float):
            raise TypeError
        total = held_as(total * got)
    return total


def _most(greatest: bool) -> Callable[..., Any]:
    def one(run: PhpRun, *args: Any) -> Any:
        row = run.arr(args[0]).values() if len(args) == 1 else list(args)
        if not row:
            return run.wrong("ValueError")
        best = row[0]
        for value in row[1:]:
            got = run.order(value, best)
            if got is None:
                raise TypeError
            if got > 0 if greatest else got < 0 or not got and len(args) == 2:      # (of two that are alike min() gives the second one)
                best = value
        return best
    return one


def _clamp(run: PhpRun, value: Any, least: Any, most: Any) -> Any:
    ways = run.order(least, most), run.order(most, value), run.order(value, least)
    if None in ways:
        raise TypeError
    return run.wrong("ValueError") if ways[0] > 0 else most if ways[1] < 0 else least if ways[2] < 0 else value


def _join(run: PhpRun, glue: Any, rows: Any = LACKS) -> Any:
    if type(glue) is Arr and rows is LACKS:
        glue, rows = "", glue
    elif type(glue) is Arr or rows is None or rows is LACKS:
        return run.wrong("TypeError")
    return run.put_in_a_row(run.said(glue), [run.said(one) for one in run.arr(rows).values()])


def _explode(run: PhpRun, by: Any, text: Any, most: Any = None) -> Any:
    by, text = run.said(by), run.said(text)
    if not by:
        return run.wrong("ValueError")
    row = text.split(by)
    if most is not None:
        most = run.number(most)
        row = text.split(by, max(0, most - 1)) if most >= 0 else row[:most]
    return row_of(row)


def _place(how: str) -> Callable[..., Any]:
    """strpos and its kin"""
    def one(run: PhpRun, text: Any, what: Any, begin: Any = 0) -> Any:
        text, what, begin = run.said(text), run.said(what), run.number(begin)
        if abs(begin) > len(text):
            return run.wrong("ValueError")
        if "i" in how:
            text, what = (x.translate({i: i + 32 for i in range(65, 91)}) for x in (text, what))
        if "r" in how:
            if begin < 0:
                at = text.rfind(what, 0, min(len(text), len(text) + begin + len(what)))
            else:
                at = text.rfind(what, begin)
        else:
            at = text.find(what, begin if begin >= 0 else len(text) + begin)
        return at if at >= 0 else False
    return one


def _letters(run: PhpRun, text: Any) -> str:
    """A text in letters, for the functions that count those"""
    return run.said(text).encode("latin-1").decode("utf-8")


_PLAIN_ENDS = {"(": ")", "[": "]", "{": "}", "<": ">"}


def _is_no_pattern(said: str) -> bool:
    """It is sure that this is no pattern: preg_match() then gives false, preg_replace() null"""
    said = said.lstrip(" \t\n\r\v\f")
    if not said or said[0].isalnum() and said[0].isascii() or said[0] in "\\\0":
        return True
    ends, deep, i = _PLAIN_ENDS.get(said[0], said[0]), 1, 1
    while i < len(said):
        if said[i] == "\\":
            i += 1
        elif said[i] == ends:
            deep -= 1
            if not deep:
                return re.fullmatch(r"[imsxADSUXJun\r\n ]*", said[i + 1:]) is None
        elif said[i] == said[0] and ends != said[0]:
            deep += 1
        i += 1
    return True


def _match(run: PhpRun, pattern: Any, text: Any, cell: Any = None, flags: Any = 0, begin: Any = 0) -> Any:
    text = run.said(text)
    if _is_no_pattern(run.said(pattern)):
        return False
    if flags or begin:
        if cell is not None:
            cell.value = Thing()
        raise TypeError
    held = run.pattern_of(pattern, text)
    first = held.first(text)
    if cell is not None:
        cell.value = run.back(jh_phptext.told(first, held.names)) if first else Arr()
    return int(bool(first))


def _match_all(run: PhpRun, pattern: Any, text: Any, cell: Any = None, flags: Any = 0, begin: Any = 0) -> Any:
    text = run.said(text)
    if _is_no_pattern(run.said(pattern)):
        return False
    if cell is not None:
        cell.value = Thing()
    if flags not in (0, 1, 2) or begin:
        raise TypeError
    held = run.pattern_of(pattern, text)
    if cell is not None:
        cell.value = run.back(jh_phptext.groups("preg_match_all", [run.said(pattern), text, flags]))
    return len([m for m, _ in zip(held.each(text), range(MOST_ITEMS))])


def _by_callback(run: PhpRun, pattern: Any, fn: Any, text: Any, most: Any = -1, cell: Any = None, flags: Any = 0) -> Any:
    if flags or type(most) is not int:
        raise TypeError
    if type(pattern) is Arr:
        for one in run.arr(pattern).values():
            text = _by_callback(run, one, fn, text, most)
        return text

    def change(said: str) -> Any:
        held = run.pattern_of(pattern, said)
        return run.long(held.put(said, lambda m: run.said(run.calls(fn, [run.back(jh_phptext.told(m, held.names))])), max(0, most)))
    return run.in_steps(text, change)


def _by_pattern(run: PhpRun, pattern: Any, by: Any, text: Any, most: Any = -1) -> Any:
    if type(by) is Arr and type(pattern) is not Arr:
        return run.wrong("TypeError")
    if type(text) is not Arr and any(_is_no_pattern(run.said(one)) for one in (run.arr(pattern).values() if type(pattern) is Arr else [pattern])):
        return None
    if type(most) is not int:
        raise TypeError
    return run.in_steps(text, lambda said: run.of_texts("preg_replace", [pattern, by, said, most]))


def _split_by(run: PhpRun, pattern: Any, text: Any, *more: Any) -> Any:
    return False if _is_no_pattern(run.said(pattern)) else run.of_texts("preg_split", [pattern, text, *more])


def _change_letters(run: PhpRun, text: Any, by: Any, to: Any = LACKS) -> Any:
    """strtr"""
    if (type(by) is Arr) is not (to is LACKS):
        return run.wrong("TypeError")
    return run.of_texts("strtr", [text, by] if to is LACKS else [text, by, to])


def _cells(run: PhpRun, text: Any, by: Any = ",", quote: Any = '"', *more: Any) -> Any:
    """str_getcsv"""
    if len(run.said(by)) != 1 or len(run.said(quote)) != 1:
        return run.wrong("ValueError")
    return run.of_texts("str_getcsv", [text, by, quote, *more])


def _words(run: PhpRun, text: Any, how: Any = 0, more: Any = None) -> Any:
    """str_word_count"""
    said, more = run.said(text), run.said(more) if more is not None else ""
    if how not in (0, 1, 2):
        return run.wrong("ValueError")
    if len(more) > 1 and ".." in more:
        raise TypeError
    begin, end = int(said[:1] in ("'", "-") and said[:1] not in more), len(said) - (said[-1:] == "-" and "-" not in more)
    found = [(m.start(), m.group()) for m in re.compile("[A-Za-z'" + re.escape(more) + "-]+").finditer(said, begin, max(begin, end))]
    return len(found) if not how else row_of(one for _, one in found) if how == 1 else Arr({at: one for at, one in found})


def _alike(a: str, b: str, deep: int = 0) -> int:
    """similar_text: the longest piece that both have, and the same again before and behind it"""
    most, at, to = 0, 0, 0
    for i in range(len(a)):
        for j in range(len(b)):
            if a[i] == b[j]:
                size = 1
                while i + size < len(a) and j + size < len(b) and a[i + size] == b[j + size]:
                    size += 1
                if size > most:
                    most, at, to = size, i, j
    return most + _alike(a[:at], b[:to], deep + 1) + _alike(a[at + most:], b[to + most:], deep + 1) if most else 0


def _similar(run: PhpRun, a: Any, b: Any, cell: Any = None) -> Any:
    a, b = run.said(a), run.said(b)
    run.charge(len(a) * len(b) // 8)
    got = _alike(a, b)
    if cell is not None:
        cell.value = got * 2.0 * 100.0 / (len(a) + len(b)) if a or b else 0.0
    return got


def _far_apart(run: PhpRun, a: Any, b: Any, more: Any = 1, other: Any = 1, less: Any = 1) -> Any:
    """levenshtein"""
    a, b = run.said(a), run.said(b)
    run.charge(len(a) * len(b) // 4)
    row = [i * more for i in range(len(b) + 1)]
    for x in a:
        last, row[0] = row[0], row[0] + less
        for j, y in enumerate(b, 1):
            last, row[j] = row[j], min(last + (0 if x == y else other), row[j] + less, row[j - 1] + more)
    return row[-1]


def _sounds(run: PhpRun, text: Any) -> str:
    """soundex"""
    codes, out, last = dict(zip("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "01230120022455012623010202")), "", ""
    for one in run.said(text).upper():
        code = codes.get(one) if one.isascii() else None
        if code is None or len(out) > 3:
            continue
        if not out:
            out = one
        elif code != last and code != "0":
            out += code
        if one not in "HW":
            last = code
    return out.ljust(4, "0") if out else "0000"


def _asked_for(run: PhpRun, rows: Any, front: Any = "", by: Any = None, how: Any = 1) -> Any:
    """http_build_query"""
    if type(rows) is not Arr or how not in (1, 2):
        raise TypeError

    def code(said: str) -> str:
        got = quote(said.encode("latin-1"), safe="-_." + ("" if how == 1 else "~"))
        return got.replace("%20", "+").replace("~", "%7E") if how == 1 else got
    out: Rows[str] = []

    def put(held: Arr, before: str) -> None:
        run.charge(len(held.items))
        for k, v in held.pairs():
            name = before + "%5B" + code(str(k)) + "%5D" if before else run.said(front) + str(k) if type(k) is int else code(k)
            if type(v) is Arr:
                put(run.arr(v), name)
            elif v is not None:
                if type(v) not in (str, int, float, bool):
                    raise TypeError
                out.append(name + "=" + code(run.said(int(v) if type(v) is bool else v)))
    put(run.arr(rows), "")
    return run.long((run.said(by) if by is not None else "&").join(out))


def _replaced(name: str) -> Callable[..., Any]:
    def one(run: PhpRun, old: Any, new: Any, text: Any, cell: Any = None) -> Any:
        if type(new) is Arr and type(old) is not Arr:
            return run.wrong("TypeError")
        if cell is not None:
            cell.value = Thing()
        return run.in_steps(text, lambda said: run.of_texts(name, [old, new, said]))
    return one


def _parsed(run: PhpRun, text: Any, cell: Any = None) -> Any:
    got = jh_phptext.queried(run.said(text))
    if cell is not None:
        cell.value = run.back(got)


def _pointer(how: str) -> Callable[..., Any]:
    """current, key, next, prev, reset, end"""
    def one(run: PhpRun, cell: Any) -> Any:
        if type(cell.value) is not Arr:
            return Thing()
        rows = cell.value if not cell.value.loose else run.arr(None)
        size = len(rows.items)
        if how not in ("current", "key"):
            rows = cell.value = run.mine(rows)
            rows.at = {"next": min(rows.at + 1, size), "prev": rows.at - 1 if rows.at > 0 else size, "reset": 0, "end": max(0, size - 1)}[how]
        if not 0 <= rows.at < size:
            return None if how == "key" else False
        key = next(k for i, k in enumerate(rows.items) if i == rows.at)
        return key if how == "key" else run.plain(rows.items[key])
    return one


def _sort(turned: bool, keys: bool, keep: bool) -> Callable[..., Any]:
    return lambda run, cell, flags=0: run.sorted_by(cell, run.compare(flags), turned, keys, keep)


def _sort_by(keys: bool, keep: bool) -> Callable[..., Any]:
    return lambda run, cell, fn: run.sorted_by(cell, run.by(fn), False, keys, keep)


def _in_order(rows: Rows[Any], begin: int, end: int, above: Callable[[Any, Any], bool]) -> None:
    """The steps in which PHP sorts. They show when the answers do not fit together, as with "10" < "9a" < "9b" and "9b" < "10" """
    def swap(a: int, b: int) -> None:
        rows[a], rows[b] = rows[b], rows[a]

    def few(*places: int) -> None:
        a, b, c = places[:3]
        if not above(rows[a], rows[b]):
            if above(rows[b], rows[c]):
                swap(b, c)
                if above(rows[a], rows[b]):
                    swap(a, b)
        elif not above(rows[c], rows[b]):
            swap(a, c)
        else:
            swap(a, b)
            if above(rows[b], rows[c]):
                swap(b, c)
        for i in range(3, len(places)):
            while i and above(rows[places[i - 1]], rows[places[i]]):
                swap(places[i - 1], places[i])
                i -= 1

    while end - begin > 16:
        half = (end - begin) >> 1
        middle = begin + half
        if (end - begin) >> 10:
            few(begin, begin + (half >> 1), middle, middle + (half >> 1), end - 1)
        else:
            few(begin, middle, end - 1)
        swap(begin + 1, middle)
        pivot, i, j = begin + 1, begin + 2, end - 1
        while True:
            while i != j and above(rows[pivot], rows[i]):
                i += 1
            if i == j:
                break
            j -= 1
            while i != j and above(rows[j], rows[pivot]):
                j -= 1
            if i == j:
                break
            swap(i, j)
            i += 1
            if i == j:
                break
        swap(pivot, i - 1)
        if i - 1 - begin < end - i:
            _in_order(rows, begin, i - 1, above)
            begin = i
        else:
            _in_order(rows, i, end, above)
            end = i - 1
    many = end - begin
    if many == 2 and above(rows[begin], rows[begin + 1]):
        swap(begin, begin + 1)
    elif 3 <= many <= 5:
        few(*range(begin, end))
    elif many > 5:
        for i in range(begin + 1, end):
            j = i - 1
            if not above(rows[j], rows[i]):
                continue
            step = 1 if i < begin + 6 else 2
            while j != begin:
                if step == 2 and j == begin + 1:
                    j -= 1 if not above(rows[i], rows[begin]) else 0
                    break
                j -= step
                if not above(rows[j], rows[i]):
                    j += 1
                    if step == 2 and not above(rows[j], rows[i]):
                        j += 1
                    break
            rows.insert(j, rows.pop(i))


def _count(run: PhpRun, of: Any, deep: Any = 0) -> Any:
    if deep not in (0, 1):
        return run.wrong("ValueError")
    if type(of) is Obj:
        does = run.method_of(of.cls, "count")
        got = run.enter(does, [], {}, of, does.cls) if does is not None else run.of_kind(of, "count", [])
        return got if got is not LACKS else Thing()
    if type(of) is not Arr:
        return Thing() if type(of) is Thing else run.wrong("TypeError")
    run.charge(1)
    rows = run.arr(of)
    return len(rows.items) + (sum(_count(run, one, 1) for one in rows.values() if type(one) is Arr) if deep else 0)


def _kind(run: PhpRun, of: Any) -> Any:
    return "NULL" if of is None else {bool: "boolean", int: "integer", float: "double", str: "string", Arr: "array"}.get(type(of), "object") if type(of) is not Thing else of


def _is(*kinds: type) -> Callable[..., Any]:
    return lambda run, of=None: Thing() if type(of) is Thing else type(of) in kinds


def _ctype(pattern: str) -> Callable[..., Any]:
    held = re.compile("[" + pattern + "]+", re.A)

    def one(run: PhpRun, of: Any) -> Any:
        if type(of) is int:                                         # (a small number is the number of a letter)
            of = chr(of % 256) if -128 <= of < 256 else str(of)
        return Thing() if type(of) is Thing else type(of) is str and held.fullmatch(of) is not None
    return one


def _settype(run: PhpRun, cell: Any, how: Any) -> Any:
    how = run.said(how).lower()
    cell.value = run.whole_of(cell.value) if how in ("int", "integer") else None if how == "null" else run.cast(how, cell.value)
    return True


def _decoded(run: PhpRun, text: Any, tables: Any = None, deep: Any = 512, flags: Any = 0) -> Any:
    if deep < 1:
        return run.wrong("ValueError")
    try:
        got = jh_phptext.read_json(run.said(text))
        rows, down = [got], 0
        while rows and any(isinstance(one, (list, dict)) for one in rows):
            rows, down = [x for one in rows if isinstance(one, (list, dict)) for x in (one.values() if isinstance(one, dict) else one)], down + 1
        if down >= deep:
            raise ValueError
    except ValueError:
        return None if not (type(flags) is int and flags & 4194304) else run.wrong("JsonException", "Syntax error")
    return run.from_json(got, True if tables is True or type(flags) is int and flags & 1 else False)


def _hash(name: str) -> Callable[..., Any]:
    def one(run: PhpRun, text: Any, raw: Any = False) -> Any:
        got = getattr(hashlib, name)(run.said(text).encode("latin-1"))
        return got.digest().decode("latin-1") if raw is True else got.hexdigest()
    return one


def _hashed(run: PhpRun, how: Any, text: Any, raw: Any = False) -> Any:
    how = run.said(how).lower()
    if how == "crc32b":
        return "%08x" % zlib.crc32(run.said(text).encode("latin-1"))
    if how not in ("md5", "sha1", "sha256", "sha224", "sha384", "sha512"):
        return Thing()
    return _hash(how)(run, text, raw)


def _has_key(run: PhpRun, key: Any, rows: Any) -> Any:
    name = key_of(key) if type(key) is not Thing else Thing()
    return run.wrong("TypeError") if name is LACKS else Thing() if type(name) is Thing else name in run.arr(rows).items


def _is_callable(run: PhpRun, of: Any, only_how: Any = False, *_: Any) -> Any:
    if run.truth(only_how) and type(of) in (str, Arr, int, float, bool, type(None)):
        if type(of) is not Arr:
            return type(of) is str
        first, name = (of.items.get(i, LACKS) for i in (0, 1))
        return len(of.items) == 2 and type(run.plain(first)) in (str, Obj) and type(run.plain(name)) is str or (Thing() if of.loose else False)
    fn = run.callable(of)
    if type(fn) is Known:
        return fn.name not in _SCOPED and (fn.name in _DOES or fn.name in _TEXTS or Thing())
    if type(fn) is Bound and type(fn.of) is Obj:
        return run.method_of(fn.of.cls, fn.name.lower()) is not None or run.method_of(fn.of.cls, "__call") is not None or (Thing() if fn.of.cls.loose or fn.of.cls.kind else False)
    return Thing() if type(fn) is Thing or type(fn) is Bound else fn is not None


def _is_there(run: PhpRun, name: Any) -> Any:
    low = run.said(name).lower().lstrip("\\")
    return low in run.functions or low.rpartition("\\")[2] in run.functions or low in _DOES or low in _TEXTS or Thing()


def _named_class(run: PhpRun, name: Any, *_: Any) -> Any:
    return run.class_named(run.said(name)) is not None or Thing()


def _method_exists(run: PhpRun, of: Any, name: Any) -> Any:
    cls = of.cls if type(of) is Obj else run.class_named(of) if type(of) is str else None
    return Thing() if cls is None else run.method_of(cls, run.said(name).lower()) is not None or (Thing() if cls.loose or cls.kind else False)


def _property_exists(run: PhpRun, of: Any, name: Any) -> Any:
    cls = of.cls if type(of) is Obj else run.class_named(of) if type(of) is str else None
    if cls is None:
        return Thing()
    return type(of) is Obj and name in of.fields or any(name in one.statics or any(name == k for k, _ in one.fields) for one in cls.above()) or (Thing() if cls.loose else False)


def _is_a(run: PhpRun, of: Any, name: Any, by_name: Any = False) -> Any:
    if type(of) is str:
        cls = run.class_named(of) if by_name else None
        return run.is_a(Obj(cls), run.said(name)) if cls is not None else False
    return Thing() if type(of) is Thing else run.is_a(of, run.said(name))


def _above(run: PhpRun, of: Any = None) -> Any:
    cls = of.cls if type(of) is Obj else run.class_named(of) if type(of) is str else None
    return Thing() if cls is None or cls.loose else cls.parent.full() if cls.parent is not None else False


def _begun(run: PhpRun, *_: Any) -> Any:
    run.buffers.append([])
    return True


def _said_so_far(gives: bool, ends: bool) -> Callable[..., Any]:
    def one(run: PhpRun) -> Any:
        if not run.buffers:
            return False
        said = run.buffers[-1]
        if ends:
            run.buffers.pop()
        else:
            run.buffers[-1] = list(said) if gives else []
        return True if not gives else run.long("".join(said)) if all(type(x) is str for x in said) else Thing()
    return one


def _printed(how: str) -> Callable[..., Any]:
    def one(run: PhpRun, first: Any, *more: Any) -> Any:
        if how == "print_r" or how == "var_export":
            said = run.printed(first) if how == "print_r" else run.shown(first)
            if more and more[0] is True:
                return run.long(said)
            run.say(said)
            return True if how == "print_r" else None
        got = run.of_texts("sprintf", [first, *(more if how == "printf" else run.arr(more[0]).values())])
        run.say(got)
        return len(got) if type(got) is str else Thing()
    return one


def _each_object(run: PhpRun, of: Any, keep: Any = True) -> Any:
    rows = run.rows_of(of)
    if rows is None:
        return Thing()
    if keep is not True:
        return row_of(v for _, v in rows)
    made = Arr()
    for k, v in rows:
        run.under(made, key_of(k), v)
    return made


def _packed(run: PhpRun, template: Any, *items: Any) -> Any:
    import jh_words                                                 # (it reads this module's neighbours itself)
    got = jh_words._packed(run.said(template), [run.said(one) if type(one) not in (int, float) else one for one in items])
    return run.long(got) if type(got) is str else Thing()


def _unpacked(run: PhpRun, template: Any, text: Any, begin: Any = 0) -> Any:
    raw, at, made = run.said(text).encode("latin-1"), run.number(begin), Arr()
    for part in run.said(template).split("/"):
        m = re.fullmatch(r"([a-zA-Z])(\*|[0-9]+)?(.*)", part, re.S)
        if m is None:
            raise TypeError
        how, many, name = m.groups()
        if how in "Hh" or how in "aAZ":
            size = len(raw) - at if many == "*" else int(many or 1) if how in "aAZ" else (int(many or 1) + 1) // 2
            piece = raw[at:at + size].decode("latin-1")
            at += size
            if how == "H":
                piece = piece.encode("latin-1").hex()[:None if many == "*" else int(many or 1)]
            elif how == "h":
                piece = "".join("%x%x" % (ord(c) & 15, ord(c) >> 4) for c in piece)[:None if many == "*" else int(many or 1)]
            elif how != "a":
                piece = piece.rstrip("\0 \t\r\n") if how == "A" else piece.partition("\0")[0]
            made.items[key_of(name) if name else 1] = piece
            continue
        size, signed, order = {"c": (1, True, "little"), "C": (1, False, "little"), "n": (2, False, "big"), "N": (4, False, "big"), "v": (2, False, "little"), "V": (4, False, "little"),
                               "J": (8, True, "big"), "P": (8, True, "little"), "s": (2, True, "little"), "S": (2, False, "little"), "l": (4, True, "little"), "L": (4, False, "little"),
                               "q": (8, True, "little"), "Q": (8, True, "little")}[how]
        count = (len(raw) - at) // size if many == "*" else int(many or 1)
        if count > MOST_ITEMS or at + count * size > len(raw):
            return False if count <= MOST_ITEMS else Thing()
        for i in range(count):
            key = name + str(i + 1) if many is not None and name else key_of(name) if name else i + 1
            made.items[key_of(key)] = int.from_bytes(raw[at:at + size], order, signed=signed)                                          # type: ignore[arg-type]
            at += size
    return Arr(made.items)


def _all_called(run: PhpRun, fn: Any, rows: Any = None) -> Any:
    held = run.arr(rows) if rows is not None else Arr()
    called = run.callable(fn)
    if called is None:
        return run.wrong("TypeError")
    return run.call(called, [v for k, v in held.items.items() if type(k) is int], {k: run.plain(v) for k, v in held.items.items() if type(k) is str})


def _deep_walk(run: PhpRun, cell: Any, fn: Any, *more: Any) -> Any:
    run.charge(1)
    rows = cell.value = run.mine(run.arr(cell.value))
    for k in list(rows.items):
        one = rows.items[k]
        inner = rows.items[k] = one if type(one) is Cell else Cell(one)
        if type(inner.value) is Arr:
            _deep_walk(run, inner, fn, *more)
        else:
            run.calls(fn, [inner, k, *more])
    return True


def _rounded(run: PhpRun, of: Any, places: Any = 0) -> Any:
    x = run.numeric(of)
    if type(x) is int and places >= 0:
        return float(x)
    if type(x) not in (int, float) or type(places) is not int or abs(places) > 12 or not math.isfinite(x) or abs(x) > 1e15:
        raise TypeError
    scaled = abs(x) * 10.0 ** places if places >= 0 else abs(x) / 10.0 ** -places
    near = round(scaled)
    whole = math.floor(scaled + 0.5) if abs(scaled - near) > 1e-9 or abs(scaled * 2 - round(scaled * 2)) > 1e-9 else math.floor(scaled + 0.5 + 1e-9)
    return math.copysign(whole / 10.0 ** places if places >= 0 else whole * 10.0 ** -places, x)


def _maths(do: Callable[..., Any]) -> Callable[..., Any]:
    def one(run: PhpRun, *args: Any) -> Any:
        given = [run.numeric(x) for x in args]
        if any(type(x) not in (int, float) for x in given):
            raise TypeError
        return held_as(do(*given))
    return one


def _formatted(run: PhpRun, number: Any, places: Any = 0, dot: Any = ".", by: Any = ",") -> Any:
    x = _rounded(run, number, run.number(places)) if run.number(places) else _rounded(run, number)
    front, _, behind = ("%.*f" % (max(0, run.number(places)), abs(x))).partition(".")
    front = re.sub(r"(?<=[0-9])(?=(?:[0-9]{3})+\Z)", lambda m: run.said(by), front)
    return ("-" if x < 0 and (front.strip("0,") or behind.strip("0")) else "") + front + (run.said(dot) + behind if behind else "")


def _order_of(any_case: bool, only: bool) -> Callable[..., Any]:
    """strcmp and its kin: how far the first two letters that differ are apart, or -1, 0 or 1 when one text only goes on"""
    def one(run: PhpRun, a: Any, b: Any, size: Any = None) -> Any:
        a, b = run.said(a), run.said(b)
        if only:
            a, b = a[:run.number(size)], b[:run.number(size)]
        if any_case:
            a, b = (x.translate({i: i + 32 for i in range(65, 91)}) for x in (a, b))
        return next((ord(x) - ord(y) for x, y in zip(a, b) if x != y), (len(a) > len(b)) - (len(a) < len(b)))
    return one


def _letter_split(run: PhpRun, text: Any, size: Any = 1) -> Any:
    said, size = run.said(text), run.number(size)
    if size < 1 or not said:
        raise TypeError
    return row_of(said[i:i + size] for i in range(0, len(said), size))


def _counted(run: PhpRun, text: Any, how: Any = 0) -> Any:
    said, found = run.said(text), {}
    for one in said:
        found[ord(one)] = found.get(ord(one), 0) + 1
    if how == 3:
        return "".join(chr(k) for k in sorted(found))
    if how not in (0, 1):
        raise TypeError
    return Arr({k: found.get(k, 0) for k in (range(256) if not how else sorted(found))})


def _put_over(run: PhpRun, text: Any, new: Any, begin: Any, size: Any = None) -> Any:
    return run.of_texts("substr_replace", [text, new, begin, *([] if size is None else [size])])


def _in_another_base(run: Any, said: Any, base: Any, into: Any) -> Any:
    if type(said) is not str or type(base) is not int or type(into) is not int:
        return Thing()
    got = jh_phptext.worked_out("base_convert", [said, base, into])
    return run.wrong("ValueError") if got is ... else got           # (no such base, or a number that has no end)


_DOES: Dict[str, Callable[..., Any]] = {
    "array_map": _map, "array_filter": _filter, "array_reduce": _reduce, "array_walk": _walk, "array_walk_recursive": _deep_walk, "array_merge": _merge, "array_replace": _replace,
    "array_change_key_case": lambda run, rows, how=0: Arr({(_cased(k, how) if type(k) is str else k): v for k, v in run.arr(rows).handed_on().items()}),
    "array_merge_recursive": _deep_merge, "array_replace_recursive": _deep_replace,
    "array_push": _push, "array_unshift": _unshift, "array_pop": _pop, "array_shift": _shift, "array_slice": _slice, "array_splice": _splice, "array_search": _search, "in_array": _inside,
    "array_keys": _keys, "array_values": lambda run, rows: row_of(run.arr(rows).handed_on().values()), "array_flip": lambda run, rows: Arr({key_of(v): k for k, v in run.arr(rows).pairs() if type(v) in (int, str)}),
    "array_combine": lambda run, a, b: Arr({key_of(run.said(k)): v for k, v in zip(run.arr(a).values(), run.arr(b).handed_on().values())}) if len(run.arr(a).items) == len(run.arr(b).items) else run.wrong("ValueError"),
    "array_fill": lambda run, begin, many, value: Arr({begin + i: value for i in range(many)}) if type(begin) is int and type(many) is int and 0 <= many <= MOST_ITEMS else Thing(),
    "array_fill_keys": lambda run, keys, value: Arr({key_of(run.said(k)): value for k in run.arr(keys).values()}), "array_unique": _unique, "array_pad": _pad, "array_chunk": _chunk,
    "array_column": _column, "array_reverse": _turned, "array_sum": _sum, "array_product": _product, "range": _range, "count": _count, "sizeof": _count,
    "array_diff": _against(False, False, True), "array_diff_key": _against(False, True, False), "array_diff_assoc": _against(False, True, True),
    "array_intersect": _against(True, False, True), "array_intersect_key": _against(True, True, False), "array_intersect_assoc": _against(True, True, True),
    "array_key_exists": _has_key, "key_exists": _has_key,
    "array_first": lambda run, rows: next(iter(run.arr(rows).values()), None), "array_last": lambda run, rows: run.arr(rows).values()[-1] if run.arr(rows).items else None,
    "array_key_first": lambda run, rows: next(iter(run.arr(rows).items), None), "array_key_last": lambda run, rows: next(reversed(run.arr(rows).items), None) if run.arr(rows).items else None,
    "array_is_list": lambda run, rows: list(run.arr(rows).items) == list(range(len(rows.items))), "array_count_values": lambda run, rows: _values_counted(run, rows),
    "sort": _sort(False, False, False), "rsort": _sort(True, False, False), "asort": _sort(False, False, True), "arsort": _sort(True, False, True), "ksort": _sort(False, True, True),
    "krsort": _sort(True, True, True), "usort": _sort_by(False, False), "uasort": _sort_by(False, True), "uksort": _sort_by(True, True),
    "current": _pointer("current"), "pos": _pointer("current"), "key": _pointer("key"), "next": _pointer("next"), "prev": _pointer("prev"), "reset": _pointer("reset"), "end": _pointer("end"),
    "implode": _join, "join": _join, "explode": _explode, "strpos": _place(""), "stripos": _place("i"), "strrpos": _place("r"), "strripos": _place("ir"),
    "str_contains": lambda run, a, b: run.said(b) in run.said(a), "str_starts_with": lambda run, a, b: run.said(a).startswith(run.said(b)),
    "str_ends_with": lambda run, a, b: run.said(a).endswith(run.said(b)), "strlen": lambda run, a: len(run.said(a)), "ord": lambda run, a: ord(run.said(a)[0]) if run.said(a) else 0,
    "chr": lambda run, n: chr(run.number(n) % 256), "strrev": lambda run, a: run.said(a)[::-1], "str_repeat": lambda run, a, n: run.long(run.said(a) * n) if type(n) is int and
    0 <= n * len(run.said(a)) <= MOST_TEXT else Thing(), "str_split": _letter_split, "count_chars": _counted, "substr_replace": _put_over,
    "substr": lambda run, a, begin, size=None: run.said(a)[jh_phptext.cut(len(run.said(a)), [run.number(begin), None if size is None else run.number(size)])],
    "mb_strlen": lambda run, a, code=None: len(_letters(run, a)), "mb_strpos": lambda run, a, b: _letters(run, a).find(_letters(run, b)) if _letters(run, b) in _letters(run, a) else False,
    "preg_match": _match, "preg_match_all": _match_all, "preg_replace_callback": _by_callback, "preg_replace": _by_pattern, "str_replace": _replaced("str_replace"),
    "preg_quote": lambda run, a, by=None: re.sub("[" + re.escape(".\\+*?[^]$(){}=!<>|:-#" + (run.said(by)[:1] if by else "")) + "]",
                                                 lambda m: "\\" + m.group(), run.said(a)).replace("\0", "\\000"),
    "str_ireplace": _replaced("str_ireplace"), "parse_str": _parsed, "call_user_func": lambda run, fn, *args: run.calls(fn, list(args)), "call_user_func_array": _all_called,
    "func_get_args": lambda run: Thing(), "is_callable": _is_callable, "function_exists": _is_there, "class_exists": _named_class, "interface_exists": _named_class,
    "method_exists": _method_exists, "property_exists": _property_exists, "is_a": _is_a, "is_subclass_of": _is_a, "get_parent_class": _above,
    "gettype": _kind, "get_debug_type": lambda run, of: "null" if of is None else {bool: "bool", int: "int", float: "float", str: "string", Arr: "array"}.get(type(of)) or
    (of.cls.full() if type(of) is Obj else Thing()), "settype": _settype, "intval": lambda run, of, base=10: run.whole_of(of) if base == 10 or type(of) is not str else jh_phptext.whole(of, base),
    "floatval": lambda run, of: run.decimal(of), "doubleval": lambda run, of: run.decimal(of), "strval": lambda run, of: run.text(of), "boolval": lambda run, of: Thing() if type(of) is Thing else run.truth(of),
    "is_string": _is(str), "is_int": _is(int), "is_integer": _is(int), "is_long": _is(int), "is_float": _is(float), "is_double": _is(float), "is_bool": _is(bool), "is_array": _is(Arr),
    "is_null": _is(type(None)), "is_object": _is(Obj, Fn, Bound, Known), "is_scalar": _is(str, int, float, bool), "is_iterable": lambda run, of: Thing() if type(of) is Thing else type(of) is Arr or
    run.is_a(of, "traversable"), "is_countable": lambda run, of: Thing() if type(of) is Thing else type(of) is Arr or run.is_a(of, "countable"),
    "is_numeric": lambda run, of: Thing() if type(of) is Thing else run.is_numeric(of), "ctype_digit": _ctype("0-9"), "ctype_alpha": _ctype("A-Za-z"), "ctype_alnum": _ctype("0-9A-Za-z"),
    "ctype_upper": _ctype("A-Z"), "ctype_lower": _ctype("a-z"), "ctype_xdigit": _ctype("0-9a-fA-F"), "ctype_space": _ctype(" \\t\\n\\r\\v\\f"), "ctype_punct": _ctype("!-/:-@\\[-`{-~"),
    "json_encode": lambda run, of, flags=0: run.long(run.as_json(of, flags)), "json_decode": _decoded, "serialize": lambda run, of: run.long(run.written_out(of)),
    "md5": _hash("md5"), "sha1": _hash("sha1"), "crc32": lambda run, a: zlib.crc32(run.said(a).encode("latin-1")), "hash": _hashed, "max": _most(True), "min": _most(False), "clamp": _clamp,
    "abs": _maths(abs), "floor": _maths(lambda x: float(math.floor(x))), "ceil": _maths(lambda x: float(math.ceil(x)) if math.ceil(x) or x >= 0 else -0.0), "round": _rounded,
    "sqrt": _maths(lambda x: math.sqrt(x) if x >= 0 else math.nan), "intdiv": lambda run, a, b: int(math.copysign(1, a * b or 1)) * (abs(a) // abs(b)) if type(a) is int and type(b) is int and b else
    run.wrong("DivisionByZeroError", "Division by zero") if b == 0 else Thing(), "fmod": _maths(lambda x, y: math.fmod(x, y) if y else math.nan), "pow": lambda run, a, b: run.reckon("**", a, b),
    "number_format": _formatted, "strcmp": _order_of(False, False), "strcasecmp": _order_of(True, False), "strncmp": _order_of(False, True), "strncasecmp": _order_of(True, True),
    "ob_start": _begun, "ob_get_clean": _said_so_far(True, True), "ob_get_contents": _said_so_far(True, False), "ob_end_clean": _said_so_far(False, True), "ob_clean": _said_so_far(False, False),
    "printf": _printed("printf"), "vprintf": _printed("vprintf"), "print_r": _printed("print_r"), "var_export": _printed("var_export"), "iterator_to_array": _each_object,
    "pack": _packed, "unpack": _unpacked, "error_reporting": lambda run, *a: Thing(), "set_time_limit": lambda run, *a: True, "error_log": lambda run, *a: True, "usleep": lambda run, *a: None,
    "sleep": lambda run, *a: 0, "ini_set": lambda run, *a: Thing(), "set_error_handler": _set_before("error"), "set_exception_handler": _set_before("exception"),
    "spl_autoload_register": lambda run, *a: True, "assert": lambda run, *a: True, "flush": lambda run, *a: None,
    "pi": lambda run: math.pi, "is_nan": lambda run, x: x != x, "is_finite": lambda run, x: math.isfinite(run.numeric(x)), "is_infinite": lambda run, x: math.isinf(run.numeric(x)),
    "str_word_count": _words, "similar_text": _similar, "levenshtein": _far_apart, "soundex": _sounds, "http_build_query": _asked_for, "preg_split": _split_by,
    "strtr": _change_letters, "str_getcsv": _cells,
    "base_convert": lambda run, said, a, b: _in_another_base(run, said, a, b), "substr_count": lambda run, a, b: run.said(a).count(run.said(b)) if run.said(b) else run.wrong("ValueError"), "lcg_value": lambda run: Thing(), "spl_object_id": lambda run, of: Thing(),
}


def _values_counted(run: PhpRun, rows: Any) -> Any:
    out: Dict[Any, int] = {}
    for one in run.arr(rows).values():
        if type(one) not in (int, str):
            raise TypeError
        out[key_of(one)] = out.get(key_of(one), 0) + 1
    return Arr(out)


# what jh_phptext works out: texts and numbers go in, a text or a number comes out
# What PHP's own functions take, as PHP tells it: the names of the parameters and what they may be (s a text, where nothing is said; i a whole number;
# f a number; b true or false; a an array; o an object; c a function; T, C an object that can be gone through, or counted; n null; m anything).
# a=: it can be left out, a*: any number of them
_TAKES = """
abs(if:num) addcslashes(string characters) addslashes(string) array_chunk(a:array i:length b:preserve_keys=) array_column(a:array sin:column_key sin:index_key=)
array_combine(a:keys a:values) array_count_values(a:array) array_diff(a:array a:arrays*) array_diff_assoc(a:array a:arrays*) array_diff_key(a:array a:arrays*)
array_fill(i:start_index i:count m:value) array_fill_keys(a:keys m:value) array_filter(a:array cn:callback= i:mode=) array_flip(a:array)
array_intersect(a:array a:arrays*) array_intersect_assoc(a:array a:arrays*) array_intersect_key(a:array a:arrays*) array_is_list(a:array)
array_key_exists(m:key a:array) array_key_first(a:array) array_key_last(a:array) array_first(a:array) array_last(a:array) array_keys(a:array m:filter_value= b:strict=)
array_map(cn:callback a:array a:arrays*) array_merge(a:arrays*) array_pad(a:array i:length m:value) array_pop(a:array) array_product(a:array)
array_push(a:array m:values*) array_reduce(a:array c:callback m:initial=) array_replace(a:array a:replacements*) array_reverse(a:array b:preserve_keys=)
array_search(m:needle a:haystack b:strict=) array_shift(a:array) array_slice(a:array i:offset in:length= b:preserve_keys=)
array_splice(a:array i:offset in:length= m:replacement=) array_sum(a:array) array_unique(a:array i:flags=) array_unshift(a:array m:values*) array_values(a:array)
array_walk(oa:array c:callback m:arg=) array_walk_recursive(oa:array c:callback m:arg=) arsort(a:array i:flags=) asort(a:array i:flags=)
assert(m:assertion osn:description=) base64_decode(string b:strict=) base64_encode(string) base_convert(num i:from_base i:to_base) basename(path suffix=)
bin2hex(string) bindec(binary_string) boolval(m:value) call_user_func(c:callback m:args*) call_user_func_array(c:callback a:args) ceil(if:num)
chop(string characters=) chr(i:codepoint) chunk_split(string i:length= separator=) class_exists(class b:autoload=) convert_uudecode(string) count(Ca:value i:mode=)
count_chars(string i:mode=) crc32(string) ctype_alnum(m:text) ctype_alpha(m:text) ctype_digit(m:text) ctype_lower(m:text) ctype_punct(m:text) ctype_space(m:text)
ctype_upper(m:text) ctype_xdigit(m:text) current(oa:array) decbin(i:num) dechex(i:num) decoct(i:num) dirname(path i:levels=) doubleval(m:value) end(oa:array)
error_log(message i:message_type= sn:destination= sn:additional_headers=) error_reporting(in:error_level=) explode(separator string i:limit=) floatval(m:value)
floor(if:num) flush() fmod(f:num1 f:num2) func_get_args() function_exists(function) get_debug_type(m:value) get_object_vars(o:object)
get_parent_class(os:object_or_class=) gettype(m:value) gzdecode(data i:max_length=) gzinflate(data i:max_length=) gzuncompress(data i:max_length=)
hash(algo data b:binary= a:options=) http_build_query(ao:data numeric_prefix= sn:arg_separator= i:encoding_type=)
levenshtein(string1 string2 i:insertion_cost= i:replacement_cost= i:deletion_cost=) similar_text(string1 string2 m:percent=) soundex(string) metaphone(string i:max_phonemes=)
hex2bin(string) hexdec(hex_string) html_entity_decode(string i:flags= sn:encoding=)
htmlspecialchars(string i:flags= sn:encoding= b:double_encode=) htmlspecialchars_decode(string i:flags=) iconv(from_encoding to_encoding string)
implode(as:separator an:array=) in_array(m:needle a:haystack b:strict=) ini_set(option sifbn:value) intdiv(i:num1 i:num2) interface_exists(interface b:autoload=)
intval(m:value i:base=) is_a(m:object_or_class class b:allow_string=) is_array(m:value) is_bool(m:value) is_callable(m:value b:syntax_only= m:callable_name=)
is_countable(m:value) is_double(m:value) is_finite(f:num) is_float(m:value) is_infinite(f:num) is_int(m:value) is_integer(m:value) is_iterable(m:value)
is_long(m:value) is_nan(f:num) is_null(m:value) is_numeric(m:value) is_object(m:value) is_scalar(m:value) is_string(m:value)
is_subclass_of(m:object_or_class class b:allow_string=) iterator_to_array(Ta:iterator b:preserve_keys=) join(as:separator an:array=)
json_decode(json bn:associative= i:depth= i:flags=) json_encode(m:value i:flags= i:depth=) key(oa:array) key_exists(m:key a:array) krsort(a:array i:flags=)
ksort(a:array i:flags=) lcfirst(string) lcg_value() ltrim(string characters=) max(m:value m:values*) mb_chr(i:codepoint sn:encoding=)
mb_convert_case(string i:mode sn:encoding=) mb_convert_encoding(as:string to_encoding asn:from_encoding=) mb_ord(string sn:encoding=)
mb_str_split(string i:length= sn:encoding=) mb_strlen(string sn:encoding=) mb_strpos(haystack needle i:offset= sn:encoding=) mb_strtolower(string sn:encoding=)
mb_strtoupper(string sn:encoding=) mb_substr(string i:start in:length= sn:encoding=) md5(string b:binary=) method_exists(m:object_or_class method)
min(m:value m:values*) next(oa:array) nl2br(string b:use_xhtml=) number_format(f:num i:decimals= sn:decimal_separator= sn:thousands_separator=) ob_clean()
ob_end_clean() ob_get_clean() ob_get_contents() ob_start(m:callback= i:chunk_size= i:flags=) octdec(octal_string) ord(character) pack(format m:values*)
parse_str(string m:result) parse_url(url i:component=) pathinfo(path i:flags=) pi() pos(oa:array) pow(m:num m:exponent)
preg_match(pattern subject m:matches= i:flags= i:offset=) preg_match_all(pattern subject m:matches= i:flags= i:offset=) preg_quote(str sn:delimiter=)
preg_replace(as:pattern as:replacement as:subject i:limit= m:count=) preg_replace_callback(as:pattern c:callback as:subject i:limit= m:count= i:flags=)
preg_split(pattern subject i:limit= i:flags=) prev(oa:array) print_r(m:value b:return=) printf(format m:values*) property_exists(m:object_or_class property)
quoted_printable_decode(string) quotemeta(string) range(sif:start sif:end if:step=) rawurldecode(string) rawurlencode(string) reset(oa:array)
round(if:num i:precision= oi:mode=) rsort(a:array i:flags=) rtrim(string characters=) serialize(m:value) set_time_limit(i:seconds) settype(m:var type)
sha1(string b:binary=) sizeof(Ca:value i:mode=) sleep(i:seconds) sort(a:array i:flags=) spl_autoload_register(cn:callback= b:throw= b:prepend=)
spl_object_id(o:object) sprintf(format m:values*) sqrt(f:num) str_contains(haystack needle) str_ends_with(haystack needle)
str_getcsv(string separator= enclosure= escape=) str_ireplace(as:search as:replace as:subject m:count=) str_pad(string i:length pad_string= i:pad_type=)
str_repeat(string i:times) str_replace(as:search as:replace as:subject m:count=) str_rot13(string) str_split(string i:length=) str_starts_with(haystack needle)
str_word_count(string i:format= sn:characters=) strcasecmp(string1 string2) strcmp(string1 string2) strcspn(string characters i:offset= in:length=)
strip_tags(string asn:allowed_tags=) stripcslashes(string) stripos(haystack needle i:offset=) stripslashes(string) stristr(haystack needle b:before_needle=)
strlen(string) strncasecmp(string1 string2 i:length) strncmp(string1 string2 i:length) strpbrk(string characters) strpos(haystack needle i:offset=)
strrchr(haystack needle b:before_needle=) strrev(string) strripos(haystack needle i:offset=) strrpos(haystack needle i:offset=)
strspn(string characters i:offset= in:length=) strstr(haystack needle b:before_needle=) strtolower(string) strtoupper(string) strtr(string as:from sn:to=)
strval(m:value) substr(string i:offset in:length=) substr_count(haystack needle i:offset= in:length=) substr_replace(as:string as:replace ai:offset ain:length=)
trim(string characters=) uasort(a:array c:callback) ucfirst(string) ucwords(string separators=) uksort(a:array c:callback) unpack(format string i:offset=)
urldecode(string) urlencode(string) usleep(i:microseconds) usort(a:array c:callback) utf8_decode(string) utf8_encode(string) var_export(m:value b:return=)
vprintf(format a:values) vsprintf(format a:values) wordwrap(string i:width= break= b:cut_long_words=) zlib_decode(data i:max_length=)
"""
_TAKEN: Dict[str, Rows[Tuple[str, str, str]]] = {}
_KINDS_OF = {"?": "n", "|": "", "null": "n", "int": "i", "float": "f", "string": "s", "bool": "b", "false": "b", "true": "b", "array": "a", "callable": "c", "iterable": "aT", "object": "o",
             "closure": "c", "traversable": "T", "countable": "C", "self": "o", "static": "o", "parent": "o", "void": "n"}


def _takes() -> Dict[str, Rows[Tuple[str, str, str]]]:
    if not _TAKEN:
        for m in re.finditer(r"(\w+)\(([^)]*)\)", _TAKES):
            _TAKEN[m[1]] = [(kind if colon else "s", (name if colon else kind).rstrip("=*"), one[-1] if one[-1] in "=*" else "")
                            for one in m[2].split() for kind, colon, name in [one.partition(":")]]
    return _TAKEN


_TEXTS = frozenset(("addcslashes", "addslashes", "base64_decode", "base64_encode", "base_convert", "basename", "bin2hex", "bindec", "chop", "chunk_split", "convert_uudecode",
                    "decbin", "dechex", "decoct", "dirname", "gzdecode", "gzinflate", "gzuncompress", "hex2bin", "hexdec", "html_entity_decode", "htmlspecialchars", "htmlspecialchars_decode",
                    "iconv", "lcfirst", "ltrim", "mb_chr", "mb_convert_case", "mb_convert_encoding", "mb_ord", "mb_str_split", "mb_strtolower", "mb_strtoupper", "mb_substr", "nl2br", "octdec",
                    "parse_url", "pathinfo", "preg_split", "quoted_printable_decode", "quotemeta", "rawurldecode", "rawurlencode", "rtrim", "sprintf", "str_getcsv", "str_pad", "str_rot13",
                    "strcspn", "strip_tags", "stripcslashes", "stripslashes", "stristr", "strpbrk", "strrchr", "strspn", "strstr", "strtolower", "strtoupper", "strtr", "trim", "ucfirst",
                    "ucwords", "urldecode", "urlencode", "utf8_decode", "utf8_encode", "vsprintf", "wordwrap", "zlib_decode"))
_OR_FALSE = frozenset(("strstr", "stristr", "strrchr", "strpbrk", "base64_decode", "hex2bin"))
_ENCODINGS = frozenset("""base64 uuencode x-uuencode html-entities html quoted-printable qprint 7bit 8bit binary ucs-4 iso-10646-ucs-4 ucs4 ucs-4be byte4be ucs-4le byte4le ucs-2 iso-10646-ucs-2
ucs2 unicode ucs-2be byte2be ucs-2le byte2le utf-32 utf32 utf-32be utf-32le utf-16 utf16 utf-16be utf-16le utf-8 utf8 utf-7 utf7 utf7-imap mutf-7 ascii ansi_x3.4-1968
iso-ir-6 ansi_x3.4-1986 iso_646.irv:1991 us-ascii iso646-us us ibm367 ibm-367 cp367 csascii euc-jp euc euc_jp eucjp x-euc-jp sjis x-sjis shift-jis shift_jis eucjp-win
eucjp-open eucjp-ms euc-jp-2004 euc_jp-2004 sjis-mac macjapanese x-mac-japanese sjis-2004 sjis2004 shift_jis-2004 cp932 ms932 windows-31j ms_kanji sjis-win sjis-ms
sjis-open cp51932 jis iso-2022-jp iso-2022-jp-ms iso2022jpms gb18030 gb-18030 gb-18030-2000 gb18030-2022 windows-1252 cp1252 windows-1254 cp1254 cp-1254 iso-8859-1
iso8859-1 latin1 iso-8859-2 iso8859-2 latin2 iso-8859-3 iso8859-3 latin3 iso-8859-4 iso8859-4 latin4 iso-8859-5 iso8859-5 cyrillic iso-8859-6 iso8859-6 arabic iso-8859-7
iso8859-7 greek iso-8859-8 iso8859-8 hebrew iso-8859-9 iso8859-9 latin5 iso-8859-10 iso8859-10 latin6 iso-8859-13 iso8859-13 iso-8859-14 iso8859-14 latin8 iso-8859-15
iso8859-15 iso-8859-16 iso8859-16 euc-cn cn-gb euc_cn euccn x-euc-cn gb2312 cp936 cp-936 gbk hz hz-gb-2312 euc-tw euc_tw euctw x-euc-tw big-5 cn-big5 big-five bigfive big5
cp950 euc-kr euc_kr euckr x-euc-kr uhc cp949 iso-2022-kr windows-1251 cp1251 cp-1251 cp866 cp-866 ibm866 ibm-866 koi8-r koi8r koi8-u koi8u armscii-8 armscii8 cp850 cp-850
ibm850 ibm-850 iso-2022-jp-2004 cp50220 cp50220raw cp50220-raw jis-ms cp50221 cp50222 auto pass""".split())
_BY_REF: Dict[str, Tuple[int, ...]] = {
    **{name: (0,) for name in ("array_push", "array_pop", "array_shift", "array_unshift", "array_splice", "array_walk", "array_walk_recursive", "sort", "rsort", "usort", "asort", "arsort",
                               "uasort", "ksort", "krsort", "uksort", "natsort", "natcasesort", "shuffle", "current", "pos", "key", "next", "prev", "reset", "end", "each",
                               "settype")},
    "preg_match": (2,), "preg_match_all": (2,), "preg_replace_callback": (4,), "str_replace": (3,), "str_ireplace": (3,), "parse_str": (1,), "similar_text": (2,), "exec": (1, 2),
    "openssl_sign": (1,), "openssl_encrypt": (5,), "preg_replace": (4,), "array_multisort": tuple(range(16))}
_CONSTANTS: Dict[str, Any] = {
    "PHP_EOL": "\n", "DIRECTORY_SEPARATOR": "/", "PATH_SEPARATOR": ":", "PHP_INT_MAX": _WHOLE - 1, "PHP_INT_MIN": -_WHOLE, "PHP_INT_SIZE": 8, "PHP_FLOAT_EPSILON": 2.0 ** -52,
    "M_PI": math.pi, "M_E": math.e, "NAN": math.nan, "INF": math.inf, "COUNT_RECURSIVE": 1, "SORT_REGULAR": 0, "SORT_NUMERIC": 1, "SORT_STRING": 2, "SORT_FLAG_CASE": 8, "SORT_NATURAL": 6,
    "SORT_ASC": 4, "SORT_DESC": 3, "ARRAY_FILTER_USE_KEY": 2, "ARRAY_FILTER_USE_BOTH": 1, "EXTR_OVERWRITE": 0, "EXTR_SKIP": 1, "EXTR_PREFIX_SAME": 2, "EXTR_PREFIX_ALL": 3,
    "PREG_SPLIT_NO_EMPTY": 1, "PREG_SPLIT_DELIM_CAPTURE": 2, "PREG_PATTERN_ORDER": 1, "PREG_SET_ORDER": 2, "PREG_OFFSET_CAPTURE": 256, "STR_PAD_LEFT": 0, "STR_PAD_RIGHT": 1, "STR_PAD_BOTH": 2,
    "ENT_COMPAT": 2, "ENT_QUOTES": 3, "ENT_NOQUOTES": 0, "ENT_HTML401": 0, "ENT_HTML5": 48, "ENT_SUBSTITUTE": 8, "MB_CASE_UPPER": 0, "MB_CASE_LOWER": 1, "MB_CASE_TITLE": 2,
    "PATHINFO_DIRNAME": 1, "PATHINFO_BASENAME": 2, "PATHINFO_EXTENSION": 4, "PATHINFO_FILENAME": 8, "PHP_URL_SCHEME": 0, "PHP_URL_HOST": 1, "PHP_URL_PORT": 2, "PHP_URL_USER": 3,
    "PHP_URL_PASS": 4, "PHP_URL_PATH": 5, "PHP_URL_QUERY": 6, "PHP_URL_FRAGMENT": 7, "JSON_UNESCAPED_SLASHES": 64, "JSON_UNESCAPED_UNICODE": 256, "JSON_FORCE_OBJECT": 16,
    "JSON_THROW_ON_ERROR": 4194304, "JSON_PRETTY_PRINT": 128, "JSON_OBJECT_AS_ARRAY": 1, "LC_ALL": 6, "E_ALL": 30719, "E_ERROR": 1, "E_WARNING": 2, "E_NOTICE": 8, "E_STRICT": 2048,
    "E_USER_ERROR": 256, "LOCK_EX": 2, "FILE_APPEND": 8, "FILE_USE_INCLUDE_PATH": 1, "FILE_IGNORE_NEW_LINES": 2, "FILE_SKIP_EMPTY_LINES": 4}
