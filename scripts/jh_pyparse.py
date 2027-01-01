"""A Python file that this Python cannot read: written for Python 2, or for a newer Python than the one that runs here

ast.parse knows the language of its own version only. What it refuses is read here, into the same tree with the same places, whatever
the version:  print "x",  except E, e:,  `x`,  0777  as well as  match,  except*,  type X = ...  and quotes within the braces of an f"...".
What is no Python at all is left out, statement by statement; the rest of the file is still read."""
import ast
import re
import unicodedata
from bisect import bisect_right
from typing import Any, Callable, Dict, FrozenSet, List, Optional, Tuple

MOST_DEEP = 200                 # brackets one inside the other
MOST_TRIES = 8                  # brackets that nothing closes

_TOKEN_RE = re.compile(r"""
    (?P<blank>[ \t\f\r]+|\\\r?\n|\#[^\n]*)
   |(?P<str>(?i:br|rb|fr|rf|tr|rt|ur|[bruft])?(?:'''|\"\"\"|'|"))
   |(?P<num>0[xX](?:_?[0-9a-fA-F])+[lL]?|0[oO](?:_?[0-7])+[lL]?|0[bB](?:_?[01])+[lL]?
           |(?:[0-9](?:_?[0-9])*\.(?:[0-9](?:_?[0-9])*)?|\.[0-9](?:_?[0-9])*)(?:[eE][+-]?[0-9](?:_?[0-9])*)?[jJ]?
           |[0-9](?:_?[0-9])*(?:[eE][+-]?[0-9](?:_?[0-9])*[jJ]?|[jJlL])?)
   |(?P<name>[^\W\d]\w*)
   |(?P<op>\*\*=?|//=?|>>=?|<<=?|<>|!=|->|:=|\.\.\.|[-+*/%&|^=<>@]=?|[~.,;:()\[\]{}`!])
   |(?P<nl>\n)""", re.X)
_INDENT_RE = re.compile(r"[ \t\f]*")
_ENDS = {"'": re.compile(r"[^'\\\n]*(?:\\.[^'\\\n]*)*'", re.S), '"': re.compile(r'[^"\\\n]*(?:\\.[^"\\\n]*)*"', re.S),
         "'''": re.compile(r"[^'\\]*(?:(?:\\.|'(?!''))[^'\\]*)*'''", re.S), '"""': re.compile(r'[^"\\]*(?:(?:\\.|"(?!""))[^"\\]*)*"""', re.S)}
_ESCAPE_RE = re.compile(r"\\(\n|[0-7]{1,3}|x[0-9a-fA-F]{2}|u[0-9a-fA-F]{4}|U[0-9a-fA-F]{8}|N\{[^}]*\}|.)", re.S)
_RAW_RE = re.compile(r"(?<!\\)((?:\\\\)*)\\(?:u([0-9a-fA-F]{4})|U([0-9a-fA-F]{8}))")
_ESCAPES = {"\n": "", "\\": "\\", "'": "'", '"': '"', "a": "\a", "b": "\b", "f": "\f", "n": "\n", "r": "\r", "t": "\t", "v": "\v"}

_POWER = {"or": 1, "and": 2, "in": 4, "not in": 4, "is": 4, "is not": 4, "==": 4, "!=": 4, "<>": 4, "<": 4, "<=": 4, ">": 4, ">=": 4, "|": 5, "^": 6, "&": 7,
          "<<": 8, ">>": 8, "+": 9, "-": 9, "*": 10, "/": 10, "//": 10, "%": 10, "@": 10}
_ORDERS = {"in": ast.In, "not in": ast.NotIn, "is": ast.Is, "is not": ast.IsNot, "==": ast.Eq, "!=": ast.NotEq, "<>": ast.NotEq, "<": ast.Lt, "<=": ast.LtE,
           ">": ast.Gt, ">=": ast.GtE}
_SIGNS = {"|": ast.BitOr, "^": ast.BitXor, "&": ast.BitAnd, "<<": ast.LShift, ">>": ast.RShift, "+": ast.Add, "-": ast.Sub, "*": ast.Mult, "/": ast.Div,
          "//": ast.FloorDiv, "%": ast.Mod, "@": ast.MatMult, "**": ast.Pow}
_VALUES = {"None": None, "True": True, "False": False}
_KEYWORDS = frozenset(("and as assert async await break class continue def del elif else except finally for from global if import in is lambda nonlocal not or pass "
                       "raise return try while with yield").split())
_ONCE_NAMES = frozenset(("async", "await", "nonlocal"))             # these were names in Python 2, and two of them up to 3.6
_NO_BEGIN = _KEYWORDS - _ONCE_NAMES - {"lambda", "not", "yield"}    # with these no expression begins
_NEVER_INSIDE = frozenset("def class return import while with try except finally raise global nonlocal del pass break continue assert elif".split())   # brackets
_LOAD, _STORE, _DEL = ast.Load(), ast.Store(), ast.Del()


def _kind(name: str, base: Any, *fields: str) -> Any:
    """A kind of node that an older Python does not have"""
    return getattr(ast, name, None) or type(name, (base,), {"_fields": fields, "_attributes": ("lineno", "col_offset", "end_lineno", "end_col_offset")})


_PATTERN = getattr(ast, "pattern", ast.AST)
_MATCH, _TRY_STAR = _kind("Match", ast.stmt, "subject", "cases"), _kind("TryStar", ast.stmt, "body", "handlers", "orelse", "finalbody")
_CASE, _TYPE_ALIAS = _kind("match_case", ast.AST, "pattern", "guard", "body"), _kind("TypeAlias", ast.stmt, "name", "type_params", "value")
_TYPE_VAR, _PARAM_SPEC = _kind("TypeVar", ast.AST, "name", "bound", "default_value"), _kind("ParamSpec", ast.AST, "name", "default_value")
_TYPE_VAR_TUPLE = _kind("TypeVarTuple", ast.AST, "name", "default_value")
_TEMPLATE, _FILLED = _kind("TemplateStr", ast.expr, "values"), _kind("Interpolation", ast.expr, "value", "str", "conversion", "format_spec")
_MATCH_VALUE, _MATCH_ONE = _kind("MatchValue", _PATTERN, "value"), _kind("MatchSingleton", _PATTERN, "value")
_MATCH_ROW, _MATCH_REST = _kind("MatchSequence", _PATTERN, "patterns"), _kind("MatchStar", _PATTERN, "name")
_MATCH_TABLE = _kind("MatchMapping", _PATTERN, "keys", "patterns", "rest")
_MATCH_CLASS = _kind("MatchClass", _PATTERN, "cls", "patterns", "kwd_attrs", "kwd_patterns")
_MATCH_AS, _MATCH_OR = _kind("MatchAs", _PATTERN, "pattern", "name"), _kind("MatchOr", _PATTERN, "patterns")


class _Bad(Exception):
    """This is no Python"""


class _Tok:
    __slots__ = ("kind", "text", "start", "end", "parts")

    def __init__(self, kind: str, text: str, start: int, end: int, parts: Any = None) -> None:
        self.kind, self.text, self.start, self.end, self.parts = kind, text, start, end, parts


class _Field:
    """{x!r:>10} in an f"..." """
    __slots__ = ("start", "end", "toks", "said", "how", "form", "told")

    def __init__(self, start: int) -> None:
        self.start, self.end = start, start
        self.toks: List[_Tok] = []
        self.said, self.how, self.told = "", -1, ""                 # the expression as it is written; !r; what {x=} says in front of it
        self.form: Optional[List[Any]] = None                       # what stands behind the colon


class _Lexer:
    """The words of a Python file. A new line ("nl") and the steps to the right and to the left ("in", "out") are words as well."""

    def __init__(self, text: str, ends: FrozenSet[int] = frozenset()) -> None:
        self.text, self.ends = text, ends                           # ends: brackets that nothing closes; they end with their line
        self.out: List[_Tok] = []
        self.open: List[Tuple[str, int]] = []
        self.lost = False
        self.levels = [0]
        self.deep = 0                                               # in how many braces of f"..." this stands

    def add(self, kind: str, start: int, end: int, parts: Any = None) -> None:
        self.out.append(_Tok(kind, self.text[start:end] if kind not in ("nl", "in", "out", "end") else "", start, end, parts))

    def words(self) -> List[_Tok]:
        text, size, i, begins = self.text, len(self.text), 0, True
        while i < size:
            if begins:
                i, begins = self.begin(i)
                continue
            if self.open and i and text[i - 1] == "\n":             # a bracket that nothing closes ends where a statement begins
                m = re.compile(r"[ \t]*([a-z]+)\b(?!\s*=)").match(text, i)
                if m is not None and m.group(1) in _NEVER_INSIDE:
                    self.lost, self.open, begins = True, [], True
                    self.add("nl", i, i)
                    continue
            before = len(self.out)
            i = self.one(i)
            begins = len(self.out) > before and self.out[-1].kind == "nl"
        if self.out and self.out[-1].kind != "nl":
            self.add("nl", size, size)
        for _ in self.levels[1:]:
            self.add("out", size, size)
        self.add("end", size, size)
        return self.out

    def begin(self, i: int) -> Tuple[int, bool]:
        """The begin of a line: how far to the right does it stand?"""
        m = _INDENT_RE.match(self.text, i)
        assert m is not None
        at = m.end()
        if self.text[at:at + 1] in ("", "#", "\n") or self.text.startswith("\r\n", at):
            end = self.text.find("\n", at)
            return (end + 1 if end >= 0 else len(self.text)), True
        column = 0
        for c in m.group():
            column = 0 if c == "\f" else column + 1 if c == " " else column // 8 * 8 + 8
        if column > self.levels[-1]:
            self.levels.append(column)
            self.add("in", at, at)
        while column < self.levels[-1]:
            self.levels.pop()
            self.add("out", at, at)
            if column > self.levels[-1]:                            # (it stands between two steps)
                self.lost = True
                self.levels.append(column)
                self.add("in", at, at)
        return at, False

    def one(self, i: int) -> int:
        """Reads one word; the place behind it"""
        m = _TOKEN_RE.match(self.text, i)
        if m is None:                                               # ? or $: no sign of Python
            self.add("bad", i, i + 1)
            return i + 1
        kind, end = str(m.lastgroup), m.end()
        if kind == "str":
            return self.quoted(i, m.group())
        if kind == "nl":
            if self.open and self.open[0][1] in self.ends and not self.deep:
                self.open, self.lost = [], True
            if not self.open and not self.deep:
                self.add("nl", i, i)
            return end
        if kind == "name":
            while end < len(self.text) and self.text[end] > "\x7f" and (self.text[i:end + 1]).isidentifier():
                end += 1
        if kind == "op":
            self.bracket(m.group(), i)
        if kind != "blank":
            self.add(kind, i, end)
        return end

    def bracket(self, sign: str, at: int) -> None:
        if sign in ("(", "[", "{"):
            self.open.append((sign, at))
        elif sign in (")", "]", "}"):
            opened = {")": "(", "]": "[", "}": "{"}[sign]
            if any(one == opened for one, _ in self.open[-MOST_DEEP:]):
                while self.open.pop()[0] != opened:
                    self.lost = True
            else:
                self.lost = True

    def quoted(self, i: int, begin: str) -> int:
        quote = begin.lstrip("bruftBRUFT")
        how, at = begin[:len(begin) - len(quote)].lower(), i + len(begin)
        if "f" in how or "t" in how:
            end, parts = self.formed(at, quote, "r" in how)
            if self.text.startswith(quote, end):
                end += len(quote)
            else:
                self.lost = True
            self.add("form", i, end, parts)
            return end
        m = _ENDS[quote].match(self.text, at)
        if m is not None:
            self.add("str", i, m.end())
            return m.end()
        self.lost = True
        line = self.text.find("\n", at)
        end = len(self.text) if len(quote) == 3 or line < 0 else line
        self.out.append(_Tok("str", self.text[i:end] + quote, i, end))
        return end

    def formed(self, i: int, quote: str, raw: bool, inner: bool = False) -> Tuple[int, List[Any]]:
        """The parts of an f"...": texts as (begin, end), and what stands in braces. inner: behind the colon of such braces"""
        text, size, begin = self.text, len(self.text), i
        parts: List[Any] = []
        while i < size:
            c = text[i]
            if text.startswith(quote, i) or c == "\n" and len(quote) == 1 or inner and c == "}":
                break
            if c == "\\":
                name = text.find("}", i) if text.startswith("\\N{", i) and not raw else -1
                i = name + 1 if name > 0 else i + 1 if text[i + 1:i + 2] in ("{", "}") else i + 2
            elif c in "{}" and text[i + 1:i + 2] == c and not inner:
                i += 2
            elif c == "{":
                parts.append((begin, i))
                i, field = self.field(i, quote, raw)
                parts.append(field)
                begin = i
            else:
                self.lost = self.lost or c == "}"
                i += 1
        i = min(i, size)
        parts.append((begin, i))
        return i, parts

    def field(self, i: int, quote: str, raw: bool) -> Tuple[int, _Field]:
        text, size, field = self.text, len(self.text), _Field(i)
        (held, self.out), (opened, self.open), at = (self.out, []), (self.open, []), i + 1
        self.deep += 1
        while at < size:
            c = text[at]
            if not self.open and (c in "}:" or c == "!" and text[at + 1:at + 2] != "="):
                break
            if not self.open and c == "=" and self.out and re.compile(r"=[ \t\f\n]*[!:}]").match(text, at):
                end = at + 1
                while text[end] in " \t\f\n":
                    end += 1
                field.told, at = text[i + 1:end], end
                break
            if len(quote) == 1 and c == quote and text.find("}", at) < 0:
                break
            at = self.one(at)
        self.deep -= 1
        field.toks, self.out, self.open = self.out + [_Tok("end", "", at, at)], held, opened
        field.said = text[i + 1:at].rstrip() if not field.told else field.told.rstrip().rstrip("=").rstrip()
        if text[at:at + 1] == "!":
            m = re.compile(r"!\s*(\w)\w*\s*").match(text, at)
            if m is not None:
                field.how, at = ord(m.group(1)), m.end()
        if text[at:at + 1] == ":":
            at, field.form = self.formed(at + 1, quote, raw, True)
        if text[at:at + 1] == "}":
            at += 1
        else:
            self.lost = True
        field.end = at
        return at, field


def _plain(raw: str, how: str) -> str:
    """What a text says: "\\x41\\n" """
    if "r" in how and "u" in how:                                   # Python 2: ur"\\u0065" is an e
        return _RAW_RE.sub(lambda m: str(m[1] + chr(min(int(m[2] or m[3], 16), 0x10ffff))), raw)
    if "r" in how or "\\" not in raw:
        return raw

    def told(m: Any) -> str:
        said = m.group(1)
        if said in _ESCAPES:
            return _ESCAPES[said]
        if said[0] in "01234567":
            return chr(int(said, 8) & (0xff if "b" in how else 0x1ff))
        if said[0] == "x" and len(said) > 1:
            return chr(int(said[1:], 16))
        if said[0] in "uU" and len(said) > 1 and "b" not in how:
            return chr(min(int(said[1:], 16), 0x10ffff))
        if said[0] == "N" and len(said) > 1 and "b" not in how:
            try:
                return unicodedata.lookup(said[2:-1])
            except KeyError:
                return str(m.group())
        return str(m.group())
    return _ESCAPE_RE.sub(told, raw)


def _number(said: str) -> Any:
    said = said.replace("_", "").lower()
    if said[:2] in ("0x", "0o", "0b"):
        return int(said.rstrip("l"), 0)
    if said[-1:] == "j":
        return complex(said)
    if "." in said or "e" in said:
        return float(said)
    said = said.rstrip("l")[:4000]                                  # (Python itself reads no more than 4300 figures)
    return int(said, 8) if said[0] == "0" and re.fullmatch("[0-7]+", said) else int(said)


def _put(node: Any, how: Any) -> Any:
    """What is written here is given a value, or deleted"""
    kind = type(node)
    if kind in (ast.Name, ast.Attribute, ast.Subscript):
        node.ctx = how
    elif kind in (ast.Tuple, ast.List):
        node.ctx = how
        for one in node.elts:
            _put(one, how)
    elif kind is ast.Starred:
        node.ctx = how
        _put(node.value, how)
    else:
        raise _Bad
    return node


class _Reader:
    def __init__(self, text: str, toks: List[_Tok], outer: Optional["_Reader"] = None) -> None:
        self.text, self.toks, self.i, self.done = text, toks, 0, toks[0].start if toks else 0
        self.lost = False
        self.broken: Dict[int, bool] = {}                           # statements that are known to be none
        self.apart: List[Tuple[str, Any]] = []                      # def f(a, (b, c)): names of Python 2 that are taken apart
        self.later = outer is not None and outer.later              # inside of async def, where await is no name
        self.lines: List[int] = outer.lines if outer is not None else [0] + [m.end() for m in re.finditer("\n", text)]
        self.wide: Dict[int, Optional[List[int]]] = outer.wide if outer is not None else {}

    # -- words and places ------------------------------------------------------------------------------------------------------

    @property
    def t(self) -> _Tok:
        return self.toks[self.i]

    def take(self) -> _Tok:
        tok = self.toks[self.i]
        if tok.kind == "end":
            raise _Bad
        self.i += 1
        if tok.kind not in ("nl", "in", "out"):
            self.done = tok.end
        return tok

    def is_word(self, text: str, ahead: int = 0) -> bool:
        tok = self.toks[min(self.i + ahead, len(self.toks) - 1)]
        return tok.kind == "name" and tok.text == text

    def eat(self, text: str) -> bool:
        tok = self.toks[self.i]
        if tok.text != text or tok.kind not in ("op", "name"):
            return False
        self.take()
        return True

    def need(self, text: str) -> None:
        if not self.eat(text):
            raise _Bad

    def name(self) -> str:
        tok = self.take()
        if tok.kind != "name":
            raise _Bad
        return tok.text if tok.text.isascii() else unicodedata.normalize("NFKC", tok.text)

    def begins(self, ahead: int = 0) -> bool:
        """Can an expression begin here?"""
        tok = self.toks[min(self.i + ahead, len(self.toks) - 1)]
        return tok.kind in ("num", "str", "form") or tok.kind == "name" and tok.text not in _NO_BEGIN \
            or tok.kind == "op" and tok.text in ("(", "[", "{", "-", "+", "~", "...", "*", "`")

    def is_plain(self, ahead: int) -> bool:
        """Is there a name or a value, so that the word before it is no name?"""
        tok = self.toks[min(self.i + ahead, len(self.toks) - 1)]
        return tok.kind in ("num", "str", "form") or tok.kind == "name" and tok.text not in _KEYWORDS

    def place(self, at: int) -> Tuple[int, int]:
        """The line, and which byte of it"""
        line = bisect_right(self.lines, at) - 1
        begin = self.lines[line]
        if line not in self.wide:
            said = self.text[begin:self.lines[line + 1] if line + 1 < len(self.lines) else None]
            widths: Optional[List[int]] = None
            if not said.isascii():
                widths = [0]
                for c in said:
                    widths.append(widths[-1] + (1 if c < "\x80" else 2 if c < "\u0800" else 3 if c < "\U00010000" else 4))
            self.wide[line] = widths
        held = self.wide[line]
        return line + 1, at - begin if held is None else held[min(at - begin, len(held) - 1)]

    def make(self, kind: Any, first: int, end: Optional[int] = None, /, **fields: Any) -> Any:
        node = kind(**fields)
        node.lineno, node.col_offset = self.place(first)
        node.end_lineno, node.end_col_offset = self.place(self.done if end is None else end)
        return node

    # -- expressions -----------------------------------------------------------------------------------------------------------

    def sign(self) -> str:
        tok = self.toks[self.i]
        if tok.kind == "op":
            return tok.text
        if tok.kind != "name":
            return ""
        if tok.text == "is" and self.is_word("not", 1):
            return "is not"
        return "not in" if tok.text == "not" and self.is_word("in", 1) else tok.text if tok.text in ("in", "is", "and", "or") else ""

    def test(self, power: int = 0) -> Any:
        """An expression whose signs bind at least as strongly as that"""
        first, tok = self.t.start, self.t
        if tok.kind == "name" and tok.text == "not" and power <= 3:
            self.take()
            got = self.make(ast.UnaryOp, first, op=ast.Not(), operand=self.test(3))
        elif tok.kind == "op" and tok.text in ("-", "+", "~"):
            self.take()
            got = self.make(ast.UnaryOp, first, op={"-": ast.USub, "+": ast.UAdd, "~": ast.Invert}[tok.text](), operand=self.test(11))
        else:
            got = self.primary()
            if self.t.kind == "op" and self.t.text == "**":
                self.take()
                right = self.test(11)
                got = self.make(ast.BinOp, first, left=got, op=ast.Pow(), right=right)
        while True:
            sign = self.sign()
            binds = _POWER.get(sign, -1)
            if binds < power or binds < 0:
                return got
            if binds < 3:
                values = [got]
                while self.sign() == sign:
                    self.take()
                    values.append(self.test(binds + 1))
                got = self.make(ast.BoolOp, first, op=ast.Or() if sign == "or" else ast.And(), values=values)
            elif binds == 4:
                ops, others = [], []
                while _POWER.get(self.sign()) == 4:
                    ops.append(_ORDERS[self.sign()]())
                    for _ in range(1 + (" " in self.sign())):
                        self.take()
                    others.append(self.test(5))
                got = self.make(ast.Compare, first, left=got, ops=ops, comparators=others)
            else:
                self.take()
                right = self.test(binds + 1)
                got = self.make(ast.BinOp, first, left=got, op=_SIGNS[sign](), right=right)

    def expr(self) -> Any:
        """a if b else c, or lambda: a"""
        first = self.t.start
        if self.is_word("lambda"):
            self.take()
            before, self.apart = self.apart, []
            params = self.params(":", False)
            self.need(":")
            body, (apart, self.apart) = self.expr(), (self.apart, before)
            for name, names in reversed(apart):                     # lambda (k, v): k   is   lambda x: (lambda k, v: k)(*x)
                inner = ast.arguments(posonlyargs=[], args=[self.make(ast.arg, first, arg=one, annotation=None, type_comment=None) for one in _all_names(names)],
                                      vararg=None, kwonlyargs=[], kw_defaults=[], kwarg=None, defaults=[])
                given = self.make(ast.Starred, first, value=self.make(ast.Name, first, id=name, ctx=_LOAD), ctx=_LOAD)
                body = self.make(ast.Call, first, func=self.make(ast.Lambda, first, args=inner, body=body), args=[given], keywords=[])
            return self.make(ast.Lambda, first, args=params, body=body)
        got = self.test()
        if self.is_word("if"):
            self.take()
            test = self.test()
            self.need("else")
            other = self.expr()
            got = self.make(ast.IfExp, first, test=test, body=got, orelse=other)
        return got

    def named(self) -> Any:
        """a := b, or an expression"""
        first = self.t.start
        if self.t.kind == "name" and self.toks[self.i + 1].text == ":=":
            target = self.make(ast.Name, first, self.t.end, id=self.name(), ctx=_STORE)
            self.take()
            value = self.expr()
            return self.make(ast.NamedExpr, first, target=target, value=value)
        return self.expr()

    def starred(self) -> Any:
        first = self.t.start
        if self.t.kind == "op" and self.t.text == "*":
            self.take()
            value = self.test(5)
            return self.make(ast.Starred, first, value=value, ctx=_LOAD)
        return self.named()

    def listed(self, one: Optional[Callable[[], Any]] = None) -> Any:
        """a, or a tuple without brackets: a, b, *c"""
        first, one = self.t.start, one or self.starred
        got = one()
        if self.t.text != ",":
            return got
        items = [got]
        while self.eat(","):
            if not self.begins() and (one != self.cut or self.t.text != ":"):
                break
            items.append(one())
        return self.make(ast.Tuple, first, elts=items, ctx=_LOAD)

    def given(self) -> Any:
        """What stands behind an equals sign"""
        return self.yielded() if self.is_word("yield") else self.listed()

    def yielded(self) -> Any:
        first = self.take().start
        if self.eat("from"):
            value = self.expr()
            return self.make(ast.YieldFrom, first, value=value)
        value = self.listed() if self.begins() else None
        return self.make(ast.Yield, first, value=value)

    def primary(self) -> Any:
        first = self.t.start
        if self.is_word("await") and (self.begins(1) if self.later else self.is_plain(1)):
            self.take()
            value = self.primary()
            return self.make(ast.Await, first, value=value)
        got = self.atom()
        while self.t.kind == "op":
            sign = self.t.text
            if sign == ".":
                self.take()
                name = self.name()
                got = self.make(ast.Attribute, first, value=got, attr=name, ctx=_LOAD)
            elif sign == "(":
                args, keywords = self.arguments()
                got = self.make(ast.Call, first, func=got, args=args, keywords=keywords)
            elif sign == "[":
                self.take()
                at, index = self.t.start, self.listed(self.cut)
                if type(index) is ast.Starred:                      # a[*b] is a[(*b,)]
                    index = self.make(ast.Tuple, at, elts=[index], ctx=_LOAD)
                self.need("]")
                got = self.make(ast.Subscript, first, value=got, slice=index, ctx=_LOAD)
            else:
                break
        return got

    def cut(self) -> Any:
        """a[1:2]"""
        first = self.t.start
        if self.t.text == "*" and self.t.kind == "op":
            return self.starred()
        lower = None if self.t.text == ":" else self.named()
        if not self.eat(":"):
            return lower
        upper = self.expr() if self.begins() else None
        step = self.expr() if self.eat(":") and self.begins() else None
        return self.make(ast.Slice, first, lower=lower, upper=upper, step=step)

    def arguments(self) -> Tuple[List[Any], List[Any]]:
        opened = self.take()
        args: List[Any] = []
        keywords: List[Any] = []
        while self.t.text != ")":
            first = self.t.start
            if self.eat("**"):
                value = self.expr()
                keywords.append(self.make(ast.keyword, first, arg=None, value=value))
            elif self.eat("*"):
                value = self.expr()
                args.append(self.make(ast.Starred, first, value=value, ctx=_LOAD))
            elif self.t.kind == "name" and self.toks[self.i + 1].text == "=" and self.toks[self.i + 1].kind == "op":
                name = self.name()
                self.take()
                value = self.expr()
                keywords.append(self.make(ast.keyword, first, arg=name, value=value))
            else:
                value = self.named()
                if self.is_for():
                    rows = self.rows()
                    alone = self.t.text == ")" and not args and not keywords
                    value = self.make(ast.GeneratorExp, opened.start if alone else first, self.t.end if alone else None, elt=value, generators=rows)
                args.append(value)
            if not self.eat(","):
                break
        self.need(")")
        return args, keywords

    def is_for(self) -> bool:
        return self.is_word("for") or self.is_word("async") and self.is_word("for", 1)

    def rows(self) -> List[Any]:
        """for a in b if c"""
        out = []
        while self.is_for():
            later = self.eat("async")
            self.need("for")
            target = _put(self.listed(self.target), _STORE)
            self.need("in")
            begin = self.t.start
            row = self.test() if not self.is_word("lambda") else self.expr()
            if self.t.text == "," and self.begins(1):               # [x for x in 1, 2]: Python 2
                items = [row]
                while self.eat(",") and self.begins():
                    items.append(self.test())
                row = self.make(ast.Tuple, begin, elts=items, ctx=_LOAD)
            tests = []
            while self.eat("if"):
                tests.append(self.test() if not self.is_word("lambda") else self.expr())
            out.append(ast.comprehension(target=target, iter=row, ifs=tests, is_async=int(later)))
        return out

    def target(self) -> Any:
        first = self.t.start
        if self.eat("*"):
            value = self.test(5)
            return self.make(ast.Starred, first, value=value, ctx=_LOAD)
        return self.test(5)

    def atom(self) -> Any:
        tok = self.take()
        first, kind, text = tok.start, tok.kind, tok.text
        if kind == "name":
            if text in _VALUES:
                return self.make(ast.Constant, first, value=_VALUES[text], kind=None)
            if text in _KEYWORDS and text not in _ONCE_NAMES:
                raise _Bad
            return self.make(ast.Name, first, id=text if text.isascii() else unicodedata.normalize("NFKC", text), ctx=_LOAD)
        if kind == "num":
            return self.make(ast.Constant, first, value=_number(text), kind=None)
        if kind in ("str", "form"):
            self.i -= 1
            return self.texts()
        if kind != "op":
            raise _Bad
        if text == "(":
            return self.group(first)
        if text == "[":
            if self.eat("]"):
                return self.make(ast.List, first, elts=[], ctx=_LOAD)
            got = self.starred()
            if self.is_for():
                rows = self.rows()
                self.need("]")
                return self.make(ast.ListComp, first, elt=got, generators=rows)
            items = self.items(got, "]")
            return self.make(ast.List, first, elts=items, ctx=_LOAD)
        if text == "{":
            return self.table(first)
        if text == "...":
            return self.make(ast.Constant, first, value=..., kind=None)
        if text == "`":
            value = self.listed()
            self.need("`")
            return self.make(ast.Call, first, func=self.make(ast.Name, first, first + 1, id="repr", ctx=_LOAD), args=[value], keywords=[])
        raise _Bad

    def items(self, got: Any, end: str) -> List[Any]:
        items = [got]
        while self.eat(","):
            if self.t.text == end and self.t.kind == "op":
                break
            items.append(self.starred())
        self.need(end)
        return items

    def group(self, first: int) -> Any:
        """(a), (a, b), (a for a in b)"""
        if self.eat(")"):
            return self.make(ast.Tuple, first, elts=[], ctx=_LOAD)
        if self.is_word("yield"):
            got = self.yielded()
            self.need(")")
            return got
        got = self.starred()
        if self.is_for():
            rows = self.rows()
            self.need(")")
            return self.make(ast.GeneratorExp, first, elt=got, generators=rows)
        if self.t.text == "," and self.t.kind == "op":
            items = self.items(got, ")")
            return self.make(ast.Tuple, first, elts=items, ctx=_LOAD)
        self.need(")")
        return got

    def table(self, first: int) -> Any:
        """{a: b, **c}, {a, b}, and both with a for"""
        keys: List[Any] = []
        values: List[Any] = []
        if self.eat("}"):
            return self.make(ast.Dict, first, keys=[], values=[])
        if self.t.text != "**":
            got = self.starred()
            if self.t.text != ":":
                if self.is_for():
                    rows = self.rows()
                    self.need("}")
                    return self.make(ast.SetComp, first, elt=got, generators=rows)
                items = self.items(got, "}")
                return self.make(ast.Set, first, elts=items)
            self.take()
            value = self.expr()
            if self.is_for():
                rows = self.rows()
                self.need("}")
                return self.make(ast.DictComp, first, key=got, value=value, generators=rows)
            keys, values = [got], [value]
            if not self.eat(","):
                self.need("}")
                return self.make(ast.Dict, first, keys=keys, values=values)
        while self.t.text != "}":
            if self.eat("**"):
                keys.append(None)
                values.append(self.test(5))
            else:
                keys.append(self.expr())
                self.need(":")
                values.append(self.expr())
            if not self.eat(","):
                break
        self.need("}")
        return self.make(ast.Dict, first, keys=keys, values=values)

    def texts(self) -> Any:
        """"a" 'b' f"c{d}": texts one behind the other are one"""
        first, parts, kinds, begin = self.t.start, [], set(), self.t.text[:1]
        while self.t.kind in ("str", "form"):
            tok = self.take()
            quote = tok.text.lstrip("bruftBRUFT")[:1]
            how = tok.text[:tok.text.index(quote)].lower()
            size = 3 if tok.text.startswith(quote * 3, len(how)) else 1
            if tok.kind == "str":
                parts.append((_plain(tok.text[len(how) + size:len(tok.text) - size], how), tok.start, tok.end, "u" if tok.text[0] == "u" else None))
            else:
                parts += self.formed(tok.parts, how)
            kinds.add("b" if "b" in how else "f" if "f" in how else "t" if "t" in how else "")
        if kinds == {"b"}:
            return self.make(ast.Constant, first, value="".join([one[0] for one in parts]).encode("latin-1", "replace"), kind=None)
        if not kinds & {"f", "t"}:
            return self.make(ast.Constant, first, value="".join([one[0] for one in parts]), kind="u" if begin == "u" else None)
        return self.make(_TEMPLATE if "t" in kinds else ast.JoinedStr, first, values=self.joined(parts))

    def joined(self, parts: List[Any]) -> List[Any]:
        """Texts that follow each other are one, and an empty one is none"""
        out: List[Any] = []
        texts: List[Any] = []
        for one in parts + [None]:
            if type(one) is tuple:
                texts.append(one)
                continue
            said = "".join([text[0] for text in texts])
            if said:
                out.append(self.make(ast.Constant, texts[0][1], texts[-1][2], value=said, kind=texts[0][3]))
            texts = []
            if one is not None:
                out.append(one)
        return out

    def formed(self, parts: List[Any], how: str, inner: bool = False) -> List[Any]:
        out: List[Any] = []
        for one in parts:
            if type(one) is tuple:
                raw = self.text[one[0]:one[1]]
                out.append((_plain(raw if inner else raw.replace("{{", "{").replace("}}", "}"), how), *one, None))
                continue
            reader = _Reader(self.text, one.toks, self)
            value = reader.given()
            if reader.t.kind != "end":
                raise _Bad
            if one.told:
                out.append((one.told, one.start + 1, one.start + 1 + len(one.told), None))
            form = None if one.form is None else self.make(ast.JoinedStr, one.form[0][0] - 1, one.end - 1, values=self.joined(self.formed(one.form, how, True)))
            sign = one.how if one.how >= 0 or not one.told or form is not None else 114
            if "t" in how:
                out.append(self.make(_FILLED, one.start, one.end, value=value, str=one.said, conversion=sign, format_spec=form))
            else:
                out.append(self.make(ast.FormattedValue, one.start, one.end, value=value, conversion=sign, format_spec=form))
        return out

    # -- functions -------------------------------------------------------------------------------------------------------------

    def params(self, end: str, typed: bool) -> Any:
        before: List[Any] = []
        args: List[Any] = []
        only: List[Any] = []
        only_defaults: List[Any] = []
        defaults: List[Any] = []
        rest = named = None
        behind = False
        while self.t.text != end:
            if self.eat("/"):
                before, args = args, []
            elif self.eat("**"):
                named = self.param(typed)
            elif self.eat("*"):
                behind = True
                if self.t.text != ",":
                    rest = self.param(typed, True)
            else:
                one = self.param(typed)
                default = self.expr() if self.eat("=") else None
                if behind:
                    only.append(one)
                    only_defaults.append(default)
                else:
                    args.append(one)
                    defaults += [default] if default is not None else []
            if not self.eat(","):
                break
        return ast.arguments(posonlyargs=before, args=args, vararg=rest, kwonlyargs=only, kw_defaults=only_defaults, kwarg=named, defaults=defaults)

    def param(self, typed: bool, rest: bool = False) -> Any:
        first = self.t.start
        if self.t.text == "(" and self.t.kind == "op":              # def f(a, (b, c)): Python 2
            if self.toks[self.i + 1].kind == "name" and self.toks[self.i + 2].text == ")":
                first = self.toks[self.i + 1].start
            names = _put(self.atom(), _STORE)
            name = names.id if type(names) is ast.Name else ".%d" % self.i
            if type(names) is not ast.Name:
                self.apart.append((name, names))
        else:
            name = self.name()
            if name in _KEYWORDS and name not in _ONCE_NAMES:
                raise _Bad
        kind = (self.starred() if rest else self.expr()) if typed and self.eat(":") else None
        return self.make(ast.arg, first, arg=name, annotation=kind, type_comment=None)

    def type_params(self) -> List[Any]:
        """def f[T: int, *Ts, **P](...)"""
        out: List[Any] = []
        if not self.eat("["):
            return out
        while self.t.text != "]":
            first = self.t.start
            kind = _PARAM_SPEC if self.eat("**") else _TYPE_VAR_TUPLE if self.eat("*") else _TYPE_VAR
            fields: Dict[str, Any] = {"name": self.name()}
            if kind is _TYPE_VAR:
                fields["bound"] = self.expr() if self.eat(":") else None
            fields["default_value"] = (self.starred() if kind is _TYPE_VAR_TUPLE else self.expr()) if self.eat("=") else None
            out.append(self.make(kind, first, **{k: v for k, v in fields.items() if k in kind._fields}))
            if not self.eat(","):
                break
        self.need("]")
        return out

    # -- statements ------------------------------------------------------------------------------------------------------------

    def statements(self) -> List[Any]:
        body: List[Any] = []
        while self.t.kind not in ("out", "end"):
            body += self.statement()
        return body

    def statement(self) -> List[Any]:
        begin = self.i
        if begin not in self.broken:
            try:
                return self.statement_()
            except _Bad:
                self.broken[begin] = self.lost = True
        self.i = begin
        while self.t.kind not in ("nl", "end"):                     # what cannot be read is left out, but what stands below it is read
            self.i += 1
        if self.t.kind == "nl":
            self.i += 1
        if self.t.kind != "in":
            return []
        self.i += 1
        body = self.statements()
        self.i += self.t.kind == "out"
        return body

    def statement_(self) -> List[Any]:
        tok = self.t
        if tok.kind == "in":                                        # (further to the right for no reason)
            raise _Bad
        if tok.kind == "nl":
            self.take()
            return []
        first = tok.start
        if tok.kind == "op" and tok.text == "@":
            marks, begins = [], []
            while self.t.text == "@" and self.t.kind == "op":
                begins.append(self.i)
                self.take()
                marks.append(self.named())
                if self.t.kind != "nl":
                    raise _Bad
                self.take()
            if not (self.is_word("def") or self.is_word("class") or self.is_word("async")):
                self.broken.update(dict.fromkeys(begins, True))     # (none of them belongs to anything)
            return [self.defined(self.t.start, marks)]
        if tok.kind == "name":
            text = tok.text
            if text in ("def", "class") or text == "async" and self.is_word("def", 1):
                return [self.defined(first, [])]
            if text == "async" and (self.is_word("for", 1) or self.is_word("with", 1)):
                self.take()
                return [self.for_(first, ast.AsyncFor) if self.is_word("for") else self.with_(first, ast.AsyncWith)]
            if text in ("if", "while", "for", "with", "try"):
                return [self.if_(first) if text == "if" else self.while_(first) if text == "while" else self.try_(first) if text == "try"
                        else self.for_(first, ast.For) if text == "for" else self.with_(first, ast.With)]
            if text == "match" and self.is_match():
                return [self.match(first)]
        return self.line()

    def line(self) -> List[Any]:
        """a; b; c"""
        body = [self.simple()]
        while self.eat(";"):
            if self.t.kind == "nl":
                break
            body.append(self.simple())
        if self.t.kind == "nl":
            self.take()
        elif self.t.kind != "end":
            raise _Bad
        return body

    def block(self) -> List[Any]:
        self.need(":")
        if self.t.kind != "nl":
            return self.line()
        self.take()
        if self.t.kind != "in":
            raise _Bad
        self.take()
        body = self.statements()
        if self.t.kind == "out":
            self.take()
        return body or [self.make(ast.Pass, self.done)]

    def simple(self) -> Any:
        tok = self.t
        first, text = tok.start, tok.text
        does = getattr(self, "word_" + text, None) if tok.kind == "name" and text in _SIMPLE else None
        if does is not None:
            got = does(first)
            if got is not None:
                return got
        value = self.given()
        sign = self.t.text if self.t.kind == "op" else ""
        if sign == "=":
            targets = [value]
            while self.eat("="):
                targets.append(self.given())
            value = targets.pop()
            return self.make(ast.Assign, first, targets=[_put(one, _STORE) for one in targets], value=value, type_comment=None)
        if sign[-1:] == "=" and sign[:-1] in _SIGNS:
            self.take()
            target = _put(value, _STORE)
            if type(target) in (ast.Tuple, ast.List, ast.Starred):
                raise _Bad
            value = self.given()
            return self.make(ast.AugAssign, first, target=target, op=_SIGNS[sign[:-1]](), value=value)
        if sign == ":" and type(value) in (ast.Name, ast.Attribute, ast.Subscript):
            plain = type(value) is ast.Name and tok.kind == "name"
            self.take()
            target, kind = _put(value, _STORE), self.expr()
            value = self.given() if self.eat("=") else None
            return self.make(ast.AnnAssign, first, target=target, annotation=kind, value=value, simple=int(plain))
        return self.make(ast.Expr, first, value=value)

    def word_pass(self, first: int) -> Any:
        self.take()
        return self.make({"pass": ast.Pass, "break": ast.Break, "continue": ast.Continue}[self.text[first:self.done]], first)

    word_break = word_continue = word_pass

    def word_return(self, first: int) -> Any:
        self.take()
        value = self.listed() if self.begins() else None
        return self.make(ast.Return, first, value=value)

    def word_raise(self, first: int) -> Any:
        self.take()
        what = self.expr() if self.begins() else None
        cause = self.expr() if what is not None and self.eat("from") else None
        given = []
        while what is not None and self.eat(","):                   # raise E, "text", trace: Python 2
            given.append(self.expr())
        if given:                                                   # (E, (a, b) is E(a, b), and E, None is E())
            args = given[0].elts if isinstance(given[0], ast.Tuple) else [] if isinstance(given[0], ast.Constant) and given[0].value is None else given[:1]
            what = self.make(ast.Call, first, func=what, args=args, keywords=[])
        return self.make(ast.Raise, first, exc=what, cause=cause)

    def word_global(self, first: int) -> Any:
        kind = ast.Global if self.t.text == "global" else ast.Nonlocal
        if kind is ast.Nonlocal and not self.is_plain(1):           # (a name once)
            return None
        self.take()
        names = [self.name()]
        while self.eat(","):
            names.append(self.name())
        return self.make(kind, first, names=names)

    word_nonlocal = word_global

    def word_del(self, first: int) -> Any:
        self.take()
        targets = [_put(self.test(5), _DEL)]
        while self.eat(",") and self.begins():
            targets.append(_put(self.test(5), _DEL))
        return self.make(ast.Delete, first, targets=targets)

    def word_assert(self, first: int) -> Any:
        self.take()
        test = self.expr()
        said = self.expr() if self.eat(",") else None
        return self.make(ast.Assert, first, test=test, msg=said)

    def dotted(self) -> str:
        name = self.name()
        while self.eat("."):
            name += "." + self.name()
        return name

    def alias(self, dotted: bool) -> Any:
        first = self.t.start
        name = self.dotted() if dotted else self.name()
        other = self.name() if self.eat("as") else None
        return self.make(ast.alias, first, name=name, asname=other)

    def word_import(self, first: int) -> Any:
        self.take()
        names = [self.alias(True)]
        while self.eat(","):
            names.append(self.alias(True))
        return self.make(ast.Import, first, names=names)

    def word_from(self, first: int) -> Any:
        self.take()
        level = 0
        while self.t.text in (".", "...") and self.t.kind == "op":
            level += len(self.take().text)
        module = self.dotted() if not self.is_word("import") else None
        self.need("import")
        if self.t.text == "*":
            self.take()
            names = [self.make(ast.alias, self.done - 1, name="*", asname=None)]
        else:
            inside = self.eat("(")
            names = [self.alias(False)]
            while self.eat(",") and self.t.text != ")":
                names.append(self.alias(False))
            if inside:
                self.need(")")
        return self.make(ast.ImportFrom, first, module=module, names=names, level=level)

    def word_type(self, first: int) -> Any:
        """type X[T] = ..."""
        if self.toks[self.i + 1].kind != "name" or self.toks[self.i + 1].text in _KEYWORDS or self.toks[self.i + 2].text not in ("=", "["):
            return None
        self.take()
        name = self.make(ast.Name, self.t.start, self.t.end, id=self.name(), ctx=_STORE)
        params = self.type_params()
        self.need("=")
        value = self.expr()
        return self.make(_TYPE_ALIAS, first, name=name, type_params=params, value=value)

    def word_print(self, first: int) -> Any:
        """print "x", y   and   print >>f, "x": Python 2"""
        behind = self.toks[self.i + 1]
        into = behind.kind == "op" and behind.text == ">>"
        if not into and not (self.begins(1) and (behind.kind != "op" or behind.text not in ("(", "*", "..."))):
            return None
        self.take()
        func = self.make(ast.Name, first, id="print", ctx=_LOAD)
        keywords = []
        if into:
            self.take()
            value = self.expr()
            keywords.append(self.make(ast.keyword, first, arg="file", value=value))
            self.eat(",")
        args = []
        while self.begins():
            args.append(self.expr())
            if not self.eat(","):
                break
        return self.make(ast.Expr, first, value=self.make(ast.Call, first, func=func, args=args, keywords=keywords))

    def word_exec(self, first: int) -> Any:
        """exec code in names, others: Python 2"""
        behind = self.toks[self.i + 1]
        if not self.begins(1) or behind.kind == "op" and behind.text in ("*", "..."):
            return None
        if behind.kind == "op" and behind.text == "(":              # exec (a) is a call, exec (a) + b, exec (a)[0] and exec (a) in c are not
            begin, done, alone = self.i, self.done, True
            self.take()
            try:
                self.atom()
                alone = self.t.kind != "op" and not self.is_word("in") or self.t.text in (";", ",", "=", ":")
            except _Bad:                                            # exec(a, closure=b)
                pass
            self.i, self.done = begin, done
            if alone:
                return None
        self.take()
        func = self.make(ast.Name, first, id="exec", ctx=_LOAD)
        args = [self.test(5)]
        if self.eat("in"):
            args.append(self.expr())
            if self.eat(","):
                args.append(self.expr())
        return self.make(ast.Expr, first, value=self.make(ast.Call, first, func=func, args=args, keywords=[]))

    # -- statements with a block -------------------------------------------------------------------------------------------------

    def if_(self, first: int) -> Any:
        self.take()
        ways = [(first, self.named(), self.block())]
        while self.is_word("elif"):
            begin = self.take().start
            ways.append((begin, self.named(), self.block()))
        other = self.otherwise()
        for begin, test, body in reversed(ways):
            other = [self.make(ast.If, begin, test=test, body=body, orelse=other)]
        return other[0]

    def otherwise(self) -> List[Any]:
        return self.block() if self.eat("else") else []

    def while_(self, first: int) -> Any:
        self.take()
        test, body = self.named(), self.block()
        other = self.otherwise()
        return self.make(ast.While, first, test=test, body=body, orelse=other)

    def for_(self, first: int, kind: Any) -> Any:
        self.take()
        target = _put(self.listed(self.target), _STORE)
        self.need("in")
        row = self.listed()
        body = self.block()
        other = self.otherwise()
        return self.make(kind, first, target=target, iter=row, body=body, orelse=other, type_comment=None)

    def with_item(self) -> Any:
        what = self.expr()
        name = _put(self.test(5), _STORE) if self.eat("as") else None
        return ast.withitem(context_expr=what, optional_vars=name)

    def with_(self, first: int, kind: Any) -> Any:
        self.take()
        items: List[Any] = []
        begin, done = self.i, self.done
        if self.eat("("):                                           # with (a as b, c as d):
            try:
                while self.t.text != ")":
                    items.append(self.with_item())
                    if not self.eat(","):
                        break
                self.need(")")
                if self.t.text != ":" or not items:
                    raise _Bad
            except _Bad:
                self.i, self.done, items = begin, done, []
        if not items:
            items.append(self.with_item())
            while self.eat(","):
                items.append(self.with_item())
        body = self.block()
        return self.make(kind, first, items=items, body=body, type_comment=None)

    def try_(self, first: int) -> Any:
        self.take()
        body, handlers, groups = self.block(), [], False
        while self.is_word("except"):
            begin = self.take().start
            groups = self.eat("*") or groups
            kind = name = None
            if self.t.text != ":":
                at = self.t.start
                kinds = [self.expr()]
                while self.eat(",") and self.begins():
                    kinds.append(self.expr())
                kind = kinds[0]
                if len(kinds) == 2 and (type(kinds[1]) is ast.Tuple or type(kinds[1]) is ast.Name and not kinds[1].id[:1].isupper()):
                    name = getattr(kinds[1], "id", None)            # except E, e: Python 2
                elif len(kinds) > 1:                                # except E, F: Python 3.14
                    kind = self.make(ast.Tuple, at, elts=kinds, ctx=_LOAD)
                if self.eat("as"):
                    name = self.name()
            inner = self.block()
            handlers.append(self.make(ast.ExceptHandler, begin, type=kind, name=name, body=inner))
        other = self.otherwise()
        last = self.block() if self.eat("finally") else []
        if not handlers and not last:
            raise _Bad
        return self.make(_TRY_STAR if groups else ast.Try, first, body=body, handlers=handlers, orelse=other, finalbody=last)

    def defined(self, first: int, marks: List[Any]) -> Any:
        later = self.eat("async")
        how = self.take().text
        if how not in ("def", "class") or later and how == "class":
            raise _Bad
        name, types = self.name(), self.type_params()
        if how == "class":
            args, keywords = self.arguments() if self.t.text == "(" else ([], [])
            body = self.block()
            return self.typed(self.make(ast.ClassDef, first, name=name, bases=args, keywords=keywords, body=body, decorator_list=marks), types)
        self.need("(")
        before, self.apart = self.apart, []
        params = self.params(")", True)
        self.need(")")
        apart, self.apart = self.apart, before
        gives = self.expr() if self.eat("->") else None
        around, self.later = self.later, later
        try:
            body = self.block()
        finally:
            self.later = around
        for one, names in reversed(apart):
            body.insert(0, self.make(ast.Assign, first, targets=[names], value=self.make(ast.Name, first, id=one, ctx=_LOAD), type_comment=None))
        return self.typed(self.make(ast.AsyncFunctionDef if later else ast.FunctionDef, first, name=name, args=params, body=body, decorator_list=marks,
                                    returns=gives, type_comment=None), types)

    @staticmethod
    def typed(node: Any, types: List[Any]) -> Any:
        node.type_params = types
        return node

    # -- match -------------------------------------------------------------------------------------------------------------------

    def is_match(self) -> bool:
        """match x:  with  case  below it"""
        at = self.i + 1
        while self.toks[at].kind not in ("nl", "end"):
            at += 1
        return self.toks[at - 1].text == ":" and at > self.i + 2 and [one.kind for one in self.toks[at:at + 3]] == ["nl", "in", "name"] and self.toks[at + 2].text == "case"

    def match(self, first: int) -> Any:
        self.take()
        subject = self.listed()
        self.need(":")
        self.take()
        self.take()
        cases = []
        while self.t.kind not in ("out", "end"):
            self.need("case")
            pattern = self.patterns()
            guard = self.named() if self.eat("if") else None
            body = self.block()
            cases.append(_CASE(pattern=pattern, guard=guard, body=body))
        if self.t.kind == "out":
            self.take()
        return self.make(_MATCH, first, subject=subject, cases=cases)

    def patterns(self) -> Any:
        first = self.t.start
        got = self.pattern()
        if self.t.text != ",":
            if type(got) is _MATCH_REST:
                raise _Bad
            return got
        items = [got]
        while self.eat(","):
            if self.t.text == ":" or self.is_word("if"):
                break
            items.append(self.pattern())
        return self.make(_MATCH_ROW, first, patterns=items)

    def pattern(self) -> Any:
        """a | b as c"""
        first = self.t.start
        if self.eat("*"):
            name = self.name()
            return self.make(_MATCH_REST, first, name=None if name == "_" else name)
        ways = [self.one_pattern()]
        while self.eat("|"):
            ways.append(self.one_pattern())
        got = ways[0] if len(ways) == 1 else self.make(_MATCH_OR, first, patterns=ways)
        if self.eat("as"):
            name = self.name()
            got = self.make(_MATCH_AS, first, pattern=got, name=name)
        return got

    def one_pattern(self) -> Any:
        tok = self.t
        first, text = tok.start, tok.text
        if tok.kind in ("num", "str", "form") or tok.kind == "op" and text == "-":
            value = self.test(9)
            return self.make(_MATCH_VALUE, first, value=value)
        if tok.kind == "name":
            if text in _VALUES:
                self.take()
                return self.make(_MATCH_ONE, first, value=_VALUES[text])
            if text in _KEYWORDS:
                raise _Bad
            got = self.make(ast.Name, first, tok.end, id=self.name(), ctx=_LOAD)
            while self.eat("."):
                name = self.name()
                got = self.make(ast.Attribute, first, value=got, attr=name, ctx=_LOAD)
            if self.t.text != "(" or self.t.kind != "op":
                if type(got) is ast.Name:
                    return self.make(_MATCH_AS, first, pattern=None, name=None if got.id == "_" else got.id)
                return self.make(_MATCH_VALUE, first, value=got)
            self.take()
            items, names, inner = [], [], []
            while self.t.text != ")":
                if self.t.kind == "name" and self.toks[self.i + 1].text == "=":
                    names.append(self.name())
                    self.take()
                    inner.append(self.pattern())
                else:
                    items.append(self.pattern())
                if not self.eat(","):
                    break
            self.need(")")
            return self.make(_MATCH_CLASS, first, cls=got, patterns=items, kwd_attrs=names, kwd_patterns=inner)
        if tok.kind == "op" and text in ("(", "["):
            self.take()
            end, items, comma = {"(": ")", "[": "]"}[text], [], False
            while self.t.text != end:
                items.append(self.pattern())
                comma = self.eat(",")
                if not comma:
                    break
            self.need(end)
            if text == "(" and len(items) == 1 and not comma and type(items[0]) is not _MATCH_REST:
                return items[0]
            return self.make(_MATCH_ROW, first, patterns=items)
        if tok.kind == "op" and text == "{":
            self.take()
            keys, items, rest = [], [], None
            while self.t.text != "}":
                if self.eat("**"):
                    rest = self.name()
                else:
                    keys.append(self.test(9))
                    self.need(":")
                    items.append(self.pattern())
                if not self.eat(","):
                    break
            self.need("}")
            return self.make(_MATCH_TABLE, first, keys=keys, patterns=items, rest=rest)
        raise _Bad


_SIMPLE: FrozenSet[str] = frozenset(name[5:] for name in dir(_Reader) if name.startswith("word_"))


def _all_names(node: Any) -> List[str]:
    return [node.id] if type(node) is ast.Name else [name for one in node.elts for name in _all_names(one)] if type(node) in (ast.Tuple, ast.List) else []


def parse(text: str) -> Tuple[Any, bool]:
    """The tree of a Python file, as ast.parse gives it, and whether all of it could be read"""
    ends: FrozenSet[int] = frozenset()
    for _ in range(MOST_TRIES):
        lexer = _Lexer(text, ends)
        toks = lexer.words()
        if not lexer.open:
            break
        ends |= {lexer.open[0][1]}
    reader = _Reader(text, toks)
    body: List[Any] = []
    while reader.t.kind != "end":
        body += reader.statements()
        if reader.t.kind == "out":                                  # (one step to the left too many)
            reader.i += 1
    return ast.Module(body=body, type_ignores=[]), not (lexer.lost or reader.lost)
