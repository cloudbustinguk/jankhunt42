"""What sed and grep make of a text, for the reader of shell scripts (jh_filters): with own functions, on a text that is known. Nothing
is run, no file is read or written, and a script that asks for that (w, r, e) is not followed. The patterns are read by a small part of
Python's re: only what means the same to both, and nothing that could take it long. What is not known here is a ValueError."""
from __future__ import annotations

import re
from typing import TYPE_CHECKING, Any, Callable, Dict, FrozenSet, List, Match, Optional, Pattern, Sequence, Set, Tuple

# Whose programs for texts are asked: "", as Debian and Ubuntu had them for long (those of GNU, and mawk); "red", as Red Hat and Amazon have them (older ones of
# GNU, whose cut knows letters, and the awk of GNU); "box", those of busybox; "rust", those written in Rust, as the newest Ubuntu has them
MACHINE = [""]
ASKED: Set[str] = set()             # which of the others something was asked of apart, since somebody emptied it


def of(*whose: str) -> bool:
    """Are the programs that are asked those of one of these machines?"""
    ASKED.update(whose)
    return MACHINE[0] in whose


class Refuses(ValueError):
    """The program takes none of that, whatever it is given: it prints nothing, and ends with this number"""

    def __init__(self, status: int = 1) -> None:
        super().__init__(status)
        self.status = status


class _OfAShell:
    """`re`, for the text of a script: a letter, a digit and a blank are what they are to a shell - those of ASCII, and no others. (To Python the
    digits of every script are digits, and the letters of every script can stand in a name)"""

    def __init__(self, its: Any) -> None:
        self.its = its

    def __getattr__(self, name: str) -> Any:
        return getattr(self.its, name)

    def so(self, pattern: Any, flags: int) -> int:
        return flags | self.its.A if isinstance(pattern, str) else flags

    def compile(self, pattern: Any, flags: int = 0) -> Any:
        return self.its.compile(pattern, self.so(pattern, flags))

    def match(self, pattern: Any, string: Any, flags: int = 0) -> Any:
        return self.its.match(pattern, string, self.so(pattern, flags))

    def search(self, pattern: Any, string: Any, flags: int = 0) -> Any:
        return self.its.search(pattern, string, self.so(pattern, flags))

    def fullmatch(self, pattern: Any, string: Any, flags: int = 0) -> Any:
        return self.its.fullmatch(pattern, string, self.so(pattern, flags))

    def findall(self, pattern: Any, string: Any, flags: int = 0) -> Any:
        return self.its.findall(pattern, string, self.so(pattern, flags))

    def finditer(self, pattern: Any, string: Any, flags: int = 0) -> Any:
        return self.its.finditer(pattern, string, self.so(pattern, flags))

    def split(self, pattern: Any, string: Any, maxsplit: int = 0, flags: int = 0) -> Any:
        return self.its.split(pattern, string, maxsplit=maxsplit, flags=self.so(pattern, flags))

    def sub(self, pattern: Any, repl: Any, string: Any, count: int = 0, flags: int = 0) -> Any:
        return self.its.sub(pattern, repl, string, count=count, flags=self.so(pattern, flags))

    def subn(self, pattern: Any, repl: Any, string: Any, count: int = 0, flags: int = 0) -> Any:
        return self.its.subn(pattern, repl, string, count=count, flags=self.so(pattern, flags))


of_a_shell = _OfAShell(re)
if not TYPE_CHECKING:
    re = of_a_shell

C_BLANKS = " \t\n\v\f\r"                                           # what a blank is to a program in C, and no sign more
_PLAIN_NUMBER_RE = re.compile(r"[-+]?[0-9]+\Z")


def plain_digits(text: str) -> bool:
    """Is it written with the digits 0 to 9 and nothing else? (isdigit() says yes to the digits of every script, and to some that int() does not read)"""
    return text.isascii() and str.isdigit(text)


def plain_number(text: str) -> int:
    """The whole number that is written so. ValueError where it is none to a program: int() reads blanks around it, a _ between two digits and the digits
    of every script"""
    if _PLAIN_NUMBER_RE.match(text) is None:
        raise ValueError(text[:40])
    return int(text)


KINDS = {"upper": "ABCDEFGHIJKLMNOPQRSTUVWXYZ", "lower": "abcdefghijklmnopqrstuvwxyz", "digit": "0123456789", "space": "\t\n\v\f\r ", "blank": "\t ",
         "alpha": "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz", "alnum": "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
         "punct": "!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~", "xdigit": "0123456789ABCDEFabcdef"}
MOST_COST = 30_000_000              # what the patterns of one program can cost
MOST_STEPS = 60_000                 # commands of a sed script that are gone through
MOST_LINES = 4000
GREPS = ("grep", "egrep", "fgrep")
NOBODY_KNOWS = "\0"                 # stands for any text (HOLE in jh_filters)
COST = [0]                          # what all of them have cost by now: the reader counts it to its own steps
_SET_RE = re.compile(r"\[(\^?)(\]?(?:\[:\w+:\]|[^\]\n])*)\]")                                      # (in sed, a ! there is a sign like others)
_NO_SET_RE = re.compile(r"\[\^?:(?:[^\]\n:-]+:+)+\]")               # [:alpha:], where [[:alpha:]] is meant
_COUNT_RE = re.compile(r"(\d{0,3})(,?)(\d{0,3})(\\?)\}")
_ESCAPES = {"n": "\n", "t": "\t", "r": "\r", "f": "\f", "v": "\v", "a": "\a"}
_KIND_RE = re.compile(r"\[:(\w+):\]")
_CODE_RE = re.compile(r"x([0-9a-fA-F]{2})|o([0-3][0-7]{2})|d([0-9]{3})")
_NEW_RE = re.compile(r"\\(x[0-9a-fA-F]{2}|o[0-3][0-7]{2}|d[0-9]{3}|[0-9LUEluntrfva\n]|[^\w\s])|(&)|([^\\&]+)", re.S)


def is_in(said: str, c: str) -> bool:
    """Is the letter one of a class, as it stands between the brackets: a-z[:digit:]_"""
    i = 0
    while i < len(said):
        kind = _KIND_RE.match(said, i)
        if kind:
            if c in KINDS.get(kind.group(1), ""):
                return True
            i = kind.end()
        elif said[i + 1:i + 2] == "-" and i + 2 < len(said):
            if said[i] <= c <= said[i + 2]:
                return True
            i += 3
        elif said[i] == c:
            return True
        else:
            i += 1
    return False


def _of_code(m: Match[str]) -> str:
    n = int(m.group(1), 16) if m.group(1) else int(m.group(2), 8) if m.group(2) else int(m.group(3))
    if not 0 < n < 128:
        raise ValueError
    return chr(n)


class _Piece:
    """A part of a pattern: signs of which one stands there (`signs`), a ( or a ) or a |, or something of no length: ^ $ \\b"""

    def __init__(self, kind: str, said: str, signs: FrozenSet[str] = frozenset()) -> None:
        self.kind, self.said, self.signs = kind, said, signs        # "one", "(", ")", "|", "at"
        self.low, self.high = 1, 1                                  # how often; -1: there is no end to it

    def is_fixed(self) -> bool:
        return self.low == self.high


_EVERY = frozenset(map(chr, range(1, 256)))
_OF_SIGN = {c: frozenset(x for x in _EVERY if re.match("\\" + c, x, re.A)) for c in "wWsS"}


def _pieces(old: str, wide: bool, of_sed: bool = True) -> List[_Piece]:
    """What a pattern of sed is made of. `wide`: that of sed -E. Not `of_sed`: that of grep or expr, where \\n and \\x61 are an n and x61"""
    out: List[_Piece] = []
    i = 0
    can: Optional[_Piece] = None                                    # what a * can stand behind
    opens: List[int] = []                                           # the ( that have no ) yet
    fronts = [True]                                                 # and whether nothing stands before them: a ^ in the middle is a thing of its own
    while i < len(old):
        c, x = old[i], old[i + 1:i + 2]
        i += 1
        sign = c if wide and c in "(){}+?|" else ""
        if c == "\\":
            i += 1
            sign = x if x and not wide and x in "(){}+?|" else ""
            if not sign:
                code = _CODE_RE.match(old, i - 1) if of_sed else None
                if x and x in "<>b":
                    out.append(_Piece("at", {"<": r"\b(?=\w)", ">": r"\b(?<=\w)", "b": r"\b"}[x]))
                    can = None
                    continue
                if not x or not code and x.isalnum() and (x not in "wWsSntrfv" if of_sed else x in "123456789B") or x in "`'":
                    raise ValueError                                # \1
                can = _Piece("one", "\\" + x, _OF_SIGN[x]) if x in _OF_SIGN else _one(_of_code(code) if code else _ESCAPES.get(x, x) if of_sed else x)
                i = code.end() if code else i
                out.append(can)
                continue
        begins = not out or out[-1].kind in "(|"
        if sign == "(":
            fronts.append(fronts[-1] and begins)
            opens.append(len(out))
            out.append(_Piece("(", "("))
            can = None
        elif sign == ")":
            if not opens:
                raise ValueError
            fronts.pop()
            opens.pop()
            can = _Piece(")", ")")
            out.append(can)
        elif c == "*" and can is None and not wide and (begins or out[-1].said == "^"):
            can = _one("*")
            out.append(can)
        elif c == "*" or sign and sign in "+?{":
            if can is None:
                raise ValueError
            can.low, can.high = (1 if sign == "+" else 0), 1 if sign == "?" else -1
            if sign == "{":
                m = _COUNT_RE.match(old, i)
                if m is None or bool(m.group(4)) == wide or not (m.group(1) or m.group(3)):
                    raise ValueError
                can.low = int(m.group(1) or 0)
                can.high = int(m.group(3)) if m.group(3) else -1 if m.group(2) else can.low
                if -1 < can.high < can.low:
                    raise ValueError
                i = m.end()
            can = None
        elif sign == "|":
            out.append(_Piece("|", "|"))
            can = None
        elif sign:
            raise ValueError
        elif c == "[":
            if _NO_SET_RE.match(old, i - 1) is not None and not of("box"):
                raise Refuses(4 if of_sed else 2)
            m = _SET_RE.match(old, i - 1)
            if m is None or "[." in m.group(2) or "[=" in m.group(2) or of_sed and re.search(r"\\[\]xod]", m.group(2)) or \
                    any(one not in KINDS for one in _KIND_RE.findall(m.group(2))):
                raise ValueError
            said = m.group(2).replace("\\n", "\n").replace("\\t", "\t") if of_sed else m.group(2)
            some = frozenset(ch for ch in _EVERY if is_in(said, ch))
            can = _Piece("one", "[%s%s]" % (m.group(1), re.escape("".join(sorted(some)))) if some else "(?!)", _EVERY - some if m.group(1) else some)
            out.append(can)
            i = m.end()
        elif c == "^" and begins or c == "$" and (i == len(old) or old[i:i + 2] in ("\\)", "\\|") and not wide or wide and old[i] in ")|"):
            if c == "^" and not fronts[-1] or c == "$" and re.match(r"\)*(?:\Z|\|)" if wide else r"(?:\\\))*(?:\Z|\\\|)", old[i:]) is None:
                raise ValueError
            out.append(_Piece("at", "^" if c == "^" else r"\Z"))
            can = None
        elif wide and c in "^$":
            raise ValueError
        else:
            can = _Piece("one", ".", _EVERY) if c == "." else _one(c)
            out.append(can)
    if opens:
        raise ValueError
    return out


def _one(c: str) -> _Piece:
    return _Piece("one", re.escape(c), frozenset(c))


def _rows(pieces: List[_Piece]) -> List[List[_Piece]]:
    """What stands between the | of a pattern, or of what is in one ( )"""
    rows: List[List[_Piece]] = [[]]
    deep = 0
    for one in pieces:
        deep += (one.kind == "(") - (one.kind == ")")
        if one.kind == "|" and not deep:
            rows.append([])
        else:
            rows[-1].append(one)
    return rows


def _is_plain(rows: List[List[_Piece]]) -> bool:
    """a|b: sed takes the longest, Python the first. The same it is where only one of them can be there, and where all are as long as each other"""
    if any(one.kind != "one" or one.low != 1 or one.high != 1 for row in rows for one in row):
        return False
    return all(len(a) == len(b) or any(not x.signs & y.signs for x, y in zip(a, b)) for i, a in enumerate(rows) for b in rows[:i])


class Find:
    """A pattern of sed or grep. `asks`: only whether there is a piece like that counts, and not which one is taken"""

    def __init__(self, old: str, wide: bool, asks: bool, flags: str = "", of_sed: bool = True) -> None:
        if not old:
            raise ValueError                                        # (the one that was used last)
        pieces = _pieces(old, wide, of_sed)
        if "i" in flags.lower():
            for one in pieces:
                one.signs = frozenset(c for sign in one.signs for c in (sign, sign.lower(), sign.upper()))
        rows = _rows(pieces)
        if len(rows) > 1 and not asks and not _is_plain(rows):
            if any(one.kind in "()" or one.kind == "one" and (one.low != 1 or one.high != 1) for one in pieces):
                raise ValueError
            rows.sort(key=lambda row: -sum(one.kind == "one" for one in row))                      # (the longest first)
            pieces = [one for i, row in enumerate(rows) for one in [_Piece("|", "|")] * bool(i) + row]
        loose = sum(not one.is_fixed() for one in pieces)
        at: List[int] = []
        for i, one in enumerate(pieces):
            if one.kind == "(":
                at.append(i)
            elif one.kind == ")":
                inner = pieces[at.pop() + 1:i]
                some = _rows(inner)
                if len(some) > 1 and not asks and not _is_plain(some):
                    raise ValueError
                if (one.low, one.high) != (1, 1) and (len(some) > 1 and not _is_plain(some) or any(not x.is_fixed() for x in inner) or
                                                     not asks and (loose > 1 or len({len(row) for row in some}) > 1)):
                    raise ValueError                                # (ab)*: only when that is all that can be longer or shorter
        self.old, self.pieces, self.rows = old, pieces, rows
        self.words = any(one.kind == "at" and one.said[:2] == r"\b" or one.kind == "one" and len(one.signs) != 1 for one in pieces) or "i" in flags.lower()
        self.many = loose
        self.find: Pattern[str] = re.compile(self.said(pieces), re.S | re.A | (re.I if "i" in flags.lower() else 0))
        self.steps = self.runs()

    @staticmethod
    def said(pieces: List[_Piece]) -> str:
        return "".join(one.said + ("" if one.low == one.high == 1 else "*" if (one.low, one.high) == (0, -1) else "+" if (one.low, one.high) == (1, -1) else
                                   "{%d,%s}" % (one.low, one.high if one.high >= 0 else "")) for one in pieces)

    def runs(self) -> List[List[Tuple[Optional[Pattern[str]], bool]]]:
        """For what it costs. For each a|b: what stands between two parts that can be longer or shorter, and whether the part before it ends of itself where that
        begins, as the [0-9]* of [0-9]*\\. does"""
        out = []
        for row in self.rows:
            parts: List[Tuple[Optional[Pattern[str]], bool]] = []
            some: List[_Piece] = []
            before: Optional[_Piece] = None
            for one in [*(x for x in row if x.kind != "("), None]:
                if one is not None and one.is_fixed() and one.kind == "one" and one.high <= 8:
                    some.append(one)
                    continue
                if one is not None and one.kind != "one" and one.is_fixed() and one.kind != "at":                  # a ) or a |
                    if one.kind == "|":
                        some = []                                   # (either of them: nothing is known of it)
                    continue
                if one is not None and one.kind == "at" and one.said != r"\Z":
                    continue
                ends = before is not None and (one is None and not some or bool(some) and before.kind == "one" and not before.signs & some[0].signs or
                                               one is not None and one.kind == "at" and not some)
                parts.append((re.compile("(?=%s)" % self.said(some), re.S | re.A) if some else None, ends))
                if one is None or one.kind == "at":
                    break
                some, before = [], one
            out.append(parts)
        return out

    def costs(self, text: str) -> None:
        """What it can cost at most to look for it in this text; ValueError when that is too much"""
        n = len(text) + 1
        cost = n * len(self.pieces)
        for row, parts in zip(self.rows, self.steps):
            if len(parts) < 2:
                continue
            ways = 1 if row and row[0].said == "^" else n
            for i, (find, ends) in enumerate(parts):
                if ends or not i and ways == 1:
                    pass
                elif find is not None:
                    ways = min(ways, n) * 1 if not i else ways
                    count = sum(1 for _ in find.finditer(text))
                    ways = count if not i else ways * count
                elif i:
                    ways *= n
                cost += ways * n
                if cost > MOST_COST:
                    break
        COST[0] += cost
        if cost > MOST_COST or self.words and not text.isascii():   # (what a letter is there, the machine's language says)
            raise ValueError

    def asks(self, text: str) -> bool:
        self.costs(text)
        return self.find.search(text) is not None


def _new(new: str) -> Callable[[Match[str]], str]:
    """What sed puts in the place of a piece: \\2\\1, &, \\L&"""
    parts: List[Tuple[str, str]] = []                               # "case": \\L \\U \\E \\l \\u; "piece": its number; "text": what it says
    at = 0
    while at < len(new):
        m = _NEW_RE.match(new, at)
        if m is None:
            raise ValueError
        at, sign = m.end(), m.group(1) or ""
        code = _CODE_RE.match(sign) if len(sign) > 1 else None
        if code is not None:
            parts.append(("text", _of_code(code)))
        elif m.group(2):
            parts.append(("piece", "0"))
        elif not sign:
            parts.append(("text", m.group(3)))
        elif sign in "LUElu":
            parts.append(("case", sign))
        else:
            parts.append(("piece", sign) if plain_digits(sign) else ("text", _ESCAPES.get(sign, sign)))

    def put(m: Match[str]) -> str:
        out: List[str] = []
        case = once = ""
        for kind, what in parts:
            if kind == "case":
                case, once = (case, what) if what in "lu" else (what, "")
                continue
            said = (m.group(int(what)) or "") if kind == "piece" else what
            said = said.lower() if case == "L" else said.upper() if case == "U" else said
            if once and said:
                said, once = (said[0].lower() if once == "l" else said[0].upper()) + said[1:], ""
            out.append(said)
        return "".join(out)
    return put


def _put(find: Pattern[str], new: Callable[[Match[str]], str], line: str, nth: int, rest: bool) -> Tuple[str, bool]:
    out: List[str] = []
    at = n = 0
    last = -1
    for m in find.finditer(line):
        if m.start() == m.end() == last:                            # (nothing, right behind the last piece)
            continue
        last = m.end()
        n += 1
        if n < nth:
            continue
        out += [line[at:m.start()], new(m)]
        at = m.end()
        if not rest:
            break
    return "".join(out) + line[at:], bool(out)


# ---------------------------------------------------------------------------------------------------------------------------
# sed
# ---------------------------------------------------------------------------------------------------------------------------

class _Step:
    """One command of a script: for which lines, which one, and what it is told"""

    def __init__(self) -> None:
        self.first: Any = None                                      # 5, "$", (5, 2) for 5~2, or a pattern
        self.then: Any = None                                       # behind a comma: the same, or ("+", 3), ("~", 4)
        self.others = False                                         # 5!d
        self.name = ""
        self.told: Any = None
        self.open = False                                           # a,b: is it between the two?
        self.done = False
        self.end = 0


class _NoFind(Find):
    """A pattern that is not followed, for lines that nobody knows anyway"""

    def __init__(self, old: str) -> None:
        self.old, self.find = old, re.compile(r"(?!)")

    def costs(self, text: str) -> None:
        return None


class _Last(_NoFind):
    """/a/s//b/: the pattern that was used last"""


_PLAIN_ONE_OF_RE = re.compile(r"\[\^?\]?[^\]]*\]")
_ONE_OF_RE = re.compile(r"\[\^?\]?(?:\[([.:=])(?:(?!\1\])[^\n])*\1\]|\[(?![.:=])|[^\]\[\n])*\]")            # [^/], []/], [[:alpha:]/]
_LAST_RE = re.compile(r"s([^\w\s\\])\1")


_LABEL_RE, _LABEL_OF_BUSYBOX_RE = re.compile(r"[^\s;}#]*"), re.compile(r"[^\s;]*")


class _Joined(str):
    """The texts behind the -e of sed, one below the other. `seams`: where one of them ends"""
    seams: FrozenSet[int] = frozenset()


class _Script:
    """Reads a script of sed as GNU has it. `loose`: for lines that nobody knows"""

    def __init__(self, text: str, wide: bool, loose: bool = False) -> None:
        self.text, self.wide, self.i, self.loose = text, wide, 0, loose
        self.seams = text.seams if isinstance(text, _Joined) else frozenset()
        self.again = _LAST_RE.search(text) is not None              # (then it counts of each pattern which piece it takes)
        self.steps: List[_Step] = []
        self.marks: Dict[str, int] = {}
        self.quiet = False
        opens: List[int] = []
        while self.skips(" \t\n;"):
            one = _Step()
            one.first = self.place()
            if one.first is not None:
                begin = self.i + 1
                self.skips(" \t")
                if self.next(","):
                    self.skips(" \t")
                    if self.i > begin and of("box"):                # (1 , 3p: it takes no blanks there)
                        raise Refuses
                    one.then = self.place(True)
                    if one.then is None:
                        raise ValueError
            if one.first in (0, (0, 0)) and not isinstance(one.then, Find) or one.first == (0, 0):
                raise ValueError
            if one.first == 0 and of("box"):
                raise ValueError
            one.open = one.first == 0                               # 0,/a/: the first line can end it
            self.skips(" \t")
            if self.next("!"):
                one.others = True
                self.skips(" \t")
            one.name = self.take()
            if one.name == "#":
                if one.first is not None:
                    raise ValueError
                if self.text[self.i:self.i + 1] == "n" and self.i > 1 and of("box"):
                    self.quiet = True                               # (#note, wherever it stands: a -n to it)
                self.line()
                continue
            if one.name == "{":
                opens.append(len(self.steps))
            elif one.name == "}":
                if one.first is not None:
                    raise ValueError
                if not opens and not of("box"):
                    raise Refuses
                if opens:                                           # (one too many is nothing to busybox)
                    self.steps[opens.pop()].told = len(self.steps)
                self.ends()
            elif one.name == ":":
                if one.first is not None and not of("box"):
                    raise Refuses
                name = self.label()
                if not name:
                    raise ValueError if of("box") else Refuses
                if name not in self.marks or not of("box"):         # (two of one name: the last one counts, to busybox the first)
                    self.marks[name] = len(self.steps)
            else:
                self.reads(one)
            self.steps.append(one)
        lost = any(one.name in "btT" and one.told and one.told not in self.marks for one in self.steps)
        if (opens or lost) and not of("box"):                       # (busybox says so when it comes there: see _Sed.run)
            raise Refuses(1 if opens else 4)

    def skips(self, some: str) -> bool:
        while self.i < len(self.text) and self.text[self.i] in some:
            self.i += 1
        return self.i < len(self.text)

    def next(self, sign: str) -> bool:
        if self.text[self.i:self.i + 1] != sign:
            return False
        self.i += 1
        return True

    def take(self) -> str:
        self.i += 1
        if self.i > len(self.text):
            raise ValueError
        return self.text[self.i - 1]

    def line(self) -> str:
        end = self.text.find("\n", self.i)
        begin, self.i = self.i, end if end >= 0 else len(self.text)
        return self.text[begin:self.i]

    def label(self) -> str:
        """The name behind : b t T. It ends at a blank or a ;, and but for busybox at a } or a remark. Behind a blank the next command can follow at once"""
        self.skips(" \t")
        m = _LABEL_RE.match(self.text, self.i)
        if self.text[m.end():m.end() + 1] in ("}", "#") and of("box"):                             # type: ignore[union-attr]
            m = _LABEL_OF_BUSYBOX_RE.match(self.text, self.i)
        at = self.i = m.end()                                       # type: ignore[union-attr]
        self.skips(" \t")
        if self.i == at:
            self.ends()
        return m.group()                                            # type: ignore[union-attr]

    def ends(self) -> None:
        """Behind a command: a ; or a new line, a } or a remark"""
        self.skips(" \t")
        if self.i < len(self.text) and self.text[self.i] not in ";\n}#":
            raise ValueError

    def until(self, mark: str, find: bool = False) -> str:
        """What stands before the next mark: \\ takes the sign of a mark away. `find`: it is a pattern, and one in [ ] ends nothing"""
        out: List[str] = []
        while True:
            c = self.take()
            if c == mark:
                return "".join(out)
            if c == "[" and find:
                some = _ONE_OF_RE.match(self.text, self.i - 1)
                if some is None:                                    # (it has no end: no sed takes that)
                    raise ValueError
                if mark in some.group()[len(_PLAIN_ONE_OF_RE.match(some.group()).group()):] and of("box"):   # type: ignore[union-attr]
                    raise Refuses                                   # ([[:alpha:]/]: to it the brackets end at the first ], and the / ends the pattern)
                out.append(some.group())
                self.i = some.end()
                continue
            if c == "\n" and mark != "\n":
                raise Refuses                                       # (an s that has no end)
            if c == "\\":
                x = self.take()
                if self.i - 1 in self.seams and not of("box"):      # (GNU reads each -e by itself: only the text of a, c and i goes on in the next one)
                    raise Refuses
                out.append(x if x == mark and not x.isalnum() else c + x)
                if x == mark and (x.isalnum() or x in "^$.*[]&"):
                    raise ValueError                                # (is it a sign then, or not? Versions differ)
                continue
            out.append(c)

    def place(self, then: bool = False) -> Any:
        """5, $, 5~2, /a/, \\,a,"""
        m = re.compile(r"\d+").match(self.text, self.i)
        if m:
            self.i = m.end()
            step = re.compile(r"~(\d+)").match(self.text, self.i)
            if step and not then:
                if of("box"):
                    raise Refuses
                self.i = step.end()
                return int(m.group()), int(step.group(1))
            return int(m.group())
        if self.next("$"):
            return "$"
        if then and self.text[self.i:self.i + 1] in ("+", "~"):
            sign, m = self.take(), re.compile(r"\d+").match(self.text, self.i)
            if m is None or sign == "~" and of("box"):
                raise ValueError
            self.i = m.end()
            return sign, int(m.group())
        if self.next("/") or self.next("\\"):
            mark = "/" if self.text[self.i - 1] == "/" else self.take()
            begin = self.i
            old = self.until(mark, True)
            if mark in "|+?(){}<>" and "\\" + mark in self.text[begin:self.i] and of("box"):
                raise ValueError                                    # (\|a\|b|: an "or" to it, and a | to the others)
            flags = re.compile(r"[IM]*").match(self.text, self.i)
            assert flags is not None
            self.i = flags.end()
            if "M" in flags.group() or "\n" in old:
                raise ValueError
            if flags.group() and of("box"):
                raise Refuses
            return self.finder(old, True, flags.group())
        return None

    def finder(self, old: str, asks: bool, flags: str) -> Find:
        if not old and not asks and "i" not in flags.lower():
            return _Last(old)
        if (_APART_RE.search(old) is not None or re.search(r"(?<!\\)(?:\\\\)*\\[faeD]|\{,", old) is not None or not self.wide and _FIRST_RE.search(old) is not None) and of("box"):         # (\x41 and \+ in front: letters to one busybox, and to another as to GNU)
            raise ValueError
        try:
            return Find(old, self.wide, asks and not self.again, flags)
        except ValueError:
            if not self.loose or not old:
                raise
            return _NoFind(old)

    def reads(self, one: _Step) -> None:
        name = one.name
        if name == "s":
            mark = self.take()
            if mark in "\\\n":
                raise ValueError
            old, new = self.until(mark, True), self.until(mark)
            m = re.compile(r"[gpiI\d]*").match(self.text, self.i)
            assert m is not None
            flags, self.i = m.group(), m.end()
            self.skips(" \t")
            if self.text[self.i:self.i + 1] == "#":                 # (a remark behind s says nothing of a -n: see below)
                self.line()
            nth = re.findall(r"\d+", flags)
            if any(x in _GNU_ONLY for x in re.findall(r"\\(.)", new, re.S)) and of("box"):
                new = re.sub(r"\\(.)", lambda m: m.group(m.group(1) in _GNU_ONLY), new, flags=re.S)          # (\U&, \x41: plain letters to it)
            rest = "g" in flags
            if (rest or nth and int(nth[0]) > 1) and _BESIDE_WORD_RE.search(old) is not None and of("box"):  # (\b, \<: it looks at the rest as at a new line)
                raise ValueError
            if (len(nth) > 1 or nth and not int(nth[0]) or flags.count("g") > 1 or flags.count("p") > 1) and not of("box"):
                raise Refuses                                       # (s/a/b/gg)
            if (rest or nth) and (nth and old[:1] == "^" or len(nth) + rest > 1 or not int((nth or "1")[0])) and of("box"):
                one_of = re.findall(r"\d+|g", flags)[-1]            # (the last of them counts, 0 is all; and behind a ^ no other number does)
                rest, nth = one_of == "g" or not int(one_of), [one_of] * (one_of != "g" and int(one_of) > 0 and old[:1] != "^")
            if len(nth) > 1 or nth and not int(nth[0]) or "\n" in old:
                raise ValueError
            put, find = _new(new), self.finder(old, False, flags)
            if not isinstance(find, _NoFind) and max([int(x) for x in re.findall(r"(?<!\\)(?:\\\\)*\\([0-9])", new)], default=0) > find.find.groups:
                raise ValueError
            one.told = find, put, int(nth[0]) if nth else 1, rest, "p" in flags
        elif name == "y":
            mark = self.take()
            few, more = [re.sub(r"\\(.)", lambda m: {"n": "\n", "\\": "\\", "t": "\t"}.get(m.group(1), "\0"), self.until(mark), flags=re.S) for _ in "ab"]
            if len(few) != len(more) or "\0" in few + more:
                raise ValueError
            one.told = {ord(a): b for a, b in reversed(list(zip(few, more)))}
        elif name in "aic":
            if name != "c" and one.then is not None and of("box"):
                raise Refuses
            m = re.compile(r"[ \t]*(?:\\[ \t]*\n)?").match(self.text, self.i)
            assert m is not None
            self.i = m.end()
            said = self.line()
            while said[-1:] == "\\" and self.i < len(self.text):
                self.i += 1
                said = said[:-1] + "\n" + self.line()
            if "\\" in said or not said:
                raise ValueError
            one.told = said
            return
        elif name in "btT":
            one.told = self.label()
            return
        elif name in "qQ":
            if one.then is not None:
                raise ValueError
            m = re.compile(r"[ \t]*(\d*)").match(self.text, self.i)
            assert m is not None
            if (name == "Q" or m.group(1)) and of("box"):
                raise Refuses
            self.i, one.told = m.end(), int(m.group(1) or 0)
        elif name not in "dDpPnNgGhHx=z" or name == "z" and of("box"):
            raise ValueError                                        # r, w, e, l, F
        self.ends()


class _Sed:
    """Goes through the lines of a text"""

    def __init__(self, script: _Script, text: str, quiet: bool) -> None:
        self.steps, self.marks, self.quiet = script.steps, script.marks, quiet or script.quiet
        self.lines = text.split("\n")
        self.ends = self.lines[-1] == ""                            # does the last line end as a line does?
        self.lines = self.lines[:-1] if self.ends else self.lines
        self.n = 0
        self.whole = True                                           # does the text that is worked on end as a line does?
        self.out: List[str] = []
        self.short = False                                          # (the last line that was printed had no end)
        self.later: List[str] = []                                  # what a appends
        self.count = self.status = 0
        self.last: Optional[Find] = None                            # the pattern that was used last
        self.box = not self.ends and of("box")                      # (busybox: p ends the last line as others end, and so do G and x)

    def says(self, text: str, ends: bool = True) -> None:
        if self.short:
            self.out.append("\n")
        self.short = not ends
        self.out.append(text + "\n" * ends)
        self.count += 1 + (len(text) >> 6)

    def next(self) -> str:
        """The next line. Whether it ends as a line does goes with it wherever it is kept"""
        self.n += 1
        self.whole = self.ends or self.n < len(self.lines)
        return self.lines[self.n - 1]

    def flush(self) -> None:
        for one in self.later:
            self.says(one)
        self.later = []

    def put(self, told: Any, held: str) -> Tuple[str, bool]:
        """s/a/b/: the line, and whether something was put there"""
        find, new, nth, rest, _ = told
        find = self.used(find)
        find.costs(held)
        if not held.isascii() and (rest or nth > 1) and find.find.match("") is not None:
            raise ValueError                                        # (nothing stands between two bytes of a letter as well, to one of them)
        if (nth > 1 and find.find.match("") is not None or not held.isascii() and _BESIDE_WORD_RE.search(find.old) is not None) and of("box"):
            raise ValueError
        return _put(find.find, new, held, nth, rest)

    def used(self, find: Find) -> Find:
        """This pattern, or for s//b/ the one that was used last"""
        self.last = self.last if isinstance(find, _Last) else find
        if self.last is None:
            raise ValueError
        return self.last

    def is_at(self, place: Any, held: str, ends: bool = False) -> bool:
        """`ends`: it is what stands behind the comma"""
        if isinstance(place, Find):
            before = self.last
            went = self.used(place).asks(held)
            if self.last is not before and (ends or not went) and of("box"):
                self.last = before                                  # (to it the last one is the last that found something, and the end of a,b is none)
            return went
        if place == "$":
            return self.n == len(self.lines)
        if isinstance(place, tuple):
            first, by = place
            return self.n == first if not by else self.n >= first and (self.n - first) % by == 0
        return bool(self.n == place)

    def is_for(self, one: _Step, held: str) -> bool:
        first, then, n = one.first, one.then, self.n
        if first is None:
            return True
        if then is None:
            went = self.is_at(first, held)
            if went and isinstance(first, int):
                if one.done and of("box"):                          # (1p: once, and be the line gone through again)
                    return False
                one.done = True
            return went
        if of("box"):
            return self.is_for_busybox(one, held)
        if one.open:
            if isinstance(then, Find) or then == "$":
                if self.is_at(then, held, True):
                    one.open, one.done = False, True
                return True
            if n >= one.end:
                one.open, one.done = False, True
            return n <= one.end or isinstance(then, tuple)          # (N went over the last one: of 2,4 this line is none any more, of 2,+2 it is)
        if isinstance(first, int):
            if one.done or n < first:                               # (N went over the first one: it begins here)
                return False
        elif not self.is_at(first, held):
            return False
        if isinstance(then, tuple):
            one.end = n + then[1] if then[0] == "+" else n - n % then[1] + then[1] if then[1] else n
        elif isinstance(then, int):
            one.end = then
        if then == "$" and n == len(self.lines):
            one.done = True
            return True
        if isinstance(then, (int, tuple)) and one.end <= n:
            one.done = True
            return n <= one.end or n == first or not isinstance(first, int)
        one.open = True
        return True

    def is_for_busybox(self, one: _Step, held: str) -> bool:
        """The same to busybox, where lines went by: a range that was begun is asked again at the next line, and be it far behind its end; and a number
        in front of a range counts once"""
        first, then, n = one.first, one.then, self.n
        was = one.open
        if not was:
            if isinstance(first, int) and (one.done or n < first) or not isinstance(first, int) and not self.is_at(first, held):
                return False
            one.end = n + then[1] if isinstance(then, tuple) else then if isinstance(then, int) else 0
            one.done = True
        one.open = not (n == len(self.lines) if then == "$" else one.end <= n if not isinstance(then, Find) else was and self.is_at(then, held, True))
        return True

    def run(self) -> str:
        hold, rest_of = "", True                                    # what h keeps, and whether that ends as a line does
        most = COST[0] + MOST_COST
        held: Optional[str] = None
        put = False
        while True:
            if held is None:
                if self.n >= len(self.lines):
                    break
                held, put = self.next(), False
            i, prints, stops, again = 0, True, False, False
            while i < len(self.steps):
                one = self.steps[i]
                i += 1
                self.count += 1
                if self.count > MOST_STEPS or len(held) > 65_536 or len(hold) > 65_536 or COST[0] > most:
                    raise ValueError
                if self.is_for(one, held) == one.others:
                    if one.name == "{" and one.told is None:        # (it has no end: busybox stops here)
                        self.status = 1
                        return "".join(self.out)
                    if one.name == "{":
                        i = one.told
                    continue
                if isinstance(one.first, Find) and not isinstance(one.first, _Last) and self.last is not one.first and of("box"):
                    self.last = one.first                           # (to busybox it is the pattern in front of the command that is carried out)
                name = one.name
                if name == "s":
                    held, did = self.put(one.told, held)
                    put = put or did
                    if did and one.told[4]:
                        self.says(held, self.whole)
                elif name == "y":
                    held = held.translate(one.told)
                elif name == "p":
                    self.says(held, self.whole or self.box)
                elif name == "P":
                    self.says(held.partition("\n")[0], self.whole or self.box or "\n" in held)
                elif name == "d" or name == "D" and "\n" not in held:
                    prints = False
                    break
                elif name == "D":
                    held, prints, again = held.partition("\n")[2], False, True
                    break
                elif name in "nN":
                    if self.n >= len(self.lines):                   # (there is no more: it is printed, and that was all)
                        stops = True
                        break
                    if name == "n" and not self.quiet:
                        self.says(held, self.whole)
                    self.flush()
                    held = self.next() if name == "n" else held + "\n" + self.next()
                    put = put and name == "N" and of("box")         # (whether an s went: a new line ends that, and to busybox N brings none)
                elif name in "gG":
                    held, self.whole = hold if name == "g" else held + "\n" + hold, (self.whole or name == "G") if self.box else rest_of
                elif name in "hH":
                    hold, rest_of = held if name == "h" else hold + "\n" + held, self.whole
                elif name == "x":
                    held, self.whole, hold, rest_of = hold, rest_of or self.box, held, self.whole
                elif name == "z":
                    held = ""
                elif name == "=":
                    self.says(NOBODY_KNOWS if any(NOBODY_KNOWS in line for line in self.lines[:self.n]) else str(self.n))
                elif name == "a":
                    self.later.append(one.told)
                elif name == "i":
                    self.says(one.told)
                elif name == "c":
                    if one.then is None or one.others or not one.open:
                        self.says(one.told)
                    prints = False
                    break
                elif name in "btT":
                    if name == "b" or put == (name == "t"):
                        if one.told and one.told not in self.marks:
                            self.status = 1
                            return "".join(self.out)
                        i = self.marks[one.told] if one.told else len(self.steps)
                    put = put and name == "b"
                elif name in "qQ":
                    prints, stops, self.status = name == "q", True, one.told
                    if name == "Q":
                        self.later = []
                    elif not self.box:                              # (what is printed always ends as a line then)
                        self.whole, self.short, self.out = True, False, self.out + ["\n"] * self.short
                    break
            if prints and not self.quiet:
                self.says(held, self.whole)
            if not again:                                           # (after D, what a put aside waits for the next line that is read)
                self.flush()
            if stops:
                break
            held = held if again else None
        return "".join(self.out)


class _Nobody:
    """What a pattern found in a text that nobody knows"""

    def group(self, n: int = 0) -> str:
        return NOBODY_KNOWS


class _OnUnknown(_Sed):
    """Goes through lines that nobody here knows: what the script puts there by itself stands as it is, the rest is NOBODY_KNOWS. `finds`: do its
    patterns find something in there? They do where that leads to a text of the script, and where it only drops or passes over a line they do not.
    `only`: they do in that step alone. `one_line`: there is not more than one"""

    def __init__(self, script: _Script, finds: bool, quiet: bool, only: Optional[_Step] = None, one_line: bool = False) -> None:
        self.only = only
        places = [n for one in script.steps for place in (one.first, one.then) for n in (place if isinstance(place, tuple) else (place,)) if isinstance(n, int)]
        self.finds, self.instead = finds, [one for one in script.steps if one.name == "c" and self.asks(one)]
        self.numbered = max(places, default=0)                      # (behind them a line of its own for each c: what follows it is not done for that line)
        lines = self.numbered + 1 + len(self.instead) + any("$" in (one.first, one.then) for one in script.steps)
        if lines > 200:
            raise ValueError
        super().__init__(script, (NOBODY_KNOWS + "\n") * (1 if one_line else lines), quiet)

    @staticmethod
    def asks(one: _Step) -> bool:
        return isinstance(one.first, Find) or isinstance(one.then, Find)

    def is_for(self, one: _Step, held: str) -> bool:
        if not self.finds or not self.asks(one) or NOBODY_KNOWS not in held:
            return super().is_for(one, held)
        self.last = one.then if isinstance(one.then, Find) else one.first
        if self.only is not None:
            return (one is self.only) != one.others
        does = one.name not in ("d", "D", "q", "Q", "b", "n", "N") and (one.name != "c" or self.instead.index(one) == self.n - self.numbered - 1)
        return does != one.others

    def put(self, told: Any, held: str) -> Tuple[str, bool]:
        find, new, nth, _, _ = told
        if nth > 1 and NOBODY_KNOWS in held and held.strip(NOBODY_KNOWS + "\n"):
            raise ValueError                                        # (s/a/b/2, and how many stand before is what nobody knows)
        said, did = super().put(told, held)
        find = self.used(find)
        if did or not self.finds or NOBODY_KNOWS not in held or self.only is not None and told is not self.only.told:
            return said, did
        before, behind = NOBODY_KNOWS * (find.old[:1] != "^"), NOBODY_KNOWS * (find.old[-1:] != "$" and find.old[-2:] != ".*")
        return held.replace(NOBODY_KNOWS, before + new(_Nobody()) + behind, 1), True


def files_of(args: List[str]) -> List[str]:
    """The files that sed is to read"""
    return _asked(args)[3]


def sed(args: List[str], text: str) -> Tuple[str, int]:
    """What sed prints for these arguments and this text on its input, and the number that it ends with"""
    whole, wide, quiet, files = _asked(args)
    if files or text.count("\n") > MOST_LINES:
        raise ValueError
    does = _Sed(_Script(whole, wide), text, quiet)
    return does.run() if text else "", does.status


_GNU_ONLY = frozenset("xodcULulEfva")          # behind a \\: what the sed of GNU reads so, and that of busybox as plain letters
_APART_RE = re.compile(r"(?<!\\)(?:\\\\)*\\[xodc]")
_FIRST_RE = re.compile(r"(?:\A|\\\(|\\\|)\^?\\[+?{]")
_BESIDE_WORD_RE = re.compile(r"(?<!\\)(?:\\\\)*\\[bB<>]")
_APART_FOR_GREP_RE = re.compile(r"(?<!\\)(?:\\\\)*\\[tnrfaedDx]|\{,")


def sed_by_itself(args: List[str], finds: bool) -> str:
    """The same when nobody here knows what it reads"""
    whole, wide, quiet, _ = _asked(args)
    said = _OnUnknown(_Script(whole, wide, True), finds, quiet).run()
    if finds:
        steps = _Script(whole, wide, True).steps
        of_the_last = any("$" in (one.first, one.then) for one in steps)
        for i, one in enumerate([*steps[:40], None] if of_the_last else steps[:40]):                 # (and other lines may have another way through the script)
            if one is None or one.name in "saic" and (one.name == "s" or _OnUnknown.asks(one)):
                script = _Script(whole, wide, True)
                more = _OnUnknown(script, True, quiet, None if one is None else script.steps[i], one is None).run()
                said += "".join(line for line in dict.fromkeys(more.splitlines(True)) if line.strip(NOBODY_KNOWS + "\n") and line not in said)
    return said


def _asked(args: List[str]) -> Tuple[str, bool, bool, List[str]]:
    """What sed is told: its script, is there a -E, is there a -n, and the files it reads"""
    scripts: List[str] = []
    files: List[str] = []
    wide = quiet = named = False
    args = list(args)
    while args:
        one = args.pop(0)
        if one in ("-e", "--expression"):
            scripts.append(args.pop(0))
            named = True
        elif one[:13] == "--expression=":
            scripts.append(one[13:])
            named = True
        elif one in ("--quiet", "--silent", "--regexp-extended", "--unbuffered", "--posix"):
            wide, quiet = wide or one[2] == "r", quiet or one[2] in "qs"
            if one == "--posix":
                raise ValueError
            if one == "--unbuffered" and of("box"):
                raise Refuses
        elif re.match(r"-[nEru]+e?\Z", one):
            wide, quiet = wide or "E" in one or "r" in one, quiet or "n" in one
            if "u" in one and of("box"):
                raise Refuses
            if one[-1] == "e":
                scripts.append(args.pop(0))
                named = True
        elif one[:1] == "-" and len(one) > 1:
            raise ValueError                                        # (an option that is not known here)
        elif named or scripts and one != "-":
            files.append(one)
        elif one != "-":
            scripts.append(one)
    if not scripts:
        raise ValueError
    whole = _Joined("\n".join(scripts))
    at = 0
    if len(scripts) > 1:
        ends = []
        for one in scripts[:-1]:
            at += len(one) + 1
            ends.append(at - 1)
        whole.seams = frozenset(ends)
    return whole, wide, quiet or whole[:2] == "#n", files


# ---------------------------------------------------------------------------------------------------------------------------
# grep
# ---------------------------------------------------------------------------------------------------------------------------

_LONG = {"--quiet": "q", "--silent": "q", "--invert-match": "v", "--ignore-case": "i", "--only-matching": "o", "--count": "c", "--line-number": "n", "--text": "a",
         "--extended-regexp": "E", "--fixed-strings": "F", "--basic-regexp": "G", "--line-regexp": "x", "--word-regexp": "w", "--no-filename": "h", "--no-messages": "s"}


_OF_NAMES = {"--with-filename": "H", "--no-filename": "h", "--files-with-matches": "l", "--files-without-match": "L", "--recursive": "r",
             "--dereference-recursive": "R"}


def grep_in(name: str, args: List[str], files: Sequence[Tuple[str, Optional[str]]]) -> Tuple[str, Optional[int]]:
    """What grep prints that is given files by name, and the number that it ends with. None for the text of one that is missing"""
    flags, quiet, args = "", False, list(args)
    rest: List[str] = []
    while args:
        one = args.pop(0)
        if one == "--":
            rest += [one, *args]
            break
        if one in _OF_NAMES and not of("box"):
            flags += _OF_NAMES[one]
            continue
        if one[:1] == "-" and one[1:2] not in ("", "-"):
            kept = "-"
            for i, c in enumerate(one[1:], 2):
                if c in "emABCdDf":                                 # (it takes what stands behind it, or the next word)
                    kept += one[i - 1:]
                    if i == len(one) and args:
                        rest.append(kept)
                        kept = args.pop(0)
                    break
                quiet = quiet or c == "q"
                if c in "HhlLrR":
                    flags += c
                else:
                    kept += c
            if kept != "-":
                rest.append(kept)
            continue
        quiet = quiet or one in ("--quiet", "--silent")
        rest.append(one)
    said_last = re.findall("[Hh]", flags)[-1:]
    names = said_last == ["H"] or not said_last and len(files) > 1
    lists = "l" in flags or "L" in flags
    out: List[str] = []
    lost = some = False
    for path, text in files:
        if text is None:
            lost = True
            continue
        path = "(standard input)" if path == "-" else path
        said, found = grep(name, (["-q"] if lists and not quiet else []) + rest, text)
        some = some or found
        if quiet and found:                                         # (and then none that is missing matters)
            return "", 0
        if lists:
            out += [path + "\n"] * (found != ("L" in flags) and not quiet)
        else:
            out += [path + ":" + line + "\n" for line in said.split("\n")[:-1]] if names else [said]
    return "".join(out), None if "L" in flags else 2 if lost else 0 if some else 1


def grep(name: str, args: List[str], text: str) -> Tuple[str, bool]:
    """What grep prints for these arguments and this text on its input, and whether it found something"""
    flags, asked, most = {"egrep": "E", "fgrep": "F"}.get(name, ""), [], None                      # type: str, List[str], Optional[int]
    rest, args = [], list(args)
    while args:
        one = args.pop(0)
        if one == "--":
            rest += args
            break
        if one[:1] != "-" or one == "-":
            rest.append(one)
        elif one[:2] == "--" and one[:7] != "--color" and of("box"):
            raise Refuses(2)
        elif one in _LONG:
            flags += _LONG[one]
        elif one[:9] == "--regexp=":
            asked.append(one[9:])
        elif one[:12] == "--max-count=":
            most = plain_number(one[12:])
        elif one[:7] == "--color":
            if one not in ("--color=never", "--color=auto", "--color"):
                raise ValueError
        elif one[:2] == "--":
            raise ValueError
        else:
            for i, c in enumerate(one[1:], 2):
                if c in "em":
                    value = one[i:] or args.pop(0)
                    asked, most = asked + [value] * (c == "e"), plain_number(value) if c == "m" else most
                    break
                if c not in "EFGivoqcnxwhsay":
                    raise ValueError
                if c in "Gy" and of("box"):
                    raise Refuses(2)
                flags += c if c != "y" else "i"
    if not asked:
        asked = [rest.pop(0)]
    if any(one != "-" for one in rest) or text.count("\n") > MOST_LINES or most is not None and most < 0:
        raise ValueError
    kinds = re.findall("[EFG]", flags)
    if len(set(kinds)) > 1:
        raise ValueError
    own = most == 0 and of("box")                                   # (-m0: to it, whether the first line has it)
    if most == 0 and not own:
        return "", False                                            # (not even the count)
    olds = [part for one in asked for part in one.split("\n")]
    only, turned = "o" in flags, "v" in flags
    if kinds[:1] != ["F"] and any(_APART_FOR_GREP_RE.search(one) is not None or only and _BESIDE_WORD_RE.search(one) is not None for one in olds) and of("box"):
        raise ValueError                                            # (\t, \x41, a{,2}: signs to one busybox, and plain letters to another)
    if "w" in flags and only and any(re.search(r"[^\w]", one, re.A) for one in olds) and of("box"):
        raise ValueError                                            # (-wo .: behind a piece it looks at the rest as at a new line)
    if "w" in flags and not text.isascii():                         # (what stands beside a letter beyond ASCII, each of them sees another way)
        raise ValueError
    if olds == [""] and turned and not {"x", "w"} & set(flags) and not of("box"):
        return "", False                                            # (-vc '': no line is one, and it does not even count them)
    finds: List[Optional[Find]] = []
    for old in olds:
        if kinds[:1] == ["F"]:
            old = re.sub(r"[\\.*\[\]^$]", lambda m: "\\" + m.group(), old)
        find = Find(old, kinds[:1] == ["E"], not only, flags, False) if old else None
        if find is not None and "x" in flags:
            find.find = re.compile(r"(?:%s)\Z" % find.find.pattern, find.find.flags)
        if find is not None and "w" in flags and (find.many or any(one.kind == "|" for one in find.pieces)) or "w" in flags and find is None:
            raise ValueError                                        # (which piece it takes then, is not followed)
        if find is not None and "w" in flags:
            find.find = re.compile(r"(?<!\w)(?:%s)(?!\w)" % find.find.pattern, find.find.flags)
        finds.append(find)
    if only and (len(finds) > 1 or turned):
        raise ValueError
    lines = text.split("\n")
    lines = lines[:-1] if lines[-1] == "" else lines
    out: List[str] = []
    n, enough = 0, COST[0] + MOST_COST
    for i, line in enumerate(lines[:1] if own else lines):
        if most and n >= most:
            break
        if COST[0] > enough:
            raise ValueError
        went = False
        for find in finds:
            if find is None:
                went = went or "x" not in flags or not line
            elif "x" in flags:
                find.costs(line)
                went = went or find.find.match(line) is not None
            else:
                went = went or find.asks(line)
        if went == turned:
            continue
        n += 1
        if "q" in flags:
            break
        if "c" in flags:
            continue
        front = "%d:" % (i + 1) if "n" in flags else ""
        if own:
            break
        if only and kinds[:1] == ["F"] and of("box"):               # (grep -Fo a: that a once for a line)
            out.append(front + olds[0] + "\n")
        elif only:
            find = finds[0]
            out += [front + m.group() + "\n" for m in find.find.finditer(line) if m.group()] if find is not None else []
        else:
            out.append(front + line + "\n")
    if "q" in flags and (n or "c" not in flags or not of("box")):   # (-cq: a 0 if there is none)
        return "", n > 0
    return "%d\n" % n if "c" in flags else "".join(out), n > 0
