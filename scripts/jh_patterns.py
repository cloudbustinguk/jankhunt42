"""Patterns of JavaScript, PHP and Ruby, as Python's `re` finds the same with them. The three write them nearly alike, and mean other
things: a $ that does not stand before a last new line, a \\w that is no letter with an accent, a ^ that begins every line. A pattern that
is guessed gives a text the program never has, so what has no equal here has no pattern at all (None). One that could keep a scan
busy for long, with a text of this length, has none either."""
import re
import unicodedata
from typing import Callable, Dict, Iterator, List, NamedTuple, Optional, Tuple

MOST_WORK = 20_000_000                                              # places at which a part of a pattern may be tried, at the worst
MOST_PATTERN = 400
_CLOSES = {"(": ")", "{": "}", "[": "]", "<": ">"}
_FLAGS = {"js": "dgimsuv", "php": "imsxuDSX", "ruby": "imxounes"}
_WORD, _DIGIT, _BLANK = "A-Za-z0-9_", "0-9", r" \t\n\r\f\v"
_JS_BLANK = _BLANK + "\xa0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000\ufeff"
_POSIX = {"alpha": "A-Za-z", "digit": _DIGIT, "alnum": "A-Za-z0-9", "upper": "A-Z", "lower": "a-z", "space": _BLANK, "xdigit": "0-9A-Fa-f", "word": _WORD, "blank": r" \t",
          "cntrl": r"\x00-\x1f\x7f", "print": r"\x20-\x7e", "graph": r"\x21-\x7e", "punct": r"!-/:-@\[-`{-~", "ascii": r"\x00-\x7f"}
# the letters beyond ASCII that belong to a class as well, by the kind Unicode gives them. What is not in this list is not said here
_KINDS: Dict[str, Tuple[str, ...]] = {"alpha": ("L",), "digit": ("Nd",), "alnum": ("L", "Nd"), "upper": ("Lu",), "lower": ("Ll",), "space": ("Z",), "xdigit": (), "ascii": ()}
_IN_DOUBT = ("M", "So", "Lt", "Lm", "Lo", "Nl", "No", "Pc")         # what one language, or one version of it, takes for a letter
_SIGNS = {"n": "\n", "r": "\r", "t": "\t", "f": "\f", "v": "\v"}
_QUANTIFIER_RE = re.compile(r"\{([0-9]+)(?:(,)([0-9]*))?\}")
_NEARLY_RE = re.compile(r"\{[\s0-9,]*\}")
_NAME_RE = re.compile(r"\(\?(?:P?<([A-Za-z_]\w*)>|'([A-Za-z_]\w*)')", re.A)
_BACK_RE = re.compile(r"([1-9])(?![0-9])|k<([A-Za-z_]\w*)>", re.A)
_LOOKS = ("(?:", "(?=", "(?!", "(?<=", "(?<!")
_STARTS_RE = re.compile(r"\((?:\?(?:<?[=!]|:|P?<\w+>|'\w+'))?|\^|\\[bBA]|.*\|", re.S)
_CODE_RES = {"js": (re.compile(r"u([0-9a-fA-F]{4})|x([0-9a-fA-F]{2})"), re.compile(r"u\{([0-9a-fA-F]{1,6})\}|u([0-9a-fA-F]{4})|x([0-9a-fA-F]{2})")),
             "ruby": (re.compile(r"u\{([0-9a-fA-F]{1,6})\}|u([0-9a-fA-F]{4})|x([0-7][0-9a-fA-F])"),) * 2, "php": (re.compile(r"x\{([0-9a-fA-F]{1,6})\}|x([0-9a-fA-F]{2})"),) * 2}

Letters = Tuple[Callable[[str], str], Callable[[str], str]]         # puts the units of a text together to letters; takes them apart


class Match(NamedTuple):
    begin: int
    end: int
    groups: List[Optional[str]]                                     # the whole of it, and each part in brackets: None for one that took no part


class _Unlike(Exception):
    """There is nothing here that finds the same"""


class Pattern:
    """`letters`: it is read letter by letter in a text whose units are others, and what it finds is told in those units again"""

    def __init__(self, made: "re.Pattern[str]", lang: str, letters: Optional[Letters]) -> None:
        self.made, self.lang, self.letters = made, lang, letters
        self.names: Dict[str, int] = dict(made.groupindex)

    def each(self, text: str) -> Iterator[Match]:
        """What a program finds that goes through the whole text"""
        whole = self.letters[0](text) if self.letters else text
        told = units = 0
        for m in self.made.finditer(whole) if self.lang == "php" else self._onwards(whole):
            if self.letters is None:
                yield Match(m.start(), m.end(), [m.group(), *m.groups()])
                continue
            back = self.letters[1]
            begin = units + len(back(whole[told:m.start()]))
            told, units = m.end(), begin + len(back(m.group()))
            yield Match(begin, units, [None if one is None else back(one) for one in (m.group(), *m.groups())])

    def _onwards(self, text: str) -> Iterator["re.Match[str]"]:
        """Behind a find that is empty JavaScript and Ruby go on one sign further"""
        m = self.made.search(text)
        while m is not None:
            yield m
            at = m.end() + (m.end() == m.start())
            m = self.made.search(text, at) if at <= len(text) else None

    def first(self, text: str) -> Optional[Match]:
        return next(self.each(text), None)

    def put(self, text: str, by: Callable[[Match], str], most: int = 0) -> str:
        """The text with something else in the place of each find, or of the first ones"""
        out, at = [], 0
        for i, m in enumerate(self.each(text)):
            if most and i >= most:
                break
            out += [text[at:m.begin], by(m)]
            at = m.end
        return "".join(out) + text[at:]


class _Reader:
    def __init__(self, body: str, lang: str, flags: str, text: str) -> None:
        self.body, self.lang, self.flags, self.at = body, lang, flags, 0
        self.whole = "u" in flags or "v" in flags or lang == "ruby"                      # does it know letters beyond ASCII?
        self.dots = "s" in flags or lang == "ruby" and "m" in flags
        self.lines = "m" in flags or lang == "ruby"
        self.wide = "x" in flags and lang != "js"
        self.size = self.work = len(text) + 1
        self.more = "".join(sorted({c for c in text if c > "\x7f"})) if self.whole else ""
        self.pairs = lang == "js" and self.more[-1:] > "\uffff"      # (a find can begin inside such a letter)
        self.count = 0
        self.groups: Dict[int, Tuple[int, bool]] = {}               # the groups that are closed: in how many ways each can lie in a text, and whether it takes a sign
        self.named: Dict[str, int] = {}

    def here(self, sign: "re.Pattern[str]") -> Optional["re.Match[str]"]:
        return sign.match(self.body, self.at)

    # -- classes ----------------------------------------------------------------------------------------------------------

    def beyond(self, *kinds: str) -> str:
        """The letters of the text beyond ASCII that are of these kinds"""
        return "".join(re.escape(c) for c in self.more if unicodedata.category(c).startswith(kinds)) if kinds else ""

    def posix(self, name: str) -> str:
        """[:alpha:], [:^alpha:]"""
        no, name = name[:1] == "^", name.lstrip("^")
        if name not in _POSIX or name in ("upper", "lower") and "i" in self.flags and self.whole or self.more and (name not in _KINDS or name != "digit" and self.beyond(*_IN_DOUBT)):
            raise _Unlike
        said = _POSIX[name] + self.beyond(*_KINDS.get(name, ()))
        return self.others(said) if no else said

    def kind(self) -> Optional[Tuple[str, bool]]:
        """What \\d, \\w, \\s and their opposites stand for: the signs, and whether it is all others. The reader stands behind the \\"""
        sign = self.body[self.at:self.at + 1]
        low, php = sign.lower(), self.lang == "php"
        if low in ("d", "w"):
            if low == "w" and php and self.beyond(*_IN_DOUBT):
                raise _Unlike
            said = (_DIGIT if low == "d" else _WORD) + (self.beyond(*(("Nd",) if low == "d" else ("L", "N"))) if php else "")
        elif low == "s":
            said = _JS_BLANK if self.lang == "js" else _BLANK + (self.beyond("Z") + "\x85" * ("\x85" in self.more) if php else "")
        elif low == "h" and self.lang != "js":
            said = " \\t\xa0" + "\u1680\u180e\u2000-\u200a\u202f\u205f\u3000" * self.whole if php else "0-9a-fA-F"
        elif low == "v" and php:
            said = "\\n\\v\\f\\r\x85" + "\u2028\u2029" * self.whole
        else:
            return None
        self.at += 1
        return said, sign != low

    def one_sign(self) -> str:
        """The sign that is written with a backslash: \\x41, \\n, \\/. The reader stands behind the backslash"""
        c = self.body[self.at:self.at + 1]
        self.at += 1
        if not c:
            raise _Unlike
        if c in "xu":
            m = _CODE_RES[self.lang][self.whole].match(self.body, self.at - 1)
            if m is None:
                if self.lang == "js" and not self.whole:
                    return c
                raise _Unlike
            self.at, code = m.end(), int(next(g for g in m.groups() if g is not None), 16)
            if code > 0x10ffff or self.whole and 0xd800 <= code < 0xe000 or self.lang == "php" and not self.whole and code > 255:
                raise _Unlike
            return chr(code)
        if c in "0123456789":
            m = re.compile(r"0[0-7]{0,2}|[1-3][0-7]{2}").match(self.body, self.at - 1)
            if m is None or self.lang == "js" and self.whole and m.group() != "0" or self.lang == "ruby" and int(m.group(), 8) > 127:
                raise _Unlike
            self.at = m.end()
            return chr(int(m.group(), 8))
        if c in _SIGNS:
            return _SIGNS[c]
        if self.lang != "js" and c in "ae":
            return "\a" if c == "a" else "\x1b"
        if c.isalpha() and c.isascii() and (self.lang == "php" or self.lang == "js" and self.whole or c in "bBdDwWsSpPkKgGRXAzZhHcCM"):
            if self.lang != "js" or self.whole or c in "bBdDwWsSkc":
                raise _Unlike
        return c

    def in_bracket(self) -> str:
        """A sign, or what a range begins or ends with, that is written with a backslash"""
        if self.body[self.at:self.at + 1] == "b":
            self.at += 1
            return "\b"
        return self.one_sign()

    def bracket(self) -> str:
        """[^a-z\\d]: the reader stands behind the ["""
        body, out = self.body, []
        no = body[self.at:self.at + 1] == "^"
        self.at += no
        if no and self.lang == "ruby" and self.more and "i" in self.flags:               # ([^é] takes an É there)
            raise _Unlike
        begin = self.at
        last: Optional[str] = None                                  # the sign before, that a range can begin with
        alone = 0
        while True:
            c = body[self.at:self.at + 1]
            self.at += 1
            if not c or c == "&" and body[self.at:self.at + 1] == "&" and self.lang == "ruby":
                raise _Unlike
            if c == "]" and (self.at > begin + 1 or self.lang == "js"):
                break
            if c == "[" and self.lang != "js":
                m = self.here(re.compile(r":(\^?[a-z]+):\]"))
                if m is not None:
                    self.at, last = m.end(), None
                    out.append(self.posix(m.group(1)))
                    continue
                if self.lang == "ruby" or body[self.at:self.at + 1] in (":", ".", "="):
                    raise _Unlike
            if c == "\\":
                got = self.kind()
                if got is not None or body[self.at:self.at + 1] in ("p", "P"):
                    out.append(self.property() if got is None else self.others(got[0]) if got[1] else got[0])
                    last = None
                    if self.lang == "js" and body[self.at:self.at + 1] == "-" and body[self.at + 1:self.at + 2] != "]":
                        if self.whole:
                            raise _Unlike
                        alone = 2                                   # [\d-a-z]: a - and an a there, and no range
                    continue
                c = self.in_bracket()
            elif c == "-" and last is not None and body[self.at:self.at + 1] != "]":
                c = body[self.at:self.at + 1]
                self.at += 1
                c = self.in_bracket() if c == "\\" else c
                if c < last or c == "[" and self.lang != "js" or c > "\x7f" and self.lang == "ruby" and "i" in self.flags:
                    raise _Unlike
                out[-1], last = "%s-%s" % (re.escape(last), re.escape(c)), None
                continue
            if c > "\x7f" and self.lang == "ruby" and "i" in self.flags:                  # (whether [é_] takes an É is told by what else stands in it)
                raise _Unlike
            out.append(re.escape(c))
            last, alone = None if alone else c, max(0, alone - 1)
        said = "".join(out)
        return "[%s%s]" % ("^" * no, said) if said else r"(?s:.)" if no else r"(?!)"

    def others(self, said: str) -> str:
        """All signs but these, to stand in brackets"""
        taken = re.compile("[%s]" % said)
        every = [chr(code) for code in range(128 if self.lang == "ruby" or self.whole else 256)] + list(self.more)
        beyond = "" if self.whole else "\u0100-\u1fff\u2070-\u2fff\u3001-\ufefe\uff00-\uffff"                                   # (halves of letters: none is a blank)
        return "".join(re.escape(c) for c in every if taken.match(c) is None) + beyond

    def property(self) -> str:
        """\\p{L}, \\P{Lu}: the reader stands on the p"""
        m = self.here(re.compile(r"([pP])(?:\{(\^?)([A-Z][a-z]?)\}|([A-Z]))"))
        if m is None or not self.whole or "i" in self.flags or self.lang == "js" and m.group(2) or self.lang != "php" and m.group(4) or (m.group(3) or m.group(4))[0] not in "LMNPSZ":
            raise _Unlike
        self.at = m.end()
        no = (m.group(1) == "P") != bool(m.group(2))
        return "".join(re.escape(c) for c in [chr(code) for code in range(128)] + list(self.more) if unicodedata.category(c).startswith(m.group(3) or m.group(4)) != no) or r"\ud800"

    # -- the pattern --------------------------------------------------------------------------------------------------------

    def back(self) -> Optional[Tuple[str, bool]]:
        """\\1, \\k<a>: what that group found stands here once more. The reader stands behind the backslash"""
        m = self.here(_BACK_RE)
        if m is None:
            return None
        number = int(m.group(1)) if m.group(1) else self.named.get(m.group(2), 0)
        if number not in self.groups or m.group(1) and self.named and self.lang == "ruby":
            raise _Unlike
        if self.lang == "ruby" and not self.groups[number][1] and re.search(r"\\[bBA]|\^|\(\?<", self.body[m.end():]):
            raise _Unlike                                           # (behind a \1 that found nothing Ruby takes the next letter for the one before)
        self.at, self.work = m.end(), self.work * self.groups[number][0]
        return "(?(%d)\\%d|)" % (number, number) if self.lang == "js" else "(?:\\%d)" % number, self.groups[number][1]     # (one that found nothing is empty for JavaScript)

    def quantifier(self, plain: bool) -> Tuple[str, bool]:
        """*, +?, {2,4}: behind a part, and whether the part has to be there. `plain`: is it one that can be laid into a text in one way only?"""
        body, at, low, high = self.body, self.at, 0, None
        if self.wide and self.here(re.compile(r"(?:\s|#[^\n]*\n)+[*+?{]")):
            raise _Unlike
        c, m = body[at:at + 1], self.here(_QUANTIFIER_RE)
        if c in ("*", "+", "?"):
            self.at += 1
            low, high = int(c == "+"), 1 if c == "?" else None
        elif m is not None:
            self.at, low = m.end(), int(m.group(1))
            high = low if not m.group(2) else int(m.group(3)) if m.group(3) else None
        elif c == "{" and (self.whole or self.lang != "js") and (self.lang == "js" or self.here(_NEARLY_RE)):
            raise _Unlike                                           # {,3} is three at most for some, and five signs for others
        else:
            return "", True
        lazy = body[self.at:self.at + 1] == "?"
        if lazy and self.lang == "ruby" and low == high:            # (there it is: three of them, or none)
            raise _Unlike
        self.at += lazy
        if body[self.at:self.at + 1] in ("*", "+", "?") or self.here(_QUANTIFIER_RE) or high is not None and high < low or low > 1000 or not plain and high != 1:
            raise _Unlike
        self.work *= self.size if high is None else min(self.size, high - low + 1)
        return body[at:self.at], low > 0

    def nothing_behind(self) -> None:
        """A part that takes nothing cannot stand there often"""
        if self.body[self.at:self.at + 1] in ("*", "+", "?") or self.here(_QUANTIFIER_RE if self.lang == "js" else _NEARLY_RE):
            raise _Unlike

    def place(self, sign: str) -> Optional[str]:
        """^, $, \\b, \\A: what takes no sign"""
        if sign == "^":
            return r"\A" if not self.lines else r"(?<![^\n\r\u2028\u2029])" if self.lang == "js" else r"(?:\A|(?<=\n)(?!\Z))"
        if sign == "$":
            if self.lang == "js":
                return r"(?=[\n\r\u2028\u2029]|\Z)" if self.lines else r"\Z"
            return r"(?=\n|\Z)" if self.lines else r"\Z" if "D" in self.flags else r"(?=\n?\Z)"
        if sign in ("\\b", "\\B"):
            if self.pairs or self.lang != "js" and self.beyond(*_IN_DOUBT):
                raise _Unlike
            return "(?%s:%s)" % ("u" if self.lang != "js" and self.whole else "a", sign)
        return {"\\A": r"\A", "\\z": r"\Z", "\\Z": r"(?=\n?\Z)"}.get(sign) if self.lang != "js" else None

    def read(self, deep: int = 0) -> Tuple[str, bool, bool]:
        """The pattern up to the bracket that ends it, whether there is one way only to lay it into a text, and whether it takes a sign"""
        body, out, plain, ways, takes, always = self.body, [], True, 1, False, True
        if deep > 20:
            raise _Unlike
        while self.at < len(body) and body[self.at] != ")":
            c = body[self.at]
            place = self.place(body[self.at:self.at + 2] if c == "\\" else c)
            self.at += 1 + (c == "\\" and place is not None)
            if place is not None:
                out.append(place)
                self.nothing_behind()
                continue
            if c == "|":
                out.append(c)
                plain, ways, always, takes = False, ways + 1, always and takes, False
                continue
            if self.wide and c in " \t\n\r\f\v#":
                self.at = (body + "\n").index("\n", self.at) + 1 if c == "#" else self.at
                continue
            if c in "*+?" or c == "{" and _QUANTIFIER_RE.match(body, self.at - 1) or c in "{}]" and self.lang == "js" and self.whole:
                raise _Unlike
            simple = there = True
            if c == "(":
                said, simple, there = self.group(deep)
            elif c == "[":
                said = self.bracket()
            elif c == ".":
                said = r"(?s:.)" if self.dots else r"[^\n\r\u2028\u2029]" if self.lang == "js" else r"[^\n]"
            elif c == "\\" and (once_more := self.back()) is not None:
                said, there = once_more
            elif c == "\\":
                got = self.kind()
                said = "[%s%s]" % ("^" * got[1], got[0]) if got is not None else "[%s]" % self.property() if body[self.at:self.at + 1] in ("p", "P") else re.escape(self.one_sign())
            else:
                said = re.escape(c)
            often, needed = self.quantifier(simple)
            if often and not there:
                raise _Unlike
            plain, takes = plain and simple and not often, takes or there and needed
            out.append(said + often)
        self.work *= ways
        if self.work > MOST_WORK or self.at < len(body) and not deep:
            raise _Unlike
        return "".join(out), plain, always and takes

    def group(self, deep: int) -> Tuple[str, bool, bool]:
        body, at = self.body, self.at - 1
        begin = next((one for one in _LOOKS if body.startswith(one, at)), "")
        named = None if begin else _NAME_RE.match(body, at)
        if begin:
            self.at = at + len(begin)
        elif named is not None and (self.lang == "php" or named.group()[2] == "<" or named.group()[2] == "'" and self.lang == "ruby"):
            begin, self.at = "(?P<%s>" % (named.group(1) or named.group(2)), named.end()
        elif body[self.at:self.at + 1] in ("?", "*"):
            raise _Unlike
        else:                                                       # (beside a group with a name, brackets are only brackets to Ruby)
            begin = "(?:" if self.lang == "ruby" and _NAME_RE.search(body) else "("
        if begin[:3] == "(?<" and self.pairs or begin == "(?=" and self.lang == "php" and not _STARTS_RE.sub("", body[:at]):
            raise _Unlike                                           # (PHP looks for the sign that is asked for first behind itself once more)
        number, work, closed = 0, self.work, set(self.groups)
        if begin == "(" or begin[:3] == "(?P":
            number = self.count = self.count + 1
        said, plain, takes = self.read(deep + 1)
        if body[self.at:self.at + 1] != ")":
            raise _Unlike
        self.at += 1
        if number:
            self.groups[number] = max(1, self.work // work), takes
            if named is not None:
                self.named[named.group(1) or named.group(2)] = number
        if begin == "(?<=" and self.lang == "js" and set(self.groups) - closed and re.search(r"[*+?{]|\\[1-9k]", re.sub(r"\(\?(?:<\w+>|<?[:=!])", "", body[at + 4:self.at])):
            raise _Unlike                                           # (JavaScript goes through this one from its end to its begin)
        if begin in ("(?!", "(?<!"):                                # (what is found in there is forgotten)
            self.groups = {one: how for one, how in self.groups.items() if one in closed}
        if begin in _LOOKS[1:]:
            self.nothing_behind()
        return begin + said + ")", plain, takes and begin not in _LOOKS[1:]


def _strange(text: str) -> bool:
    """Is there a letter in it whose big and small forms are not the same in every language?"""
    return any(len(c.upper()) != 1 or len(c.lower()) != 1 or c.lower().upper() != c.upper() or c.upper().lower() != c.lower() or min(ord(c.upper()), ord(c.lower())) < 128
               for c in set(text) if c > "\x7f")


def compiled(raw: str, lang: str, text: str, letters: Optional[Letters] = None) -> Optional[Pattern]:
    """The pattern /.../i of one of these languages, to be used with this text; None when nothing here finds the same.
    `letters`: how the units of a text are put together to letters, for a pattern that is read letter by letter."""
    sign = raw[:1]
    body, end, flags = raw[1:].rpartition(_CLOSES.get(sign, sign) or "/")
    if lang == "python":                                            # (it is read only to see that it cannot take long)
        try:
            _Reader(body, "ruby", "x" * ("x" in flags), text).read()
            return Pattern(re.compile(body, sum({"i": re.I, "m": re.M, "s": re.S, "x": re.X, "a": re.A}[one] for one in flags)), lang, None) if len(body) <= MOST_PATTERN else None
        except (_Unlike, re.error, ValueError, OverflowError, RecursionError, KeyError):
            return None
    flags = flags.rstrip("\r\n ") if lang == "php" else flags
    if not end or sign.isalnum() or sign in "\\ " or len(body) > MOST_PATTERN or set(flags) - set(_FLAGS[lang]) or "v" in flags and "[" in body or \
            lang == "php" and sign not in _CLOSES and sign in re.sub(r"(?s)\\.", "", body):
        return None
    letters = letters if lang != "ruby" and set(flags) & set("uv") else None
    try:
        body, text = (letters[0](body), letters[0](text)) if letters else (body, text)
        reader = _Reader(body, lang, flags, text)
        said, how, all_letters = reader.read()[0], 0, reader.whole or lang == "js"
        if "i" in flags:
            if all_letters and (_strange(text) or _strange(body)):
                return None
            how = re.I if all_letters else re.I | re.A
        return Pattern(re.compile(said, how), lang, letters)
    except (_Unlike, re.error, ValueError, OverflowError, RecursionError):
        return None


def plain(said: str, lang: str) -> Pattern:
    """A text that is looked for as it is written"""
    return Pattern(re.compile(re.escape(said)), lang, None)


def splits(pattern: Pattern, text: str, most: Optional[int] = None) -> List[Optional[str]]:
    """The parts of a text between the finds, as split gives them. `most`: how many parts at most (JavaScript: how many of them it keeps)"""
    out: List[Optional[str]] = []
    lang, at, parts = pattern.lang, 0, 1
    if not text and lang != "php":
        return [] if lang == "ruby" or pattern.first(text) is not None else [text]
    for m in pattern.each(text):
        if most is not None and 0 < most <= parts and lang != "js":
            break
        if lang != "php" and m.begin == m.end and (m.end == at or lang == "js" and m.end == len(text)):
            continue
        out.append(text[at:m.begin])
        out += [one for one in m.groups[1:] if one is not None or lang == "js"] if lang != "php" else []
        at, parts = m.end, parts + 1
    out.append(text[at:])
    if lang == "js":
        return out[:most] if most is not None and most >= 0 else out
    while lang == "ruby" and not most and out and not out[-1]:
        out.pop()
    return out
