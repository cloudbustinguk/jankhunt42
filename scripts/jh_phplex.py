"""The tokens of a PHP file, as PHP itself makes them: "{$a["k"]}" is one text with code in it, a `?>` in a text ends nothing, and
what stands around <?php ... ?> is no code. One wrong guess here turns the rest of the file inside out: what follows would be read
as a text, and what it calls would be seen by nobody. It runs nothing, and it never fails."""
import re
from typing import Any, Iterator, List, Optional, Tuple

from jh_rubylex import Tok
from jh_texts import as_bytes

_LETTER = r"[A-Za-z_\x80-\U0010ffff]"
_SIGN = r"[\w\x80-\U0010ffff]"
_TOKEN_RE = re.compile(r"""(?P<space>[ \t\r\n]+|(?://|\#(?!\[))(?:(?!\?>)[^\r\n])*|/\*.*?(?:\*/|\Z))|(?P<page>\?>(?:\r?\n)?)|(?P<text>[bB]?(?:["'`]|<<<(?=[ \t]*['"]?%(letter)s)))|
                           \$%(letter)s%(sign)s*|\\?%(letter)s(?:%(sign)s|\\)*|0[xX][0-9a-fA-F_]+|0[bB][01_]+|0[oO][0-7_]+|
                           (?:\d[\d_]*)?\.\d[\d_]*(?:[eE][+-]?\d[\d_]*)?|\d[\d_]*(?:[eE][+-]?\d[\d_]*)?|
                           \.\.\.|\?->|->|::|=>|\*\*=?|\?\?=?|<=>|[=!]==?|<<=|>>=|<>|<=|>=|&&|\|\||\|>|<<|>>|\+\+|--|[-+*/%%.&|^]=|.""" %
                       {"letter": _LETTER, "sign": _SIGN}, re.S | re.X | re.A)
_HERE_RE = re.compile(r"""<<<[ \t]*(['"]?)(%s%s*)\1(?:\r\n|\r|\n)""" % (_LETTER, _SIGN), re.A)
_PLAIN_RE = re.compile(r"'(?:[^'\\]|\\.)*'", re.S)
_STOPS = {'"': re.compile(r'\\.|\{(?=\$)|\$\{|"', re.S), "`": re.compile(r"\\.|\{(?=\$)|\$\{|`", re.S)}
_ENDS = r"(?<![^\r\n])[ \t]*(?P<end>%s%s*)" % (_LETTER, _SIGN)
# what is more than itself in <<<X, where a backslash does not take the end of its line away; and in <<<'X', where it does nothing
_HERE_STOPS_RE = re.compile(r"\\[^\r\n]|\{(?=\$)|\$\{|" + _ENDS, re.A)
_QUIET_STOPS_RE = re.compile(_ENDS, re.A)
_OPENS_RE = re.compile(r"(?i)<\?(?:php(?=[ \t\r\n]|\Z)|=)")
_OPENS_SHORT_RE = re.compile(r"(?i)<\?(?:php\b|=)?")
_STOP_RE = re.compile(r"[ \t\r\n]*\(")                              # __halt_compiler(); and data behind it
SHORT_RE = re.compile(r"(?i)<\?(?!php[ \t\r\n]|php\Z|=)")

MOST_DEEP = 60                                                      # texts in the code of a text in the code of a text
MOST_OPEN = 40                                                      # texts that nothing closes


class Open(Exception):
    """A text that nothing closes"""


class PhpLexer:
    def __init__(self, text: str, short: bool = True) -> None:
        self.text, self.opens = text, _OPENS_SHORT_RE if short else _OPENS_RE
        self.lost = False                                           # is there more in it than this follows?
        self.open = 0
        self.notes: List[Tuple[int, int]] = []                      # where it is no code: comments, and what stands around <?php ... ?>
        self.said: List[Tuple[int, int]] = []                       # where it is the inside of a text

    def page(self, at: int) -> int:
        """Where the code begins behind what is none"""
        m = self.opens.search(self.text, at)
        return m.end() if m else len(self.text)

    def tokens(self, page: bool = False) -> List[Tok]:
        out: List[Tok] = []
        begin = self.page(0) if page else 0
        self.notes.append((0, begin))
        self.code(begin, 0, out)
        return out

    def code(self, at: int, deep: int, out: Optional[List[Tok]] = None) -> int:
        """What stands from here on is code. `deep`: it stands in a text, and a bracket ends it: where?"""
        text, size, level, last = self.text, len(self.text), 0, ""
        nl = sp = True
        while at < size:
            m = _TOKEN_RE.match(text, at)
            if m is None:                                           # (there is no such place: the last sign takes everything)
                break
            word, begin, at, kind = m.group(), at, m.end(), m.lastgroup
            if kind == "space":
                nl, sp = nl or "\n" in word, True
                if word[0] in "/#":
                    self.notes.append((begin, at))
                continue
            if kind == "page":
                if out is not None:
                    out.append(Tok(begin, begin + 1, ";", nl, sp))
                at, nl, sp = self.page(at), True, True
                self.notes.append((begin, at))
                continue
            if kind == "text":
                begin = at = begin + (word[0] in "bB")
                notes, said = len(self.notes), len(self.said)
                try:
                    if self.open < MOST_OPEN:
                        at = self.closed(at, deep)
                except Open:
                    if deep:
                        raise
                    self.open += 1
                    self.lost = self.lost or self.open >= MOST_OPEN
                    del self.notes[notes:], self.said[said:]
                at = at if at > begin else begin + 1
                word = text[begin:at]
            elif deep and word in ("{", "}"):
                level += 1 if word == "{" else -1
                if level < 0:
                    return begin
            elif word.lower() == "__halt_compiler" and last not in ("->", "?->") and _STOP_RE.match(text, at):
                break
            if out is not None:
                out.append(Tok(begin, at, word, nl, sp))
            nl = sp = False
            last = word
        if deep:
            raise Open
        return at

    def closed(self, at: int, deep: int) -> int:
        """Where the text that begins here ends"""
        sign = self.text[at]
        if sign == "'":
            m = _PLAIN_RE.match(self.text, at)
            if m is None:
                raise Open
            self.said.append((at + 1, m.end() - 1))
            return m.end()
        if sign == "<":
            here = _HERE_RE.match(self.text, at)
            if here is None:
                return at + 3                                       # (<<< that begins nothing)
            return self.behind(here.end(), _QUIET_STOPS_RE if here.group(1) == "'" else _HERE_STOPS_RE, deep, here.group(2))
        return self.behind(at + 1, _STOPS[sign], deep)

    def behind(self, at: int, stops: "re.Pattern[str]", deep: int, name: str = "", holes: Optional[List[Tuple[int, int, int]]] = None) -> int:
        """Where a text ends of which the inside begins here. `name`: it ends with a line that begins with this. `holes`: is told where
        code stands in it: from its sign, the code, to"""
        text, begin = self.text, at
        while True:
            m = stops.search(text, at)
            if m is None:
                raise Open
            word, at = m.group(), m.end()
            if name and m.lastgroup:                                # (a line that begins with a word)
                if m.group("end") == name:
                    self.said.append((begin, m.start()))
                    return at
            elif word in ('"', "`"):
                self.said.append((begin, m.start()))
                return at
            elif word[0] != "\\":
                self.said.append((begin, at))
                if deep >= MOST_DEEP:
                    self.lost = True
                    raise Open
                end = self.code(at, deep + 1)
                if holes is not None:
                    holes.append((m.start(), at, end))
                begin, at = end, end + 1

    def parts(self) -> Tuple[int, int, List[Tuple[int, int, int]]]:
        """Of a whole text "...", `...` or <<<X: where its inside begins and ends, and where code stands in it"""
        word = self.text
        holes: List[Tuple[int, int, int]] = []
        if word[0] != "<":
            return 1, self.behind(1, _STOPS[word[0]], 0, "", holes) - 1, holes
        here = _HERE_RE.match(word)
        assert here is not None
        begin = here.end()
        end = self.behind(begin, _QUIET_STOPS_RE if here.group(1) == "'" else _HERE_STOPS_RE, 0, here.group(2), holes) - len(here.group(2))
        return begin, end, holes


def views(text: str) -> Tuple[List[Tuple[int, int]], List[Tuple[int, int]]]:
    """Where the text is code, and where it is code or a text that is written in it: from and to, in their order. Where <? stands,
    that is so for a PHP that takes it for the beginning of code, or for one that does not."""
    code: List[Tuple[int, int]] = []
    kept: List[Tuple[int, int]] = []
    for short in (True, False)[:1 + bool(SHORT_RE.search(text))]:
        lexer = PhpLexer(text, short)
        lexer.tokens(True)
        for out, spans in (code, lexer.notes + lexer.said), (kept, lexer.notes):
            at = 0
            for a, b in sorted(spans) + [(len(text), len(text))]:
                if a > at:
                    out.append((at, a))
                at = max(at, b)
    return sorted(code), sorted(kept)


_ESCAPE_RE = re.compile(r"""\\(?:((?:[xX][0-9a-fA-F]{1,2}|[0-7]{1,3})(?:\\(?:[xX][0-9a-fA-F]{1,2}|[0-7]{1,3}))*)|u\{([0-9a-fA-F]+)\}|(.))""", re.S)
_BYTE_RE = re.compile(r"[xX]([0-9a-fA-F]{1,2})|([0-7]{1,3})")
_ESCAPES = {"n": "\n", "t": "\t", "r": "\r", "e": "\x1b", "f": "\f", "v": "\v", "\\": "\\", "$": "$"}


def unescaped(text: str, quote: str = '"') -> str:
    """What "a\\tb" says, a sign for each byte. `quote`: the sign that it stands in, which a backslash stands before: none in <<<X"""
    def one(m: "re.Match[str]") -> str:
        numbers, letter, sign = m.groups()
        if numbers:
            return "".join(chr(int(a, 16) if a else int(b, 8) & 255) for a, b in _BYTE_RE.findall(numbers))
        if letter:
            code = int(letter, 16)
            return as_bytes(chr(code)) if code < 0x110000 else m.group()
        return _ESCAPES[sign] if sign in _ESCAPES else sign if sign == quote else "\\" + sign
    return _ESCAPE_RE.sub(one, text) if "\\" in text else text


def lines(text: str, begin: int, end: int, holes: List[Tuple[int, int, int]]) -> Iterator[Tuple[str, Any]]:
    """What stands in <<<X, without what its last line stands to the right in every line: ("said", text) and ("hole", place)"""
    last = max(text.rfind("\n", 0, end), text.rfind("\r", 0, end)) + 1
    margin = end - last
    stop = max(begin, last - 1 - (text[last - 2:last] == "\r\n")) if last > begin else begin
    cut = re.compile(r"(\A|\r\n?|\n)[ \t]{1,%d}" % margin) if margin else None
    at, first = begin, True
    for hole in holes + [(stop, stop, stop)]:
        said = text[at:hole[0]]
        if cut is not None:
            said = cut.sub(lambda m: m.group(1) if first or m.group(1) else m.group(), said)
        yield "said", said
        if hole[0] < stop or hole[2] > hole[1]:
            yield "hole", hole
        at, first = hole[2] + 1, False
