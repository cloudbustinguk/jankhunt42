"""What a few harmless programs of a shell print, worked out by functions of our own: echo, printf, cat, rev, tac, tr, cut, sed, base64 -d ...

Only programs that print their arguments, or change the text they are given, and only the options that are followed exactly. For anything
else the answer is None: nobody can say. Nothing is run and no file is read."""
from __future__ import annotations

import base64
import binascii
import functools
import hashlib
import math
import re
import zlib
from typing import Any, Callable, Dict, List, Match, NamedTuple, Optional, Sequence, Set, TYPE_CHECKING, Tuple, TypeVar

import jh_sed
from jh_sed import MACHINE, Refuses, of

if not TYPE_CHECKING:
    re = jh_sed.of_a_shell               # (a letter, a digit and a blank: those of ASCII, as they are to a shell)

# Marks in a text that a shell makes: they stand for what is not known, and never get into what a report shows
HOLE = "\0"                         # what nobody can know, as a part of a text
HIDDEN = "\2"                       # made of constants alone, by a program that is not followed
SPLIT = "\3"                        # between two items of "$@": a word of a command ends here and the next begins, whatever IFS is
BROUGHT = "\5"                      # what curl or wget prints
_PARTS_AT = 0x10F000                # and so much above a sign of IFS: a text that stands in no quotes is parted into words at it
_QUOTED_AT = 0x10F800               # and so much above one that stands in quotes, where others part words
EMPTY = "\U0010FF01"                # quotes with nothing in them: that is a word, if nothing else stands beside them
BRACED = "\U0010FF02"               # between two of the words that {a,b} makes
HOMELY = "\U0010FF03"               # the folder that ~ names, where no line of the script says which that is: a path, and a report shows the ~
OF_OTHERS = "\U0010FF04"            # the same of the user whose name stands behind it (~kim), if there is one
STARTED = OF_OTHERS + "+"           # and the folder where the script began: what $PWD is there, as a name of a file begins with it. ($PWD/w behind cd w)
HOMES_RE = re.compile("\U0010FF03|\U0010FF04[\\w.+-]*")
_AT_HOME = "/root"                  # the usual one
_HOME_AGAIN_RE = re.compile(r"(?<![^:=,;\s\"'])/root(?![^/:,;\s\"'])")
PARTED_RE = re.compile("[\3\U0010F000-\U0010F7FF\U0010FF02]")
_BORDER_RE = re.compile("[\3\U0010FF02]")
_BLANKS = BLANKS = "\U0010F020\U0010F009\U0010F00A"                  # the marks of blank, tab and line end
ENDS_WORD_RE = re.compile("[%s]*[\U0010F000-\U0010F008\U0010F00B-\U0010F01F\U0010F021-\U0010F7FF][%s]*|[%s]+" % (_BLANKS, _BLANKS, _BLANKS))
_WORD_MARK_RE = re.compile("[\3\U0010F000-\U0010FEFF\U0010FF01\U0010FF02]")
_QUOTE_MARK_RE = re.compile("[\U0010F800-\U0010FEFF\U0010FF01]")
_BESIDE_RE = re.compile("[^\3\U0010F000-\U0010F7FF\U0010FF02]+")
_STANDS_AT = 0x10EF00               # the signs 2 to 5 of a script stand so much higher in here, as they are marks
_BYTES_AT = 0x10EE00                # a byte from 0x80 on that is a part of no letter stands so much higher in here, for as long as programs hand it on
ZERO = chr(_BYTES_AT)               # and so does the byte 0: a program hands it on, and no shell keeps one in a word
_MISTAKEN_RE = re.compile("[\2-\5\ufffd\U0010EE00-\U0010FFFF]")
NO_LETTER_RE = re.compile("[\U0010EE80-\U0010EEFF]")
_NO_LETTERS_RE = re.compile("[\U0010EE80-\U0010EEFF]+")
BEYOND_RE = re.compile("[\x80-\U0010EDFF\U0010EE80-\U0010EEFF]")   # a letter beyond ASCII, or such a byte: one sign to one machine, several to another
_HIGH_RE = re.compile("[\x80-\xff]+")
_NO_TEXT_RE = re.compile("[\udc80-\udcff]")
LONGEST = 65_536                    # characters of a text that is printed
DIFFERS: Set[str] = set()           # on which of the other machines something came to something else, since somebody emptied it
_T = TypeVar("_T")


class Said(NamedTuple):
    """What a program prints (None: nobody can say), and the number that it ends with (0: all went well; None: nobody can say). `refused`: it takes none
    of that, and prints nothing whatever stands on its input"""

    text: Optional[str]
    status: Optional[int] = 0
    refused: bool = False


def compared(does: Callable[[], _T]) -> _T:
    """What that comes to on the machine of this run. On which of the others it comes to something else, is noted"""
    jh_sed.ASKED.clear()
    here = does()
    if not MACHINE[0]:
        for other in sorted(jh_sed.ASKED):
            MACHINE[0] = other
            try:
                if does() != here:
                    DIFFERS.add(other)
            finally:
                MACHINE[0] = ""
    return here



def beyond(text: str) -> str:
    """A text that is longer than is followed: made of what was known, it is one that the shell knows and this reader does not"""
    return HOLE if HOLE in text or BROUGHT in text else HIDDEN


def parting(c: str) -> str:
    """The mark for a sign of IFS in a text that stands in no quotes: words are parted there"""
    return chr(_PARTS_AT + ord(c)) if ord(c) < 0x800 else SPLIT


def quoting(c: str) -> str:
    """And for one that stands in quotes, where others part words"""
    return chr(_QUOTED_AT + ord(c)) if ord(c) < 0x700 else c


@functools.lru_cache(maxsize=64)
def _parting_of(by: str) -> Dict[int, str]:
    return {ord(c): parting(c) for c in by}


@functools.lru_cache(maxsize=64)
def _quoting_of(by: str) -> Dict[int, str]:
    return {ord(c): quoting(c) for c in by}


def marked_at(text: str, by: str) -> str:
    """A text that stands in no quotes, where IFS is `by`. (By a table, and not sign by sign: it is asked for each piece of each word)"""
    if not by.isascii() and not text.isascii() and BEYOND_RE.search(by) is not None and BEYOND_RE.search(text) is not None:
        return HIDDEN                                               # (one shell parts it at that letter, another at each of its bytes, wherever one stands)
    if not text.isascii() and not set(by).isdisjoint(_AT_HOME) and HOMES_RE.search(text) is not None:
        text = at_home(text)
    return text.translate(_parting_of(by)) if any(c in text for c in by) else text


PATTERN_SIGNS = "*?[]\\-!^"          # those that say something in a word that stands for the names of files


def signs_of(word: str) -> List[Tuple[str, bool]]:
    """The letters of a word in which what stood in quotes is marked, each with: did it stand there?"""
    return [(unparted(c), ord(c) >= _QUOTED_AT) for c in word if c != EMPTY]


def quoted_at(text: str, by: str) -> str:
    """And one that stands in quotes"""
    return text.translate(_quoting_of(by))


def _as_it_stood(m: Match[str]) -> str:
    c = m.group()
    return "" if c == EMPTY else " " if c in (SPLIT, BRACED) else chr(ord(c) - (_PARTS_AT if ord(c) < _QUOTED_AT else _QUOTED_AT))


def unparted(text: str) -> str:
    """The text where nobody parts words: with the signs that stood in it"""
    if text.isascii():
        return text.replace(SPLIT, " ") if SPLIT in text else text
    return _WORD_MARK_RE.sub(_as_it_stood, text)


@functools.lru_cache(maxsize=8)                                      # (here and below: a script may take a long text apart at thousands of places)
def _unquoted(text: str) -> str:
    return _QUOTE_MARK_RE.sub(_as_it_stood, text)


def unquoted(text: str) -> str:
    """The text with the signs that stood in quotes; where words are parted stays marked"""
    return text if text.isascii() else _unquoted(text)


def words_in(text: str, marks: bool = False) -> List[str]:
    """The words that a shell makes of a text. Blanks count together; any other sign of IFS ends a word each time, with the blanks around it: where
    two of them stand side by side an empty word is between them, and none behind the last. `marks`: with those of what stood in quotes"""
    if text.isascii() and SPLIT not in text:
        return [text] if text else []
    out: List[str] = []
    for some in _BORDER_RE.split(text):
        some = some.lstrip(_BLANKS)
        if some:
            words = ENDS_WORD_RE.split(some)
            words = words if words[-1] else words[:-1]
            out += words if marks else map(unparted, words)
    return out


def at_home(text: str) -> str:
    """The text with the usual path in the place of ~, for whoever looks at its letters. (Which one that of somebody else is, nobody knows)"""
    return text if text.isascii() else HOMES_RE.sub(lambda m: _AT_HOME if m.group() == HOMELY else HOLE, text)


def of_others(text: str) -> str:
    """The text for a program that looks at its letters: which path the home of somebody else is, or the folder where the script began, nobody knows"""
    return text if text.isascii() else HOMES_RE.sub(lambda m: m.group() if m.group() == HOMELY else HOLE, text)


def homely(text: str) -> str:
    """And back: a path that begins there is shown with the ~"""
    return _HOME_AGAIN_RE.sub(HOMELY, text) if _AT_HOME in text else text


def as_written(text: str) -> str:
    """As a report shows it"""
    return text if text.isascii() else text.replace(HOMELY, "~").replace(OF_OTHERS, "~")


def tidied(text: str) -> str:
    """Without the marks of empty quotes beside which something else stands"""
    return _BESIDE_RE.sub(lambda m: m.group().replace(EMPTY, "") or EMPTY, text)


def parts_of(line: str, most: int) -> List[str]:
    """What read makes of a line in which the signs of IFS are marked: a word for each of so many names, and the last of them takes the rest.
    0: all the words, for an array"""
    if not most:
        return words_in(line)
    out, rest = [], line.lstrip(_BLANKS)
    while len(out) < most - 1 and rest:
        m = ENDS_WORD_RE.search(rest)
        out.append(rest[:m.start()] if m else rest)
        rest = rest[m.end():] if m else ""
    m = ENDS_WORD_RE.search(rest)                                   # (one word is left, and what ends it: then without that)
    out.append(rest[:m.start()] if m and m.end() == len(rest) else rest.rstrip(_BLANKS))
    return [unparted(one) for one in out]


_HEX = r"x[0-9a-fA-F]{1,2}|u[0-9a-fA-F]{1,4}|U[0-9a-fA-F]{1,8}"
_ESCAPES = {"$": re.compile(r"\\(%s|[0-7]{1,3}|c\\\\|c.|.)" % _HEX, re.S),                                # $'\143'
            "printf": re.compile(r"\\(%s|[0-7]{1,3}|.)" % _HEX, re.S),
            "%b": re.compile(r"\\(%s|0[0-7]{0,3}|[1-7][0-7]{0,2}|.)" % _HEX, re.S),                 # and echo without -e, in the simpler shells
            "echo": re.compile(r"\\(%s|0[0-7]{0,3}|.)" % _HEX, re.S),
            "dash": re.compile(r"\\(0[0-7]{0,3}|[1-7][0-7]{0,2}|.)", re.S),                          # echo and %b of dash; and its printf
            "dash printf": re.compile(r"\\([0-7]{1,3}|.)", re.S),
            "ash": re.compile(r"\\(x[0-9a-fA-F]{1,2}|0[0-7]{0,3}|[1-7][0-7]{0,2}|.)", re.S),         # echo -e and %b of busybox; and its printf
            "ash $": re.compile(r"\\(x[0-9a-fA-F]{1,2}|[0-7]{1,3}|.)", re.S),
            "ash printf": re.compile(r"\\(x[0-9a-fA-F]{1,2}|[0-7]{1,3}|.)", re.S),
            "program": re.compile(r"\\(x[0-9a-fA-F]{1,2}|0[0-7]{0,3}|[1-7][0-7]{0,2}|.)", re.S),                 # echo -e, where it is a program; %b of printf
            "program %b": re.compile(r"\\(x[0-9a-fA-F]{1,2}|0[0-7]{0,3}|[1-7][0-7]{0,2}|.)", re.S),              # where that is one; and what stands before
            "program printf": re.compile(r"\\(x[0-9a-fA-F]{1,2}|[0-7]{1,3}|.)", re.S)}
_SIGNS = {"n": "\n", "t": "\t", "r": "\r", "e": "\x1b", "E": "\x1b", "a": "\a", "b": "\b", "f": "\f", "v": "\v", "\\": "\\"}
_END = "\U0010fffe"                 # \c: nothing behind it is printed


def _sign(n: int) -> str:
    """The sign with this number. (Some of them are marks in here: in their place stands one that means nothing, each time the same)"""
    return ZERO if not n else chr(_STANDS_AT + n) if 2 <= n <= 5 else chr(n) if not 0xD800 <= n < 0xE000 and n < _BYTES_AT else "\ufffd"


def _byte(n: int) -> str:
    """The sign that an escape for one byte makes. From 0x80 on that is a byte, and no letter by itself"""
    return _sign(n) if n < 0x80 else chr(_BYTES_AT + n)


def of_bytes(raw: bytes) -> str:
    """The text that these bytes are. A byte that is a part of no letter stays that byte"""
    text = re.sub("[\0\2-\5]", lambda m: _sign(ord(m.group())), raw.decode("utf-8", "surrogateescape"))
    return text if text.isascii() else _NO_TEXT_RE.sub(lambda m: chr(_BYTES_AT - 0xDC00 + ord(m.group())), text)


def renewed(text: str) -> str:
    """What was put side by side: bytes that were a part of no letter can be one now"""
    if text.isascii() or NO_LETTER_RE.search(text) is None:
        return text
    return _NO_LETTERS_RE.sub(lambda m: of_bytes(bytes(ord(c) - _BYTES_AT for c in m.group())), text)


def no_bytes(text: str) -> str:
    """A text that the programs let go of, to be a word of the script: a byte in it that is a part of no letter is not followed any further, and
    a byte 0 is gone"""
    text = text.replace(ZERO, "")
    if text.isascii() or NO_LETTER_RE.search(text) is None:
        return text
    return NO_LETTER_RE.sub(HIDDEN, renewed(text))


@functools.lru_cache(maxsize=8)
def _by_byte(text: str) -> str:
    return BEYOND_RE.sub(lambda m: chr(ord(m.group()) - _BYTES_AT) if m.group() >= "\U0010EE80" else m.group().encode("utf-8", "surrogatepass").decode("latin-1"), text)


def by_byte(text: str) -> str:
    """Each byte of it as one sign. (A mark of this reader is no sign of the text, and stays what it is)"""
    return text if text.isascii() else _by_byte(text)


def _in_bytes(text: str) -> bytes:
    """And the bytes themselves"""
    signs = {ZERO: "\0", **{chr(_STANDS_AT + n): chr(n) for n in range(2, 6)}}
    return "".join(signs.get(c, c) for c in by_byte(text)).encode("latin-1")


@functools.lru_cache(maxsize=8)
def _by_letter(text: str) -> str:
    return _HIGH_RE.sub(lambda m: of_bytes(m.group().encode("latin-1")), text)


def by_letter(text: str) -> str:
    """And back: bytes that make a letter are that letter, and one that makes none is still that byte"""
    return text if text.isascii() else _by_letter(text)


def either_way(text: str, does: Callable[[str], str]) -> str:
    """What becomes of a text where its signs are counted. A letter beyond ASCII is one sign to one machine, and each of its bytes is one to
    another: where both come to the same, that is it; ValueError where they do not"""
    out = does(text)
    if not text.isascii() and BEYOND_RE.search(text) is not None and by_letter(does(by_byte(text))) != out:
        raise ValueError
    return out


def unmistaken(text: str) -> str:
    """A text from outside: no sign of it is one of the marks. (A sign that stands for a byte nobody could read, or one that this reader has no
    place for, is not followed)"""
    return _MISTAKEN_RE.sub(lambda m: _sign(ord(m.group())) if m.group() < "\6" else HIDDEN, text) if _MISTAKEN_RE.search(text) else text


def _while_a_byte(digits: str) -> Tuple[int, str]:
    """busybox reads the digits of \\ooo for as long as the number is that of one byte: the number, and the digits that are left"""
    n = i = 0
    while i < len(digits) and n * 8 + int(digits[i]) < 256:
        n, i = n * 8 + int(digits[i]), i + 1
    return n, digits[i:]


def escaped(said: str, how: str = "$") -> str:
    """The text that is written with these escapes, in $'...', by echo -e, by printf"""
    def one(m: Match[str]) -> str:
        x = m.group(1)
        if how[:8] == "program ":
            if x in ("u", "U", "x") or x == "c" and how[8:] == "%b" and of("rust"):
                raise ValueError                                    # (a letter beyond ASCII; \\x and no number; and \\c, which is not the end to each of them)
            if x == '"' or x == "c":
                return x.replace("c", _END)
        if how == "program" and x in ("u", "U", '"') and of("rust"):
            raise ValueError
        if x[0] == "x" and len(x) > 1:
            n = int(x[1:], 16)
            return "" if n == 0 and how == "ash $" else _byte(n)    # ($'\x00' is nothing at all to busybox)
        if x[0] in "uU" and len(x) > 1:                             # (the letter with that number: a machine that has none writes what it likes)
            return _sign(int(x[1:], 16)) if int(x[1:], 16) < 0x80 else HIDDEN
        if x[0] in "01234567" and (how != "echo" or x[0] == "0"):    # (echo -e '\150' is no sign to bash: '\0150' is)
            if how[:3] != "ash":
                return _byte(int(x, 8) & 0xff)
            n, left = _while_a_byte(x[1:] if how == "ash" and x[0] == "0" and len(x) > 1 else x)
            return ("" if n == 0 else _byte(n)) if how == "ash $" else _byte(n) + left             # (the digit that is too much: gone in $'...', a digit elsewhere)
        if x == "E" and how[:3] in ("das", "ash", "pro") or how == "ash $" and x in ("e", "c", "?"):
            return "\\" + x
        if x[0] == "c" and how not in ("printf", "dash printf"):
            if how != "$":
                return _END
            return "\\c" if len(x) < 2 else HIDDEN if not x[1].isascii() else _sign(0x7f if x[1] == "?" else ord(x[1].upper()) & 0x1f)
        if x in "'\"?" and how in ("$", "printf", "ash $"):
            return x
        return _SIGNS.get(x, "\\" + x)
    said = _ESCAPES[how].sub(one, said)
    return renewed(said.partition(ZERO)[0] if how == "$" else said)


# ---------------------------------------------------------------------------------------------------------------------------
# $((...))
# ---------------------------------------------------------------------------------------------------------------------------

_IN_INDEX_RE = re.compile(r"""[\[\]]|\\.|'[^']*'|"(?:[^"\\]|\\.)*\"""", re.S)
_BRACKETS_RE = re.compile(r"[\[\]]")


def end_of_index(text: str, at: int) -> int:
    """text[at] is the [ of a[...]: where the ] of it stands, however many of them stand one in the other; -1: nowhere. In quotes and behind a \\ they
    are signs like any others"""
    deep = 0
    for m in _IN_INDEX_RE.finditer(text, at):
        if m.group() == "[":
            deep += 1
        elif m.group() == "]":
            deep -= 1
            if not deep:
                return m.start()
    return -1


def _ends_of(text: str) -> Dict[int, int]:
    """The same for each [ of a sum: where its ] stands. (There the quotes are gone)"""
    out: Dict[int, int] = {}
    opened: List[int] = []
    for m in _BRACKETS_RE.finditer(text):
        if m.group() == "[":
            opened.append(m.start())
        elif opened:
            out[opened.pop()] = m.start()
    return out


_SUM_RE = re.compile(r"[ \t\n]*(?:([0-9][0-9A-Za-z_#@]*)|([A-Za-z_][A-Za-z0-9_]*)|"                 # (a number: a digit and all behind it)
                     r"(<<=|>>=|\*\*|<<|>>|<=|>=|==|!=|&&|\|\||\+\+|--|[-+*/%&|^]=|[-+*/%<>&|^~!?:()=,]))")
_SIMPLE_RE = re.compile(r"0[xX][0-9a-fA-F]+|0[0-7]*|[1-9][0-9]*")
_LARGEST = (1 << 63) - 1
_NAME_AT_RE = re.compile(r"[ \t\n]*[A-Za-z_]")
_SUM_ITEM_RE = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)\[(.*)\]\Z", re.S)
_NAMES_IN_IT_RE = re.compile(r"(?:(?:\+\+|--)[ \t\n]*)?(?<![A-Za-z0-9_#])([A-Za-z_][A-Za-z0-9_]*)")
_SETS_IT_RE = re.compile(r"[ \t\n]*(?:\+\+|--|(?:<<|>>|[-+*/%&|^])?=(?!=))")
_CERTAINLY_NONE = "@.;{}#'\"\\[]"     # what is no sign of a sum to any shell (and a bracket stands only right behind a name)
_SETS = frozenset(("=", "+=", "-=", "*=", "/=", "%=", "<<=", ">>=", "&=", "|=", "^="))
_LEVELS = (("||",), ("&&",), ("|",), ("^",), ("&",), ("==", "!="), ("<", ">", "<=", ">="), ("<<", ">>"), ("+", "-"), ("*", "/", "%"))
_DOES: Dict[str, Callable[[int, int], int]] = {
    "||": lambda a, b: int(bool(a or b)), "&&": lambda a, b: int(bool(a and b)), "|": lambda a, b: a | b, "^": lambda a, b: a ^ b, "&": lambda a, b: a & b,
    "==": lambda a, b: int(a == b), "!=": lambda a, b: int(a != b), "<": lambda a, b: int(a < b), ">": lambda a, b: int(a > b), "<=": lambda a, b: int(a <= b),
    ">=": lambda a, b: int(a >= b), "<<": lambda a, b: a << (b & 63), ">>": lambda a, b: a >> (b & 63), "+": lambda a, b: a + b, "-": lambda a, b: a - b,
    "*": lambda a, b: a * b, "/": lambda a, b: abs(a) // abs(b) * (1 if (a < 0) == (b < 0) else -1), "%": lambda a, b: abs(a) % abs(b) * (1 if a >= 0 else -1)}


class NotKnown(Exception):
    """Nobody knows what the sum comes to (a ValueError says: no shell takes it)"""


class TooMuch(NotKnown):
    """A shell knows what it comes to: it is only too long or too deep to be worked out here"""


class Ends(Exception):
    """The sum in a[...] is one that no shell takes: there a shell ends"""


class Names:
    """What a sum asks of the one who holds the names. `look`: the text that a name holds, or NotKnown. `put`: the sum sets a name, to None where nobody
    knows the number; not `sure`: nobody knows whether it is set at all. `is_table`: does the array have names for keys? `spot`: where a[key] is, HOLE
    where nobody knows, and None where there is no such place (a[-9] of three). `opened`: what stands in a[$b] once the shell has filled it in, which
    runs what stands in a[$(c)]; or NotKnown. `simple`: a sum of dash, which knows no ++, --, ** and no comma, no 16#1f, and no sum in a name.
    `both`: a sum of busybox, which works out both sides of && and || whatever the first one says"""

    def __init__(self, look: Callable[[str], str] = lambda name: "", put: Callable[[str, Optional[int], bool], None] = lambda name, value, sure: None,
                 is_table: Callable[[str], bool] = lambda name: False,
                 spot: Callable[[str, int], Optional[str]] = lambda name, key: str(key) if key >= 0 else HOLE,
                 opened: Optional[Callable[[str], str]] = None, simple: bool = False, both: bool = False) -> None:
        self.look, self.put, self.is_table, self.spot, self.opened, self.simple, self.both = look, put, is_table, spot, opened, simple, both


def number(said: str) -> int:
    """16#63, 0x63, 0143, 99"""
    sign, said = (-1, said[1:]) if said[:1] == "-" else (1, said)
    base, mark, digits = said.partition("#")
    if len(said) > 400:
        raise TooMuch
    if mark:
        by, out = jh_sed.plain_number(base), 0
        if not 2 <= by <= 64 or not digits:
            raise ValueError
        for c in digits:
            n = ord(c) - 48 if jh_sed.plain_digits(c) else 62 if c == "@" else 63 if c == "_" else int(c, 36) + (26 if c.isupper() and by > 36 else 0)
            if n >= by:
                raise ValueError
            out = out * by + n
        return sign * out
    if not said.isascii() or "_" in said or said.strip() != said:  # (int() reads blanks around a number, a _ in it and the digits of every script)
        raise ValueError
    if said[:2] in ("0x", "0X"):                                    # (0x alone is 0 to a shell)
        return sign * (int(said[2:], 16) if said[2:] else 0)
    return sign * (int(said, 8) if said[:1] == "0" and said != "0" else int(said))


def _round(n: int) -> int:
    n &= 0xffffffffffffffff
    return n - (1 << 64) if n >> 63 else n


def sets_of(text: str) -> List[str]:
    """The names that a sum can set: a = 1, a += 1, a++, --a. Of an array, nobody says which item: a[i++] = 1 is a[?], and i"""
    out, ends, taken = [], _ends_of(text), set()                    # type: List[str], Dict[int, int], Set[int]
    for m in _NAMES_IN_IT_RE.finditer(text):
        end = m.end()
        sets = _SETS_IT_RE.match(text, ends[end] + 1 if end in ends else end)
        if sets is not None:
            taken.update((sets.end() - 1, sets.end() - 2))          # (a++ +b: that sign belongs to the a)
        elif m.start() == m.start(1) or m.start() in taken or m.start() + 1 in taken:
            continue
        out.append(m.group(1) + ("[" + HOLE + "]" if text[end:end + 1] == "[" and (sets is None or end in ends) else ""))
    return list(dict.fromkeys(out))


class _Sum:
    """$((1 + 2 * a)), read as a shell reads it: with numbers of 64 bits; one token ahead, where a number that is none and a name that holds no sum are
    refused when they are read; and what stands behind a decided && or || or ?: is read, and not worked out. A number that nobody knows is None. What
    is perhaps worked out and perhaps not (behind a number that nobody knows) sets its names to None."""

    def __init__(self, text: str, outer: Optional["_Sum"], names: Names) -> None:
        self.names = names
        self.root: _Sum = outer.root if outer else self
        self.puts = 0                                               # (of the outermost one) how often a name was set
        self.stack: List[Tuple[str, int]] = []                      # (of the outermost one) the names that are being worked out, and the puts then
        self.deep: int = outer.deep + 1 if outer else 0
        self.quiet: int = outer.quiet if outer else 0               # inside of what is certainly not worked out
        self.maybe: int = outer.maybe if outer else 0               # inside of what is perhaps worked out
        self.unsure = False                                         # (of the outermost one) can the shell have refused it on the way?
        self.nest = 0                                               # brackets and signs, one in the other
        self.at = -1
        self.held: Optional[int] = 0                                # what the token at hand is worth
        self.name_at = -1                                           # the token of a name, left as it is: an = can stand behind it
        self.places: Dict[int, str] = {}                            # a[i + 1] is a[3]: worked out once
        self.tokens: List[Tuple[str, str]] = []
        if self.deep > 20 or len(text) > 400:
            raise TooMuch
        at, ends = 0, _ends_of(text) if "[" in text else {}
        while True:
            m = _SUM_RE.match(text, at)
            if m is None:
                rest = text[at:].strip(" \t\n")
                if rest:                                            # (no token of a sum)
                    self.tokens.append(("x", rest[0]))
                break
            kind, said = ("n", m.group(1)) if m.group(1) else ("v", m.group(2)) if m.group(2) else ("s", m.group(3))
            at = m.end()
            if kind == "v" and at in ends:                          # (a[b[c[1]]]: as deep as they like)
                said, at = text[m.start(2):ends[at] + 1], ends[at] + 1
            if kind == "s" and said in ("++", "--") and not (self.tokens and self.tokens[-1][0] == "v") and _NAME_AT_RE.match(text, at) is None:
                said, at = said[0], at - 1                          # (5 +++a is 5 + ++a: only behind a name or before one is ++ one sign)
            if names.simple and kind != "v":
                if said in ("++", "--"):                            # (++a is +(+a) there, and a stays)
                    said, at = said[0], at - 1
                elif said in ("**", ",") or kind == "n" and _SIMPLE_RE.fullmatch(said) is None:
                    kind, said = "x", ";"
            self.tokens.append((kind, said))
        self.tokens += [("s", ""), ("s", "")]
        self.read()

    def tok(self) -> Tuple[str, str]:
        return self.tokens[self.at]

    def read(self) -> None:
        """The next token. A shell says no to it at once, and works out a name at once (after a look at what follows it)"""
        self.at += 1
        kind, said = self.tokens[self.at]
        if kind == "x":
            raise ValueError if said in _CERTAINLY_NONE else NotKnown
        if kind == "n":
            self.held = min(number(said), _LARGEST) if self.names.simple else _round(number(said))     # (the numbers of a shell go round)
        elif kind == "v":
            i = self.at + 1
            while self.tokens[i][0] == "v":
                i += 1
            if self.tokens[i][0] == "x":
                raise ValueError if self.tokens[i][1] in _CERTAINLY_NONE else NotKnown
            if self.tokens[i][0] == "n":
                number(self.tokens[i][1])
            if self.quiet or self.tokens[self.at + 1] == ("s", "=") and self.tokens[self.at - 1] not in (("s", "++"), ("s", "--")):
                self.held = 0
            else:
                self.held = self.worth(self.place(self.at))

    def inner(self, text: str, ends: bool = False) -> Optional[int]:
        """A sum inside of this one: what a name holds, and what stands in a[...] (where a sum that no shell takes ends the shell)"""
        try:
            return _Sum(text, self, self.names).whole()
        except (ValueError, ZeroDivisionError):
            if self.maybe:
                self.root.unsure = True                             # (if it is worked out at all, the shell refuses it)
                return None
            if ends:
                raise Ends from None
            raise
        except NotKnown:
            self.root.unsure = True
            for name in sets_of(text):                              # (whatever it sets is not known any more)
                self.root.puts += 1
                self.names.put(name, None, False)
            return None

    def worth(self, name: str) -> Optional[int]:
        """What a name comes to: the sum that it holds. (A name with no place, a[-9] of three, comes to 0.)"""
        if not name:
            return 0
        root = self.root
        try:
            text = self.names.look(name)
        except NotKnown:
            return None
        if self.names.simple:
            text = text.strip(jh_sed.C_BLANKS)                      # (dash: strtoimax, and the blanks of C behind the number)
            if text and _SIMPLE_RE.fullmatch(text.lstrip("+-")) is None:
                raise ValueError
            return 0 if not text else -min(number(text[1:]), _LARGEST + 1) if text[0] == "-" else min(number(text.lstrip("+")), _LARGEST)
        if (name, root.puts) in root.stack:                         # a=a: it goes round for ever, and that the shell refuses
            if not self.maybe:
                raise ValueError
            root.unsure = True
            return None
        root.stack.append((name, root.puts))
        try:
            return self.inner(text)
        finally:
            root.stack.pop()

    def place(self, at: int) -> str:
        """The name at this token; a[i + 1] is a[3], worked out once. No text at all: there is no such place"""
        said = self.places.get(at)
        if said is None:
            said = self.tokens[at][1]
            m = _SUM_ITEM_RE.match(said)
            if m and (not m.group(2) or m.group(2) in ("@", "*") and not self.names.is_table(m.group(1))):
                said = ""                                           # a[], a[@]: no such place, the shell says, and takes a 0 for it
            elif m and not self.names.is_table(m.group(1)):
                inside = m.group(2)
                if "$" in inside or "`" in inside or '"' in inside:  # a[$(b)], also where it is the text that a name holds: the shell fills it in
                    if self.names.opened is None:
                        raise NotKnown
                    inside = self.names.opened(inside)
                key = self.inner(inside, True) if inside.strip(" \t\n") else 0         # (a[ ] is a[0], and so is a[$nothing] in let)
                where = HOLE if key is None else self.names.spot(m.group(1), key)
                said = "" if where is None else "%s[%s]" % (m.group(1), where)
            self.places[at] = said
        return said

    def set(self, at: int, value: Optional[int]) -> None:
        """The name at this token is set, where the sum is worked out"""
        if not self.quiet:
            name = self.place(at)
            if name:
                sure = not self.maybe and not self.root.unsure
                self.root.puts += 1
                self.names.put(name, value if sure else None, sure)

    def does(self, sign: str, a: Optional[int], b: Optional[int]) -> Optional[int]:
        """a + b, and what a shell refuses of it"""
        if sign in ("/", "%") and not self.quiet:
            if b is None:
                self.root.unsure = True                             # (it can be 0)
            elif b == 0:
                if not self.maybe:
                    raise ZeroDivisionError
                self.root.unsure = True
                return None
        if a is None or b is None:
            return None
        return _round(_DOES[sign](a, b or 1) if sign in ("/", "%") else _DOES[sign](a, b))

    def whole(self) -> Optional[int]:
        if self.tok() == ("s", ""):                                 # (nothing is 0)
            return 0
        out = self.comma()
        if self.tok() != ("s", ""):
            raise ValueError
        return out

    def comma(self) -> Optional[int]:
        out = self.assign()
        while self.tok() == ("s", ","):
            self.read()
            out = self.assign()
        return out

    def assign(self) -> Optional[int]:
        out = self.choice()
        kind, sign = self.tok()
        if kind == "s" and sign in _SETS:
            at = self.at - 1
            if self.name_at != at:                                  # (2 * a = 3, (a) = 3, a++ = 3: no name to set)
                raise ValueError
            self.read()
            by = self.assign()
            if sign != "=":
                by = self.does(sign[:-1], out, by)
            self.set(at, by)
            self.name_at = -1
            return by
        return out

    def choice(self) -> Optional[int]:
        out = self.level(0)
        if self.tok() == ("s", "?"):
            no, yes, perhaps = out == 0, out is not None and out != 0, out is None
            self.quiet += no
            self.maybe += perhaps
            self.read()
            a = self.comma()
            self.quiet -= no
            if self.tok() != ("s", ":"):
                raise ValueError
            self.quiet += yes
            self.read()
            b = self.choice()
            self.quiet -= yes
            self.maybe -= perhaps
            self.name_at = -1
            return (a if a == b else None) if perhaps else a if yes else b
        return out

    def level(self, n: int) -> Optional[int]:
        if n == len(_LEVELS):
            return self.power()
        out = self.level(n + 1)
        while self.tok()[0] == "s" and self.tok()[1] in _LEVELS[n]:
            sign = self.tok()[1]
            skip = not self.names.both and (sign == "||" and out is not None and out != 0 or sign == "&&" and out == 0)
            perhaps = not self.names.both and sign in ("||", "&&") and out is None
            self.quiet += skip
            self.maybe += perhaps
            self.read()
            by = self.level(n + 1)
            self.quiet -= skip
            self.maybe -= perhaps
            out = (1 if sign == "||" else 0) if skip else self.does(sign, out, by)
            self.name_at = -1
        return out

    def power(self) -> Optional[int]:
        """a ** b, which binds less than a sign before a: -2 ** 2 is 4"""
        out = self.signed()
        if self.tok() == ("s", "**"):
            self.read()
            up = self.power()
            self.name_at = -1
            if self.quiet:
                return 1
            if up is None:
                self.root.unsure = True                             # (it can be less than 0)
                return None
            if up < 0:
                if not self.maybe:
                    raise ValueError
                self.root.unsure = True
                return None
            return 1 if up == 0 else None if out is None else _round(pow(out, up, 1 << 64))            # (the numbers of a shell go round)
        return out

    def signed(self) -> Optional[int]:
        kind, said = self.tok()
        if kind == "s" and said in ("!", "~", "-", "+"):
            self.nest += 1
            if self.nest > 60:
                raise TooMuch
            self.read()
            out = self.signed()
            self.nest -= 1
            self.name_at = -1
            return None if out is None else _round({"-": -out, "+": out, "~": ~out, "!": int(not out)}[said])
        return self.prime()

    def prime(self) -> Optional[int]:
        kind, said = self.tok()
        if kind == "s" and said in ("++", "--"):                    # ++a (the tokens say that a name follows)
            self.read()
            if self.tok()[0] != "v":
                raise ValueError
            out = None if self.held is None else _round(self.held + (1 if said == "++" else -1))
            self.set(self.at, out)
            self.read()
            if self.tok() in (("s", "++"), ("s", "--")):            # ++a++: a shell says no to that as soon as it reads it
                raise ValueError
            self.name_at = -1
            return out
        if kind == "s" and said == "(":
            self.nest += 1
            if self.nest > 60:
                raise TooMuch
            self.read()
            out = self.comma()
            if self.tok() != ("s", ")"):
                raise ValueError
            self.read()
            self.nest -= 1
            self.name_at = -1
            return out
        if kind == "n":
            out = self.held
            self.read()
            return out
        if kind == "v":
            out, at = self.held, self.at
            step = self.tokens[at + 1]
            if step in (("s", "++"), ("s", "--")):                  # a++
                self.set(at, None if out is None else _round(out + (1 if step[1] == "++" else -1)))
                self.at += 1
                self.read()
                self.name_at = -1
            else:
                self.read()
                self.name_at = at
            return out
        raise ValueError


def arithmetic(text: str, names: Optional[Names] = None) -> int:
    """What the sum comes to. ValueError or ZeroDivisionError: no shell takes it (what it set before that, is set). Ends: and there the shell ends.
    NotKnown: nobody knows it (what it sets, is set all the same: to None, where nobody knows the number)."""
    names = names or Names()
    if names.simple and not text.strip(" \t\n"):
        raise ValueError
    try:
        it = _Sum(text, None, names)
        out = it.whole()
    except (NotKnown, RecursionError) as e:
        for name in sets_of(text):                                  # (whatever it sets is not known any more)
            names.put(name, None, False)
        raise (TooMuch if isinstance(e, (TooMuch, RecursionError)) else NotKnown) from None
    if out is None or it.unsure:
        raise NotKnown
    return out


# ---------------------------------------------------------------------------------------------------------------------------
# Programs
# ---------------------------------------------------------------------------------------------------------------------------

# (the flags and each number are as long as they can be, and are not cut again where no letter follows: "%000...0" was cut in every way there is)
_SHAPE_RE = re.compile(r"\\(?:%s|[0-7]{1,3}|.)|%%%%|%%([-+ #0]*)(?![-+ #0])(\d+(?!\d)|\*)?(\.)?(\d+(?!\d)|\*)?[hlLjzt]*([a-zA-Z])|%%" % _HEX, re.S)
_SET_RE = re.compile(r"\[:(\w+):\]|\\([0-7]{1,3}|.)|(.)", re.S)


def _each_line(text: str, does: Callable[[str], str]) -> str:
    lines = text.split("\n")
    last = lines.pop()
    return "".join(does(line) + "\n" for line in lines) + (does(last) if last else "")


def _echo(args: List[str], reads: bool = False, sh: str = "") -> str:
    """`sh`: the shell whose echo that is; "": it is the program of that name"""
    n = 0
    sh = sh or "ash" * of("box")
    if sh == "dash":                                                # (it knows no option but -n, and reads \\143 by itself)
        said, stop, _ = escaped(" ".join(args[args[:1] == ["-n"]:]), "dash").partition(_END)
        return said if stop or args[:1] == ["-n"] else said + "\n"
    while n < len(args) and re.match(r"-[neE]+\Z", args[n]):
        n += 1
    flags, text = "".join(args[:n]), " ".join(args[n:])
    end = "" if "n" in flags else "\n"
    if ("e" in flags if sh == "ash" else flags.rfind("e") > flags.rfind("E")) or reads and sh and "E" not in flags:
        said, stop, _ = escaped(text, sh if sh == "ash" else "echo" if sh else "program").partition(_END)
        return said if stop else said + end
    return text + end


def _printf(shape: str, rest: List[str], sh: str, went: List[Optional[int]]) -> Optional[str]:
    out: List[str] = []
    sh = sh or "ash" * of("box")
    how, inside = (sh + " printf", sh) if sh in ("dash", "ash") else ("printf", "%b") if sh else ("program printf", "program %b")
    while True:
        at, asked = 0, False
        for m in _SHAPE_RE.finditer(shape):
            out.append(shape[at:m.start()])
            at = m.end()
            flags, width, dot, exact, kind = m.groups()
            if m.group()[0] == "\\":
                out.append(escaped(m.group(), how))
                if _END in out[-1]:                                 # (\\c, to busybox and to the program)
                    return "".join(out).partition(_END)[0]
                continue
            if kind is None:
                if m.group() != "%%":
                    if re.match(r"%[-+ #0]*(?:[1-9]\d*)?(?:\.\d*)?\Z", shape[m.start():]) is None:     # (each sign in one way)
                        return None
                    went.append(2 if sh == "dash" else 1)           # (a % and no more)
                    return "".join(out)
                out.append("%")
                continue
            asked = True
            if kind == "q" and sh == "dash":
                went.append(2)
                return "".join(out)
            sizes = [jh_sed.plain_number((rest.pop(0) if rest else "0") or "0") if size == "*" else int(size or 0) for size in (width, exact)]
            if max(map(abs, sizes)) > LONGEST:
                return None
            arg = rest.pop(0) if rest else ""
            put = "%" + "".join(dict.fromkeys(flags + "-" * (sizes[0] < 0))) + (str(abs(sizes[0])) if sizes[0] else "") + ("." + str(max(sizes[1], 0)) if dot and sizes[1] >= 0 else "")
            if kind in "sq" and sh == "" and re.search("[#0]", flags) is not None or sh == "ash" and ("j" in m.group() or kind == "q") or \
                    sh == "dash" and re.search("[hlLjzt]", m.group()[:-1]) is not None or kind not in "aAbcCdeEfFgGinoqQsSTuxX":
                went.append(2 if sh == "dash" else 1)               # (%#s, %05s; %jd, %q; %ld; %y)
                return "".join(out)
            if kind in "sbq":
                if kind == "b" and (flags or width or dot) and sh in ("", "ash"):                      # (%5b: these two know %b alone)
                    went.append(1)
                    return "".join(out)
                if kind == "q" and (re.match(r"[\w./:=@%+,-]+\Z", arg) is None or sh == "dash"):
                    return None
                arg, stop, _ = escaped(arg, inside).partition(_END) if kind == "b" else (arg, "", "")
                out.append(_aligned(arg, flags, sizes, bool(dot)))
                if stop:
                    return "".join(out)
            elif kind == "c":
                if not arg[:1].isascii():                           # (its first byte to one shell, its first letter to another)
                    return None
                out.append(_aligned(arg[:1], flags, sizes, False))
            elif kind in "diouxX":
                if arg[:1] in ("'", '"') and not arg[1:2].isascii():                                # (the number of a letter beyond ASCII: which, the machine decides)
                    return None
                if arg.strip(jh_sed.C_BLANKS) != arg or not arg:
                    went.append(None)                               # (5 with a blank behind it, and nothing: a no to some, and it is printed all the same)
                if re.match(r"[-+]?0[xX]\Z", arg) is not None:      # (a 0, and that is a no)
                    went.append(1)
                    arg = "0"
                n = ord(arg[1]) if arg[:1] in ("'", '"') and len(arg) > 1 else number(_unblanked(arg, sh)) if _unblanked(arg, sh) else 0
                if not -(1 << 63) <= n < 1 << 63 + (kind not in "di"):
                    return None                                     # (more than there is room for)
                out.append((put + ("d" if kind in "iu" else kind)) % (n if n >= 0 or kind in "di" else n + (1 << 64)))
            else:
                return None
        out.append(shape[at:])
        if not rest or not asked or sum(map(len, out)) > LONGEST:
            return "".join(out)


def _unblanked(said: str, sh: str) -> str:
    """A number that printf is given, without the blanks around it. (The blanks of C, and no others; busybox reads none behind it)"""
    return said.lstrip(jh_sed.C_BLANKS) if sh == "ash" else said.strip(jh_sed.C_BLANKS)


def _aligned(said: str, flags: str, sizes: List[int], cut: bool) -> str:
    """%5s, %-5s, %.3s"""
    def done(said: str) -> str:
        said = said[:sizes[1]] if cut and sizes[1] >= 0 else said
        return said.ljust(abs(sizes[0])) if "-" in flags or sizes[0] < 0 else said.rjust(sizes[0])
    return either_way(said, done)


_OWN_SET_RE = re.compile(r"\[:(\w+):\]|\\(x[0-9a-fA-F]{1,2}|[0-7]{1,3}|.?)|(.)", re.S)
_OWN_SIGNS = {"a": "\a", "b": "\b", "e": "\x1b", "f": "\f", "n": "\n", "r": "\r", "t": "\t", "v": "\v", "\\": "\\"}
_OWN_KINDS = frozenset(("alnum", "alpha", "digit", "lower", "upper", "space", "blank", "punct", "cntrl", "xdigit"))


def _letters(said: str, own: bool = False, begins: Optional[List[Tuple[int, str]]] = None) -> str:
    """The letters that a set of tr stands for: a-z, [:upper:], \\143. `own`: to the tr of busybox, which reads \\x41 and \\e, and to which
    \\. is two signs: a \\ and a . Which classes begin where in it, is noted in `begins`"""
    if "[=" in said or re.search(r"\[.\*\d*\]", said):
        raise ValueError
    row: List[Tuple[str, bool]] = []                                # a letter, and can it be the sign of a range?
    classes: Dict[int, str] = {}                                    # those that begin at a place of it
    inside: Set[int] = set()                                        # (a letter of a class is no end of a range)
    for m in (_OWN_SET_RE if own else _SET_RE).finditer(said):
        kind, sign, plain = m.groups()
        if kind:
            if own and kind not in _OWN_KINDS:
                raise ValueError
            classes[len(row)] = kind
            inside |= set(range(len(row), len(row) + len(jh_sed.KINDS[kind])))
            row += [(c, False) for c in jh_sed.KINDS[kind]]
        elif own and sign is not None:
            if sign[:1] == "x" and len(sign) > 1:
                row.append((_byte(int(sign[1:], 16)), False))
            elif sign and sign[0] in "01234567":
                n, left = _while_a_byte(sign)
                row += [(_byte(n), False)] + [(c, True) for c in left]
            elif sign in _OWN_SIGNS:
                row.append((_OWN_SIGNS[sign], False))
            else:                                                   # (\. and \x. and a \ at the end: a \, and the sign behind it by itself)
                row += [("\\", False)] + [(sign, True)] * bool(sign)
        elif sign:
            if sign[0] in "01234567" and int(sign, 8) > 255:        # (\400: two digits of it and a 0, to one tr)
                raise ValueError
            row.append((_byte(int(sign, 8) & 0xff) if sign[0] in "01234567" else _SIGNS.get(sign, sign) if sign not in "eE" else sign, False))
        else:
            row.append((plain, True))
    out: List[str] = []
    i = 0
    while i < len(row):
        if row[i + 1:i + 2] == [("-", True)] and i + 2 < len(row) and i not in inside:
            if i + 2 in inside:
                raise ValueError
            ends = ord(row[i][0]), ord(row[i + 2][0])
            if any(0x80 <= n < _BYTES_AT for n in ends):            # (a letter beyond ASCII at an end of it: tr reads its bytes one by one)
                raise ValueError
            a, b = (n - _STANDS_AT if _STANDS_AT < n <= _STANDS_AT + 5 else n - _BYTES_AT if _BYTES_AT <= n < _STANDS_AT else n for n in ends)
            if a > b and not own:
                raise Refuses
            if b - a > 400:
                raise ValueError
            out += map(_byte, range(a, b + 1))
            i += 3
        else:
            if i in classes and begins is not None:
                begins.append((len(by_byte("".join(out))), classes[i]))
            out.append(row[i][0])
            i += 1
    return "".join(out)


_LONG_OF_TR = {"--complement": "c", "--delete": "d", "--squeeze-repeats": "s", "--truncate-set1": "t"}


def _tr(args: List[str], text: str) -> str:
    """What tr makes of the text"""
    flags = ""
    while args and args[0][:1] == "-" and len(args[0]) > 1:
        one = args.pop(0)
        if one == "--":
            break
        if one not in _LONG_OF_TR and not re.match(r"-[cCdst]+\Z", one):
            raise ValueError
        if (one in _LONG_OF_TR or "t" in one) and of("box"):        # (--delete, -t: it knows none of them)
            raise Refuses
        flags += _LONG_OF_TR.get(one, one[1:].lower())
    if args == ["", ""] and not flags and not of("box"):
        return text
    if any(one in said for said in args for one in ("[::]", "[==]")) and not of("box"):
        raise Refuses
    if len(args) not in (1, 2) or len(args) == 2 and not args[1] and not flags:
        raise ValueError if len(args) > 2 and of("box") else Refuses                                # (one more word: to one busybox it is not there)
    own = any("\\" in one or "[" in one or "-" in one for one in args) and of("box")
    if len(args) == 1 and not flags.strip("ct") or len(args) == 2 and "d" in flags and "s" not in flags:
        if not of("box"):
            raise Refuses
        if not flags:
            return text
    elif len(args) == 1 and "d" in flags and "s" in flags or len(args) == 2 and not args[1]:
        raise ValueError
    begins: Tuple[List[Tuple[int, str]], ...] = ([], [])
    sets, text = [by_byte(_letters(one, own, at)) for one, at in zip(args, begins)], by_byte(text)  # (tr knows bytes, and no letters)
    if "c" in flags and len(sets) == 2 and "d" not in flags and "[:" in args[0] and len(set(sets[1])) > 1:
        raise ValueError
    inside, other = set(sets[0]), "c" in flags
    if begins[1] and ("s" in flags or "t" in flags) and ("d" not in flags or not begins[0]) and of("rust"):
        if "d" in flags:
            raise Refuses                                           # (tr -ds a '[:lower:]')
        raise ValueError
    if "d" in flags:
        text = "".join(c for c in text if (c in inside) == other)
    elif len(sets) == 2:
        old, new = "".join(c for c in (ZERO, *map(chr, range(1, 256))) if c not in inside) if other else sets[0], sets[1]
        if begins[1] and _is_no_pair(begins, "" if other else sets[0], len(new) - 26, len(old) > len(new) and "t" not in flags) and not of("box"):
            raise Refuses
        old = old[:len(new)] if "t" in flags else old
        table = {ord(c): new[min(i, len(new) - 1)] for i, c in enumerate(old)}
        text = text.translate(table)
    if "s" in flags:
        some, turned, out = set(sets[-1]), other and len(sets) == 1, []                             # type: Tuple[set, bool, List[str]]
        for c in text:
            if not (out and out[-1] == c and (c in some) != turned):
                out.append(c)
        text = "".join(out)
    return by_letter(text)


def _is_no_pair(begins: Tuple[List[Tuple[int, str]], ...], first: str, ends: int, more: bool) -> bool:
    """tr: is a class in the second set one that it takes there? Only [:lower:] and [:upper:], where one of them stands in the first set as well, and
    none at the end (`ends`: where such a one begins) if letters of the first set are left over (`more`). `first`: the first set, "" for tr -c"""
    pairs = {at for at, kind in begins[0] if kind in ("lower", "upper")}
    if any(at > len(first) for at, _ in begins[1]) and of("rust"):  # (behind all that the first set has: that of Rust looks there too)
        return True
    return any(kind not in ("lower", "upper") or at == ends and more or bool(first) and at <= len(first) and at not in pairs for at, kind in begins[1])


def _ranges(said: str) -> Callable[[int], bool]:
    """1, 2-, -3, 1,4-5"""
    rows = []
    for one in said.split(","):
        m = re.match(r"(\d*)(-?)(\d*)\Z", one)
        if m is None or not (m.group(1) or m.group(3)) or m.group(1) == "0":
            raise ValueError
        a = int(m.group(1) or 1)
        if m.group(3) and int(m.group(3)) < a:
            raise ValueError
        rows.append((a, a if not m.group(2) else int(m.group(3)) if m.group(3) else 1 << 30))
    return lambda n: any(a <= n <= b for a, b in rows)


def _options(args: List[str], letters: str, also: str = "", long: Optional[Dict[str, str]] = None, once: str = "") -> Dict[str, str]:
    """-c 2-, -c2-, -d: -f1, --fields=1: options that take a value, and those that take none; nothing else may stand there. Of those in `once` there
    can be one, and once"""
    out: Dict[str, str] = {}
    while args:
        one = args.pop(0)
        if one[:2] == "--" and "=" in one:
            c = (long or {})[one.partition("=")[0]]
            if c in once and set(once) & set(out) or of("box"):     # (busybox knows only short ones)
                raise Refuses
            out.pop(c, None)
            out[c] = one.partition("=")[2]
            continue
        if one[:1] != "-" or one[:2] == "--" or one == "-":
            raise ValueError
        for i, c in enumerate(one[1:]):
            if c in letters:
                if c in once and set(once) & set(out):
                    raise Refuses
                out.pop(c, None)                                    # (the last one of them stands last)
                out[c] = one[i + 2:] or args.pop(0)
                break
            if c not in also:
                raise ValueError
            out[c] = ""
    return out


def _in_a_row(said: str) -> bool:
    """1,1 3,1 1-3,2: does one of them begin before the one in front of it has ended?"""
    ends = 0
    for one in said.split(","):
        begin, to, end = one.partition("-")
        if int(begin or 1) <= ends:
            return True
        ends = int(end) if end else 1 << 30 if to else int(begin or 1)
    return False


def _is_short(given: Dict[str, str], text: str) -> bool:
    """cut -f1,3: is there a line with a mark in it, that has fewer fields than are asked for?"""
    most, mark = max(int(one.partition("-")[0] or 1) for one in given["f"].split(",")), given.get("d", "\t")
    return any(mark in line and line.count(mark) + 1 < most for line in text.split("\n"))


def _cut(args: List[str], text: str) -> str:
    text += "\n" * (text[-1:] not in ("\n", ""))
    given = _options(args, "cbfd", "sn", {"--characters": "c", "--bytes": "b", "--fields": "f", "--delimiter": "d"}, "cbf")
    if not set("bcf") & set(given):
        raise ValueError
    if "b" in given and "n" in given and not text.isascii():
        raise ValueError
    if (_in_a_row(given.get("f", "1")) or ZERO in text or "f" in given and "," in given["f"] and _is_short(given, text)) and of("box"):
        raise ValueError                                            # (-f1,1 -f3,1: the newest of them gives them as they are asked for; an older one ends a
                                                                    # line that has too few of them with a mark; and to each of them a byte 0 ends a line)
    if "c" in given or "b" in given:
        keeps = _ranges(given.get("c") or given.get("b") or "")

        def kept(text: str) -> str:
            return _each_line(text, lambda line: "".join(c for i, c in enumerate(line) if keeps(i + 1)))
        if "c" in given and not text.isascii() and of("red", "rust"):                               # (-c: bytes to one cut, letters to another)
            if NO_LETTER_RE.search(text) is not None:
                raise ValueError
            return kept(text)
        return by_letter(kept(by_byte(text)))
    keeps, mark = _ranges(given["f"]), given.get("d", "\t")
    if len(mark) != 1 or "s" in given or not mark.isascii():
        raise ValueError
    return _each_line(text, lambda line: mark.join(p for i, p in enumerate(line.split(mark)) if keeps(i + 1)) if mark in line else line)


def _ends(name: str, args: List[str], text: str) -> str:
    """head and tail"""
    if args and re.match(r"-\d+\Z", args[0]):
        args[0] = "-n" + args[0][1:]
    given = _options(args, "nc", "q", {"--lines": "n", "--bytes": "c"})
    asked = [one for one in given if one != "q"]                    # (of -n 1 -c 2 the last one counts)
    said, by = given[asked[-1]] if asked else "10", asked[-1:] == ["c"]
    if name == "head" and said[:1] == "+" and of("box"):
        raise Refuses
    if len(asked) > 1 and of("box"):
        raise ValueError
    n = jh_sed.plain_number(said)
    text = by_byte(text) if by else text
    parts = list(text) if by else _lines(text)
    out = parts[:max(len(parts) + n, 0) if said[:1] == "-" else n] if name == "head" else parts[max(n - 1, 0):] if said[:1] == "+" else parts[-abs(n):] if n else []
    return by_letter("".join(out)) if by else "".join(out)


def _lines(text: str) -> List[str]:
    """The lines with their ends. (A new line alone ends one: splitlines knows more signs)"""
    return re.findall(r"[^\n]*\n|[^\n]+\Z", text)


def _ended(text: str) -> List[str]:
    """And each of them with an end, as uniq writes them"""
    return [line if line[-1:] == "\n" else line + "\n" for line in _lines(text)]


def _folded(text: str, given: Dict[str, str]) -> str:
    """fold -w 3, fold -s -w 3: at a blank, where there is one"""
    width = jh_sed.plain_number(given.get("w", "80"))
    if width < 1 or re.search(r"[\t\b\r]", text) or not text.isascii() or re.search(r"[\x06-\x09\x0b-\x1f\x7f]", text) and of("red", "rust"):
        raise ValueError                                            # (such signs take no room to one fold, and as much as others to another)
    out = []
    for line in _lines(text):
        end = line[len(line.rstrip("\n")):]
        line = line[:len(line) - len(end)]
        while len(line) > width:
            at = (line.rfind(" ", 0, width) + 1 if "s" in given else 0) or width
            out.append(line[:at] + "\n")
            line = line[at:]
        out.append(line + end)
    return "".join(out)


# (a row of blanks is read in one way: all of it by whoever comes first, inside the list only in front of a part of it, and the blanks at the end are one row with the
# semicolon inside: three who could each take any share of it made a row of blanks without an end take eight times as long for twice the blanks)
_AWK_RE = re.compile(r"\s*(BEGIN\s*)?\{\s*(print|printf)\b\s*(?!\s)((?:\$(?:\d{1,3}|NF)|\"(?:[^\"\\]|\\.)*\"|[,()]|\s+(?=[$\",()]))*)\s*(?:;\s*)?\}\s*\Z", re.S)


_AWK_SIGNS = {"n": "\n", "t": "\t", "r": "\r", "a": "\a", "b": "\b", "f": "\f", "v": "\v", "\\": "\\", '"': '"'}
_AWK_ESCAPE_RE = re.compile(r"\\(x[0-9a-fA-F]{1,2}(?![0-9a-fA-F])|[0-7]{1,3}|.?)", re.S)


def _awk_text(said: str, name: str = "awk") -> str:
    """The text that "..." is to awk. \\n, \\t, \\\\, \\", \\101 and \\x41 are the same to every awk. "a\\qb" is a\\qb to mawk, and aqb to the
    others; which of them goes by the `name` awk, the machine says. Not followed is \\e, which is a third thing to a third awk, and a byte of zero"""
    def one(m: Match[str]) -> str:
        x = m.group(1)
        if x in _AWK_SIGNS:
            return _AWK_SIGNS[x]
        if x[:1] == "x" and len(x) > 1 or x and x[0] in "01234567":
            n = int(x[1:], 16) if x[0] == "x" else int(x, 8)
            if not 0 < n < 256:
                raise ValueError
            return _byte(n)
        if x in ("", "e", "x"):
            raise ValueError
        return "\\" + x if name == "mawk" or name != "gawk" and not of("red", "box") else x
    return _AWK_ESCAPE_RE.sub(one, said)


def _awk(args: List[str], given: Optional[str], name: str = "awk") -> str:
    """awk '{print $2 $1}', awk 'BEGIN{printf "%s%s", "a", "b"}'"""
    if re.search("[\r\v\f]", "".join(args)) is not None and of("red") or re.search("[\r\v\f]", "".join(args) + (given or "")) is not None and of("box"):
        raise ValueError                                            # (blanks to one busybox, signs of a word to another, and in a program to none)
    mark = None
    if args and args[0][:2] == "-F":
        mark = _awk_text(args.pop(0)[2:] or args.pop(0), name)
        if len(mark) != 1 or mark in ".|*+?[(^$\\":
            raise ValueError
        mark = None if mark == " " else mark
    m = _AWK_RE.match(args[0]) if len(args) == 1 else None
    if m is None and given == "" and len(args) == 1 and re.search(r"BEGIN|END|getline|system", args[0]) is None:
        return ""                                                   # (no line, and nothing to do for any)
    if m is None or given is None and not m.group(1):
        raise ValueError
    parts = re.findall(r"\$\w+|\"(?:[^\"\\]|\\.)*\"|,", m.group(3), re.S)
    out = []
    if (given or "").count("\n") > 4000 and not m.group(1):
        raise ValueError
    for line in [one.rstrip("\n") for one in _lines("" if m.group(1) else given or "")] or [""] * bool(m.group(1)):
        row = [one for one in line.split(mark) if line] if mark else [one for one in re.split("[ \t\n]+", line) if one]    # (blank, tab and line end: no sign more)
        words = [""]
        for p in parts:
            if p == ",":
                words.append("")
            elif p[0] == '"':
                words[-1] += _awk_text(p[1:-1], name)
            else:
                n = len(row) if p == "$NF" else int(p[1:])
                words[-1] += line if not n else row[n - 1] if n <= len(row) else ""
        if m.group(2) == "print":
            out.append((" ".join(words) if parts else line) + "\n")
        else:
            out.append(_awk_printf(words))
    return "".join(out)


def _awk_printf(words: List[str]) -> str:
    """printf of awk: a word too many is left out, and the shape is not gone through again"""
    rest = iter(words[1:])

    def put(m: "re.Match[str]") -> str:
        if m.group(3) == "%":
            return "%"
        said = next(rest, None)
        if said is None or m.group(3) not in "sdi" or m.group(2) and not said.isascii() or m.group(3) != "s" and not re.match(r"\s*-?\d{0,15}(?![\d.eExXiInN])", said):
            raise ValueError
        if m.group(3) != "s":
            number = re.match(r"\s*(-?\d+)", said)
            return ("%" + m.group(1) + m.group(2) + "d") % int(number.group(1) if number else 0)
        return ("%" + m.group(1) + m.group(2) + "s") % said
    if re.search(r"%(?![-+ 0#]*\d{0,3}(?:\.\d{1,3})?[a-zA-Z%])", words[0]):
        raise ValueError
    return re.sub(r"%([-+ 0#]*)(\d{0,3}(?:\.\d{1,3})?)([a-zA-Z%])", put, words[0])


def _as_text(raw: bytes) -> str:
    return of_bytes(raw)


_OF_64, _OF_32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/", "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"


def _few_signs(said: str, table: str) -> Tuple[bytes, bool]:
    """The bytes that a few signs of such a code come to, and: is what is left over of them zero, as it has to be?"""
    by, n = 6 if table == _OF_64 else 5, 0
    for c in said:
        n = n << by | table.index(c)
    left = len(said) * by % 8
    return (n >> left).to_bytes(len(said) * by // 8, "big"), not n & (1 << left) - 1


def _whole(raw: str, table: str, fit: Tuple[int, ...]) -> Tuple[bytes, int]:
    """The groups of such a code that a text begins with, filled up with = or not, in bytes, and where they end"""
    size, letter, decode = 4 if table == _OF_64 else 8, "[%s]" % table, base64.b64decode if table == _OF_64 else base64.b32decode
    group = re.compile("((?:%s{%d})+)|%s" % (letter, size, "|".join("%s{%d}={%d}" % (letter, n, size - n) for n in fit)))
    out, at = [], 0
    m = group.match(raw)
    while m is not None:
        if m.group(1):
            out.append(decode(m.group()))
        else:
            few, zero = _few_signs(m.group().rstrip("="), table)
            if not zero:
                break
            out.append(few)
        at = m.end()
        m = group.match(raw, at)
    return b"".join(out), at


def _coded(text: str, skips: bool, table: str) -> Tuple[bytes, bool]:
    """What base64 -d and base32 -d make of a text, and: is it one as it should be, with which all of them do the same? `skips`: -i, what is no sign of
    the code is left out"""
    size, letter, fit = (4, "[%s]" % table, (2, 3)) if table == _OF_64 else (8, "[%s]" % table, (2, 4, 5, 7))
    if skips and size == 8 and re.search("[a-z]", text) is not None and of("box"):                  # (small letters are signs of it as well)
        raise ValueError
    text = "".join(re.findall(letter + "|[=\n]", text)) if skips else text
    raw = text.replace("\n", "")
    said, end = _whole(raw, table, fit)
    if end == len(raw):
        return said, True
    if of("box"):
        if size == 8:
            raise ValueError
        some = re.findall(letter + "|=", text)
        raw = "".join(some).rstrip("=")
        if "=" in raw:
            raise ValueError
        rest = raw[len(raw) // 4 * 4:]
        whole = len(rest) > 1 and len(some) - len(raw) >= 4 - len(rest)
        return base64.b64decode(raw[:len(raw) // 4 * 4]) + (_few_signs(rest, table)[0] if whole else b""), False
    if of("rust"):
        raw = raw.replace("\r", "")
        said, end = _whole(raw, table, fit)
        if end == len(raw):
            return said, False
        m = re.fullmatch("(%s*)(=*)" % letter, raw)
        if m is None or size == 8:
            raise ValueError if size == 8 or "=" in raw[:end] else Refuses
        end = len(m.group(1)) // 4 * 4
        few, zero = _few_signs(m.group(1)[end:], table)
        if not zero or len(m.group(1)) % 4 == 1 or m.group(2) and (len(m.group(1) + m.group(2)) % 4 or len(m.group(2)) >= 4):
            raise Refuses
        return base64.b64decode(m.group(1)[:end]) + few, False
    if skips and size == 8 and "=" in raw[end:]:
        raise ValueError
    out = [said]
    for i in range(end, len(raw), size):                            # (GNU: whole bytes up to the first sign that is wrong)
        part = raw[i:i + size]
        good = len(re.match(letter + "*", part).group())            # type: ignore[union-attr]
        if size == 8 and len(part) < size and of("red"):
            break
        few, zero = _few_signs(part[:good], table)
        out.append(few)
        if good < size and (part[good:].strip("=") or len(part) < size or good not in (0, *fit) or not zero and not of("red")):
            break
    return b"".join(out), False


def _decoded(name: str, args: List[str], text: str, went: List[Optional[int]]) -> str:
    if name == "xxd":
        flags = [one for one in args if one != "-"]
        if flags in (["-rp"], ["-pr"]):                             # (one word is one option to the xxd of vim)
            if not of("box"):
                raise ValueError
        elif len(flags) != 2 or "-r" not in flags or not {"-p", "-ps", "-plain", "-postscript"} & set(flags) or "-p" not in flags and of("box"):
            raise ValueError
        text = re.sub(r"[ \t\r\n]", "", text)
        text = re.sub(r"[\v\f]", "", text) if re.search(r"[\v\f]", text) and of("box") else text
        return _as_text(b"".join(binascii.unhexlify(one[:len(one) // 2 * 2]) for one in re.findall("[0-9a-fA-F]+", text)))
    if name == "openssl":
        words = {one.lstrip("-") for one in args}
        if "d" not in words or not words <= {"enc", "base64", "a", "d", "A"} or not words & {"base64", "a"}:
            raise ValueError
        raw = re.sub(r"[ \t\r\n]", "", text)
        good = re.fullmatch("(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?", raw) is not None
        if "-" in text or ("A" in words and (not good or re.search(r"[ \t\r\n]", text.rstrip(" \t\r\n")) is not None)) or not good and len(raw) > 64:
            raise ValueError
        if not good or text[-1:] != "\n" and "A" not in words:      # (without -A a line that does not end is none)
            went.append(None)
            return ""
        return _as_text(base64.b64decode(raw))
    if not all(one in ("-d", "-D", "--decode", "-di", "-id", "-i", "--ignore-garbage", "-") for one in args) or not any("d" in one.lower() for one in args):
        raise ValueError
    if any(one[:2] == "--" for one in args) and of("box"):
        raise Refuses
    said, clean = _coded(text, any("i" in one for one in args if one != "--decode"), _OF_64 if name == "base64" else _OF_32)
    went.append(0 if clean else None)
    return _as_text(said)


def _unpacked(text: str) -> str:
    """gunzip: at most so much of it as anybody looks at"""
    return _as_text(zlib.decompressobj(47).decompress(_in_bytes(text), 4 * LONGEST))


_EACH_RE = re.compile(r"""([ \t]+)|(\n)|'([^'\n]*)'|"([^"\n]*)"|\\(.?)|([^ \t\n'"\\]+)|(['"])""", re.S)
_EACH_OF_BUSYBOX_RE = re.compile(r"""([ \t\n\v\f\r]+)|'([^']*)'|"([^"]*)"|\\(.?)|([^ \t\n\v\f\r'"\\]+)|(['"])""", re.S)
_BLANK_SIGNS = frozenset(" \t\n\v\f\r")
_LONG_OF_XARGS = {"null": "0", "arg-file": "a", "delimiter": "d", "eof": "e", "replace": "i", "max-lines": "l", "max-args": "n", "open-tty": "o", "max-procs": "P",
                  "interactive": "p", "no-run-if-empty": "r", "max-chars": "s", "verbose": "t", "exit": "x", "process-slot-var": "?", "show-limits": "?", "help": "?",
                  "version": "?"}


class Each(NamedTuple):
    """What xargs is told: where among its words the command begins; how many words, and how many lines of words, a run gets (0: as many as there
    are); what a line is put in the place of; what ends a word ("": blanks and line ends do, and quotes count); at which word it stops; is nothing
    run where there is no word (`if_any`); and are several run at a time, or none of the last ones after a mistake (`apart`)?"""

    at: int
    words: int = 0
    lines: int = 0
    mark: str = ""
    ends: str = ""
    last: str = ""
    if_any: bool = False
    apart: bool = False


def _number_for_each(said: str, least: int = 1) -> int:
    if re.fullmatch(r"[0-9]{1,9}", said) is None:
        raise ValueError if re.fullmatch(r"[\s+]*[0-9]+", said) else Refuses
    if int(said) < least:
        raise Refuses
    return int(said)


def _told_for_each(args: List[str]) -> Each:
    """Reads what stands behind xargs, up to its command"""
    at, told = 0, Each(0)
    while at < len(args) and len(args[at]) > 1 and args[at][0] == "-":
        one, at, i = args[at], at + 1, 1
        if one == "--":
            break
        while i < len(one):
            sign, value = one[i], None                              # type: str, Optional[str]
            i += 1
            if sign == "-" and i == 2:
                name, given, value = one[2:].partition("=")
                signs = [_LONG_OF_XARGS[name]] if name in _LONG_OF_XARGS else [short for long, short in _LONG_OF_XARGS.items() if long.startswith(name)]
                if len(signs) != 1 or signs[0] != "r" and of("box"):
                    raise Refuses
                sign, value, i = signs[0], value if given else None, len(one)
            elif sign in "aEIdLnPseil":
                value, i = one[i:] or None, len(one)
            if sign in "dLlo" and of("box") or sign not in "0aEIdLnPseilrtxpo?":
                raise Refuses
            if sign in "aEIdLnPs" and value is None:
                if at == len(args):
                    raise Refuses
                value, at = args[at], at + 1
            if sign in "ap?":                                       # (a file, and one who is asked)
                raise ValueError
            if sign == "0" or sign == "d":
                if sign == "d" and re.fullmatch(r"[^\\]|\\([0-7]{1,3}|x[0-9a-fA-F]{1,2}|[abfnrtv\\])", value or "", re.S) is None:
                    raise Refuses
                told = told._replace(ends=_byte(0) if sign == "0" else escaped(value or "", "printf"))
            elif sign in "Ii":
                told = told._replace(mark=value or "{}", words=0, lines=0)
            elif sign in "Ll":
                told = told._replace(lines=_number_for_each(value or "1"), words=0, mark="")
            elif sign == "n":
                n = _number_for_each(value or "")
                if not told.mark or n > 1 and not of("box"):        # (-I{} -n1: a line for each all the same)
                    told = told._replace(words=n, lines=0, mark="")
            elif sign in "Ee":
                told = told._replace(last=value or "")
            elif sign == "s" and _number_for_each(value or "") < 2 * LONGEST:
                raise ValueError
            elif sign == "P":
                told = told._replace(apart=told.apart or _number_for_each(value or "", 0) != 1)
            elif sign in "rx":
                told = told._replace(if_any=told.if_any or sign == "r", apart=told.apart or sign == "x")
    return told._replace(at=at)


def _groups_for_each(told: Each, text: str) -> Tuple[List[List[str]], bool]:
    """The words that each run of xargs gets, and did all go well? With a quote that has no end it stops"""
    if told.ends:
        items, well = [(one, True) for one in text.split(told.ends)], True
        items = items[:-1] if not items[-1][0] else items
        if told.mark and any(word[:1] in _BLANK_SIGNS for word, _ in items) and of("box"):
            items = [(word, True) for word in (word.lstrip("".join(_BLANK_SIGNS)) for word, _ in items) if word]            # (-0 -I{}: no blanks in front, as in a line)
    else:
        if ZERO in text:
            raise ValueError
        items, well = words_for_each(text, bool(told.mark))
        stops = [i for i, (word, _) in enumerate(items) if word == told.last] if told.last else []
        items, well = (items[:stops[0]], True) if stops else (items, well)
    if told.mark:
        return [[word] for word, _ in items], well
    out: List[List[str]] = []
    now: List[str] = []
    n = 0
    for word, ends in items:
        now.append(word)
        n += ends
        if len(now) == told.words or told.lines and n >= told.lines:
            out.append(now)
            now, n = [], 0
    if now and (well or not told.lines and not of("box")) or not now and not out and well and not told.if_any:
        out.append(now)
    return out, well


def given_by_file(args: List[str]) -> Tuple[Optional[str], List[str]]:
    """xargs -a file: the name of that file, and the other words"""
    i = 0
    while i < len(args) and args[i][:1] == "-":
        one = args[i]
        if one[:2] == "-a" or one.partition("=")[0] == "--arg-file":
            said = one[2:] if one[:2] == "-a" else one.partition("=")[2]
            more = 0 if said else 1
            return said or "".join(args[i + 1:i + 2]), args[:i] + args[i + 1 + more:]
        i += 2 if one in ("-n", "-L", "-P", "-s", "-I", "-E", "-d") else 1
    return None, args


def each_run(args: List[str], text: Optional[str]) -> Tuple[Optional[Each], List[List[str]], bool, bool]:
    """What xargs is told (None: that is not followed), the words that each of its runs gets from this text; does it take what it is told, and all of the
    text?"""
    try:
        told = _told_for_each(args)
        groups, well = _groups_for_each(told, text) if text is not None else ([], True)
        return told, groups, True, well
    except Refuses:
        return None, [], False, True
    except (ValueError, IndexError):
        return None, [], True, True


def words_for_each(text: str, by_line: bool) -> Tuple[List[Tuple[str, bool]], bool]:
    """The words that xargs makes of what it is given, each with: does a line end right behind it? It takes quotes and backslashes away by rules of its
    own. `by_line`: with -I a line is one word. And did all go well? With a quote that has no end (on its line) it stops"""
    out: List[Tuple[str, bool]] = []
    word: Optional[List[str]] = None                                # (what stands between two quotes is a word, and be it empty)
    if re.search("['\"\\\\\v\f\r]", text) is not None and of("box"):
        if by_line:                                                 # (it leaves the quotes in a line)
            return [(line, True) for line in (line.lstrip(" \t\v\f\r") for line in text.split("\n")) if line], True
        said = ""
        for m in _EACH_OF_BUSYBOX_RE.finditer(text):                # (a quote goes on over the end of a line, and one with nothing in it is no word)
            blank, once, twice, one, letters, alone = m.groups()
            if alone is not None:
                return out, not said and m.end() == len(text)
            if blank is None:
                said += next(some for some in (once, twice, one, letters) if some is not None)
            elif said:
                out.append((said, True))
                said = ""
        return out + [(said, True)] * bool(said), True
    for m in _EACH_RE.finditer(text):
        blank, line, once, twice, one, letters, alone = m.groups()
        if alone is not None:
            return out, m.end() == len(text) and not any(word or ())
        if blank is not None and by_line:
            if word is not None:                                    # (the blanks in front of a line go, and those in it stay)
                word.append(blank)
        elif blank is not None or line is not None:
            out += [] if word is None else [("".join(word), line is not None and text[m.start() - 1:m.start()] not in (" ", "\t"))]
            word = None
        else:
            if word is None and letters is not None:                # (in front of a word they are blanks to all of them)
                letters = letters.lstrip("\v\f\r")
                if not letters:
                    continue
            word = word or []
            word.append(next(said for said in (once, twice, one, letters) if said is not None))
    return out + [("".join(word), False)] * any(word) if word else out, True


def _for_each(args: List[str], text: str, went: List[Optional[int]]) -> str:
    """xargs printf %s%s"""
    told = _told_for_each(args)
    command, (groups, well) = args[told.at:] or ["echo"], _groups_for_each(told, text)
    if told.apart and (len(groups) > 1 or not well):
        raise ValueError
    size, count = sum(map(len, command)), sum(one.count(told.mark) for one in command) if told.mark else 0
    if len(groups) > 1000 or sum(size + count * len(group[0]) if told.mark else size for group in groups) > 4 * LONGEST:
        raise ValueError                                            # (more, and longer, than is followed)
    out = [prints([one.replace(told.mark, group[0]) for one in command] if told.mark else command + group, "") for group in groups]
    if any(one.text is None for one in out):
        raise ValueError
    went.append(None if any(one.status is None for one in out) or not well and any(one.status for one in out) else 1 if not well else 123 if any(one.status for one in out) else 0)
    return "".join(one.text or "" for one in out)


def _one_order(lines: List[str]) -> None:
    """These lines come in the same order on every machine. ValueError where they do not: letters, blanks and other signs are put in order by the
    language that a machine is set to, and only the digits stand the same way in all of them"""
    if len(set(lines)) > 1 and any(re.fullmatch("[0-9]*", line) is None for line in lines):
        raise ValueError


def _sorted(args: List[str], text: str) -> str:
    flags = "".join(one[1:] for one in args)
    if not text and all(re.match(r"-[a-zA-Z0-9.,]+\Z", one) for one in args):
        return ""
    if not all(re.match(r"-[rnu]+\Z", one) for one in args):
        raise ValueError
    lines, turned = [one.rstrip("\n") for one in _lines(text)], "r" in flags
    if "n" not in flags:
        _one_order(lines)
        return "".join(line + "\n" for line in sorted(set(lines) if "u" in flags else lines, reverse=turned))
    rows = [(_number_of(line), line) for line in lines]
    if any(re.match(r"[ \t]*[\v\f\r]", line) for line in lines) and of("box", "rust"):         # (blanks to them)
        raise ValueError
    if len({re.match(r"[ \t]*-?\d+(?![\d.eExX])", line) is None for line in lines}) > 1 and of("box"):         # (+4, 1.5, 1e3, and lines without a number)
        raise ValueError
    if "u" in flags:                                                # (one line for each number: the first)
        first: Dict[int, str] = {}
        for number, line in rows:
            first.setdefault(number, line)
        if any(first[number] != line for number, line in rows) and of("box"):
            raise ValueError
        rows = list(first.items())
    else:
        same: Dict[int, List[str]] = {}
        for number, line in rows:
            same.setdefault(number, []).append(line)
        for some in same.values():                                  # (lines with the same number: in the order of the lines themselves)
            _one_order(some)
    return "".join(line + "\n" for _, line in sorted(rows, reverse=turned))


def _number_of(line: str) -> int:
    """What sort -n takes a line for, so many places to the left that nothing stands behind the point"""
    minus, whole, behind = re.match(r"[ \t]*(-?)(\d{0,300})(?:\.(\d{0,100}))?", line).groups()  # type: ignore[union-attr]
    said = int(whole + (behind or "").ljust(100, "0"))
    return -said if minus else said


_BY_RANK = ("|",), ("&",), ("<", "<=", "=", "==", "!=", ">=", ">"), ("+", "-"), ("*", "/", "%"), (":",)
_WHOLE_NUMBER_RE = re.compile(r"-?\d{1,300}\Z")


def _is_nothing(said: str) -> bool:
    """Nothing, or 0: that is a no to expr. (00 and -0 are texts like others to busybox)"""
    return said in ("", "0") or re.match(r"-?0+\Z", said) is not None and not of("box")


_BC_SIGN_RE = re.compile(r"[ \t]+|([0-9A-F]+\.?[0-9A-F]*|\.[0-9A-F]+)|([a-z][a-z0-9_]*)|(\"[^\"\\]*\")|(&&|\|\||[-+*/%^<>=!]=|[-+*/%^<>=!(){};\n])")
_BC_COMPARES = frozenset(("<", ">", "<=", ">=", "==", "!="))
_BC_WORDS = frozenset(("if", "else", "while", "for", "define", "auto", "return", "break", "continue", "print", "quit", "halt", "read", "length", "sqrt", "scale", "ibase", "obase", "last",
                       "limits", "warranty", "history", "random", "void"))
_Exact = Tuple[int, int]                                            # 1.25: 125, and two places behind the point


class _WrongSum(Exception):
    """It says that this is no sum, or that it can not be divided by nothing"""


class _Calculator:
    """bc: 3.5 >= 3, scale=2; a/b, if (a < b) { 0 } else { 1 }. What any of its versions takes in a way of its own is not followed (ValueError)"""

    def __init__(self, text: str, places: int) -> None:
        self.signs: List[str] = []
        at = 0
        while at < len(text):
            m = _BC_SIGN_RE.match(text, at)
            if m is None or len(self.signs) > 2000:
                raise ValueError
            at = m.end()
            if m.lastindex is not None:
                self.signs.append(m.group())
        if "++" in text or "--" in text or "/*" in text:
            raise ValueError
        self.names: Dict[str, _Exact] = {"scale": (places, 0), "ibase": (10, 0), "obase": (10, 0)}
        self.i, self.out = 0, ""

    def lines(self) -> List[List[str]]:
        """What it reads before it works something out: a line, or as many as a { is open for"""
        out, deep = [[]], 0                                         # type: List[List[str]], int
        for one in self.signs:
            deep += (one == "{") - (one == "}")
            if one == "\n" and deep <= 0:
                out.append([])
            else:
                out[-1].append(one)
        return out if out[-1] else out[:-1]

    def next(self) -> str:
        return self.signs[self.i] if self.i < len(self.signs) else ""

    def takes(self, *some: str) -> str:
        one = self.next()
        if one not in some or not one:
            return ""
        self.i += 1
        return one

    # -- what stands there: a tree of (what, parts) -------------------------------------------------------------------------------

    def wrong(self) -> None:
        """No sum. With other words in it nobody says so here: some version can know them"""
        raise _WrongSum if all(len(one) == 1 and one not in "{}" or not one[:1].islower() or one in ("scale", "sqrt", "ibase", "obase") for one in self.signs) else ValueError

    def several(self, end: str, out: List[Any]) -> List[Any]:
        """What stands in a line, or in { }. `out`: this is what was read when something is wrong with the next one"""
        while self.next() != end:
            if not self.takes(";", "\n"):
                said = self.one()
                if self.next() not in (end, ";", "\n"):
                    self.wrong()
                out.append(said)
        return out

    def one(self) -> Any:
        if self.next()[:1] == '"':
            self.i += 1
            return "says", self.signs[self.i - 1][1:-1]
        if self.takes("{"):
            some = self.several("}", [])
            if not self.takes("}"):
                raise ValueError
            return "all", some
        if self.takes("if"):
            if not self.takes("("):
                raise ValueError
            test = self.either()
            if not self.takes(")") or self.next() in ("\n", ";", ""):
                raise ValueError
            then = self.one()
            return "if", test, then, self.one() if self.takes("else") else ("all", [])
        said = self.either()
        return ("all", [said]) if said[0] == "=" else ("prints", said)

    def either(self) -> Any:
        return self.row(("||",), lambda: self.row(("&&",), self.turned))

    def row(self, signs: Tuple[str, ...], part: Callable[[], Any]) -> Any:
        left = part()
        while self.next() in signs and self.next():
            sign = self.takes(*signs)
            left = sign, left, part()
        return left

    def turned(self) -> Any:
        if not self.takes("!"):
            return self.row(tuple(_BC_COMPARES), self.gives)
        said = self.single()
        if self.next() not in ("", ")", ";", "\n", "}", "&&", "||"):                                # (!a > b: !(a > b) to one bc, (!a) > b to another)
            raise ValueError
        return "!", said

    def gives(self) -> Any:
        name, sign = self.next(), self.signs[self.i + 1] if self.i + 1 < len(self.signs) else ""
        if name[:1].islower() and sign[-1:] == "=" and sign not in _BC_COMPARES:
            if name in _BC_WORDS and name not in ("scale", "ibase", "obase"):
                raise ValueError
            self.i += 2
            said = self.gives()
            return "=", name, said if sign == "=" else (sign[0], ("name", name), said)
        return self.row(("+", "-"), lambda: self.row(("*", "/", "%"), self.raised))

    def raised(self) -> Any:
        left = self.single()
        return ("^", left, self.raised()) if self.takes("^") else left

    def single(self) -> Any:
        if self.takes("-"):
            return "-", ("number", "0"), self.single()
        one = self.next()
        self.i += 1
        if one == "(":
            said = self.either()
            if not self.takes(")"):
                self.wrong()
            return "(", said
        if one in ("sqrt", "length") and self.takes("("):
            said = self.either()
            if not self.takes(")"):
                raise ValueError
            return one, said
        if one[:1].islower():
            if one in _BC_WORDS and one not in ("scale", "ibase", "obase") or self.next() == "(":
                raise ValueError
            return "name", one
        if one[:1].isdigit() or one[:1] == "." or one[:1].isupper():
            return "number", one
        self.i -= 1
        return self.wrong()

    # -- what comes of it ---------------------------------------------------------------------------------------------------------

    def does(self, tree: Any) -> None:
        kind = tree[0]
        if kind == "all":
            for one in tree[1]:
                self.does(one) if one[0] != "=" else self.of(one)   # pylint: disable=expression-not-assigned
        elif kind == "says":
            self.out += tree[1]
        elif kind == "if":
            self.does(tree[2] if self.of(tree[1])[0] else tree[3])
        else:
            self.out += self.written(self.of(tree[1])) + "\n"
        if len(self.out) > 4000:
            raise ValueError

    def written(self, value: _Exact) -> str:
        n, places = value
        base, said = self.names["obase"][0], ""
        if base != 10:
            left, rest = divmod(abs(n), 10 ** places)
            while left:
                left, said = left // base, "0123456789ABCDEF"[left % base] + said
            said, so_far = said + "." * (places > 0), 1
            while len(str(so_far)) <= places:                       # (as many places as it takes to say it as exactly)
                rest, so_far = rest * base, so_far * base
                said += "0123456789ABCDEF"[rest // 10 ** places]
                rest %= 10 ** places
            said = "-" * (n < 0) + said if n else "0"
        else:
            said = str(abs(n)).rjust(places, "0")
            said = said[:len(said) - places].lstrip("0") + ("." + said[len(said) - places:] if places else "")
            said = "-" * (n < 0) + said if n else "0"
        if len(said) > 60:                                          # (long ones are cut into lines)
            raise ValueError
        return said or "0"

    def of(self, tree: Any) -> _Exact:
        kind = tree[0]
        if kind == "number":
            base, whole = self.names["ibase"][0], tree[1]
            if base == 10 and whole.replace(".", "", 1).isdigit():
                before, _, behind = whole.partition(".")
                return int(before + behind), len(behind)
            if "." in whole or not 2 <= base <= 16 or len(whole) > 1 and any(int(one, 16) >= base for one in whole):
                raise ValueError
            return int(whole, base if len(whole) > 1 else 16), 0
        if kind == "name":
            return self.names.get(tree[1], (0, 0))
        if kind == "(":
            return self.of(tree[1])
        if kind == "=":
            said = self.of(tree[2])
            if tree[1] in ("scale", "ibase", "obase"):
                said = said[0] // 10 ** said[1] if said[0] >= 0 else -1, 0
                if not (0 <= said[0] <= 200 if tree[1] == "scale" else 2 <= said[0] <= 16):
                    raise ValueError
            self.names[tree[1]] = said
            return said
        if kind == "!":
            return int(not self.of(tree[1])[0]), 0
        if kind in ("sqrt", "length"):
            n, places = self.of(tree[1])
            if kind == "length" or n < 0:
                if places or n < 0:
                    raise ValueError
                return len(str(n)), 0
            some = max(self.names["scale"][0], places)
            return (int(n == 10 ** places), 0) if n in (0, 10 ** places) else (math.isqrt(n * 10 ** (2 * some - places)), some)
        if kind in ("&&", "||"):
            one = bool(self.of(tree[1])[0])
            if one == (kind == "||") and not (_can_matter(tree[2]) and of("box")):                  # (it is decided: only that of busybox goes on)
                return int(one), 0
            return int(bool(self.of(tree[2])[0]) if one == (kind == "&&") else bool(self.of(tree[2])) and one), 0
        return self.joined(kind, self.of(tree[1]), self.of(tree[2]))

    def joined(self, sign: str, a: _Exact, b: _Exact) -> _Exact:
        (n, p), (m, q), scale = a, b, self.names["scale"][0]
        more = max(p, q)
        x, y = n * 10 ** (more - p), m * 10 ** (more - q)
        if sign in _BC_COMPARES:
            return int({"<": x < y, ">": x > y, "<=": x <= y, ">=": x >= y, "==": x == y, "!=": x != y}[sign]), 0
        if sign in "+-":
            if not (n and m) and more != (q if m else p) and of("box"):                             # (a zero has no places there)
                more, x, y = q if m else p, n, m
            return x + y if sign == "+" else x - y, more
        if sign == "*":
            places = min(p + q, max(scale, more))
            return _cut_off(n * m, 10 ** (p + q - places)), places
        if sign == "^":
            if q and m % 10 ** q or abs(m) > 1000 * 10 ** q or abs(n) > 10 ** 100:
                raise ValueError
            m //= 10 ** q
            if m >= 0:
                places = min(p * m, max(scale, p))
                return _cut_off(n ** m, 10 ** (p * m - places)), places
            if not n:
                raise ValueError
            return _cut_off(10 ** (scale - p * m), n ** -m), scale
        if not m:
            raise _WrongSum
        divided = _cut_off(n * 10 ** (scale + q), m * 10 ** p)
        if sign == "/":
            return divided, scale
        places = max(p, scale + q)
        return n * 10 ** (places - p) - divided * m * 10 ** (places - scale - q), places


def _can_matter(tree: Any) -> bool:
    """Can it be wrong to work that out, or does a name hold something else afterwards?"""
    return isinstance(tree, tuple) and (tree[0] in ("/", "%", "^", "=", "sqrt") or any(map(_can_matter, tree[1:])))


def _cut_off(n: int, m: int) -> int:
    """n / m, without what stands behind the point"""
    return abs(n) // abs(m) * (1 if (n < 0) == (m < 0) else -1)


def _bc(args: List[str], text: str, went: List[Optional[int]]) -> str:
    """bc, bc -l: what each line gives. A line that is no sum is passed over; to the bc of busybox that is the end"""
    if not all(one in ("-l", "-q", "-lq", "-ql", "--mathlib", "--quiet") for one in args) or len(text) > 4000:
        raise ValueError
    sums = _Calculator(text, 20 if any("l" in one and one != "--quiet" for one in args) else 0)
    lines, wrong, before = sums.lines(), False, False               # (wrong: it said so of some line; before: of the one before this)
    for i, line in enumerate(lines):
        if wrong and of("box"):
            break
        if i == len(lines) - 1 and text[-1:] != "\n" and not of("box"):                             # (nothing ends its last line: that is no sum to the others)
            break
        sums.signs, sums.i, trees = line, 0, []
        try:
            sums.several("", trees)
            before = False
        except _WrongSum:
            some = bool(trees)
            trees = trees if trees and of("box") else []            # (there it does what stands before, and then says so)
            if (before or some and i < len(lines) - 1) and not of("box"):                          # (where it finds its feet again, the others have rules for)
                raise ValueError from None
            wrong = before = True
        try:
            for tree in trees:
                sums.does(tree)
        except _WrongSum:
            wrong = True
    went.append(int(wrong and of("box")))
    return sums.out


def gives_numbers(text: str) -> bool:
    """Can bc make nothing but digits of that, whatever else stands in it?"""
    return re.search(r'["A-Z\\]|print|base', text) is None


def _expr(args: List[str]) -> str:
    """expr X/a : '.*/\\(.*\\)' \\| . : '\\(.\\)': each sign and each word is an argument of its own"""
    if args[:1] == ["--"]:
        if of("box"):
            raise ValueError
        args = args[1:]
    rest = args[::-1]

    def one() -> str:
        if not rest:                                                # (a word of its own is missing: none of them prints anything)
            raise Refuses(2)
        said = rest.pop()
        if said == "(":
            said = ranked(0)
            if not rest or rest.pop() != ")":
                raise Refuses(2)
            return said
        if said == ")":                                             # (to one of them a word like others, where nothing else stands)
            if of("rust"):
                raise ValueError
            raise Refuses(2)
        if said == "+" and not of("box"):                           # (the next one is a word, whatever it is)
            if not rest:
                raise Refuses(2)
            return rest.pop()
        if said == "length":
            return str(len(one()))
        if said == "match":
            return found(one(), one())
        if said == "index":
            text, some = one(), one()
            return str(next((i + 1 for i, c in enumerate(text) if c in some), 0))
        if said == "substr":
            text, begin, count = one(), jh_sed.plain_number(one()), jh_sed.plain_number(one())
            return text[begin - 1:begin - 1 + count] if begin > 0 and count > 0 else ""
        return said

    def found(text: str, old: str) -> str:
        find = jh_sed.Find(old, False, False, "", False)
        find.costs(text)
        m = find.find.match(text)
        return (m.group(1) or "" if m.groups() else str(m.end())) if m else "" if find.find.groups else "0"

    def ranked(rank: int) -> str:
        if rank == len(_BY_RANK):
            return one()
        left = ranked(rank + 1)
        while rest and rest[-1] in _BY_RANK[rank]:
            sign, right = rest.pop(), ranked(rank + 1)
            none = [_is_nothing(said) for said in (left, right)]
            if sign == "|":
                left = left if not none[0] else right if not none[1] or right != "0" and of("box") else "0"
            elif sign == "&":
                left = left if not any(none) else "0"
            elif sign == ":":
                left = found(left, right)
            elif any(re.match(r"\s+[-+]?\d|\+\d", said) for said in (left, right)) and of("box", "rust"):
                raise ValueError                                    # (a number to one of them, and none to the other)
            elif _WHOLE_NUMBER_RE.match(left) and _WHOLE_NUMBER_RE.match(right):
                a, b = int(left), int(right)
                if (rank > 2 and max(abs(a), abs(b)) * max(1, min(abs(a), abs(b))) >> 62 or max(abs(a), abs(b)) >> 62) and of("box", "red"):
                    raise ValueError                                # (more than they can count)
                left = str(int({"<": a < b, "<=": a <= b, "=": a == b, "==": a == b, "!=": a != b, ">=": a >= b, ">": a > b}[sign])) if rank == 2 else \
                    str(a + b if sign == "+" else a - b if sign == "-" else a * b if sign == "*" else (abs(a) // abs(b) * (1 if (a < 0) == (b < 0) else -1)) if sign == "/" else
                        abs(a) % abs(b) * (-1 if a < 0 else 1))
                if len(left) > 400:
                    raise ValueError
            elif rank == 2 and sign in ("=", "==", "!="):
                left = str(int((left == right) == (sign != "!=")))
            else:
                raise ValueError                                    # (which of two words comes first depends on the language)
        return left
    if len(args) > 1000:
        raise ValueError
    said = ranked(0)
    if rest:
        raise Refuses(2)
    return said


def _seq(args: List[str]) -> str:
    """seq 3, seq 2 2 9, seq -s , 3, seq -f a%g 2, seq -w 9 11"""
    shape, mark, wide = "%g", "\n", False
    while args and args[0][:1] == "-" and not re.match(r"-\d", args[0]):
        one = args.pop(0)
        if (one[:2] == "-f" or one[:2] == "--" and len(one) > 2) and of("box"):
            raise Refuses
        if one[:2] in ("-f", "-s"):
            said = one[2:] or args.pop(0)
        elif one[:9] == "--format=" or one[:12] == "--separator=":
            said = one.partition("=")[2]
        elif one in ("-w", "--equal-width"):
            wide = True
            continue
        else:
            raise ValueError
        shape, mark = (said, mark) if one.lstrip("-")[0] == "f" else (shape, said)
    if args and args[0][:1] == "-" and of("box") or any(re.match(r"-0+\Z", one) for one in args):         # (-2: an option to the older ones; -0 is -0)
        raise ValueError
    begin, by, end = [jh_sed.plain_number(one) for one in (["1", "1", *args] if len(args) == 1 else [args[0], "1", args[1]] if len(args) == 2 else args)]
    row = range(begin, end + (1 if by > 0 else -1), by)
    m = re.match(r"((?:[^%]|%%)*)%(0?\d{0,2})(?:\.0)?[gf]((?:[^%]|%%)*)\Z", shape, re.S)
    if len(row) > 4000 or m is None or max(map(abs, (begin, end))) > 999_999:
        raise ValueError
    size = max(len(str(one)) for one in (begin, by, end)) if wide else 0
    if wide and size > max(len(str(one)) for one in (begin, end)) and not of("rust", "box"):
        size = max(len(str(one)) for one in (begin, end))           # (seq -w 2 -1 0: to that of GNU the step is no number of the row)
    out = [m.group(1).replace("%%", "%") + ("%" + m.group(2) + "d") % n + m.group(3).replace("%%", "%") if not wide else "%0*d" % (size, n) for n in row]
    return mark.join(out) + "\n" * bool(out)


def _counted(args: List[str], text: str) -> str:
    """wc -c, wc -l, wc -w"""
    if args not in (["-c"], ["-m"], ["-l"], ["-w"]):
        raise ValueError
    if args == ["-w"] and not text.isascii() and any(c.isspace() for c in text if c > "\x7f"):
        raise ValueError                                            # (whether such a sign parts two words, the machine decides)
    if args == ["-m"] and not text.isascii() and BEYOND_RE.search(text) is not None:
        raise ValueError                                            # (its letters to one machine, its bytes to another)
    return str(text.count("\n") if args == ["-l"] else len([one for one in re.split("[%s]+" % jh_sed.C_BLANKS, text) if one]) if args == ["-w"] else
               len(by_byte(text))) + "\n"


_SILENT = frozenset(("true", ":", "false", "cd", "set", "shopt", "unset", "export", "local", "declare", "readonly", "typeset", "trap", "umask", "alias", "read", "shift",
                     "wait", "exit", "return", "[", "[[", "test", "sleep", "mkdir", "touch", "chmod", "rm"))


# ---------------------------------------------------------------------------------------------------------------------------
# What a program prints when nobody here knows what it reads: what it puts there by itself stands as it is, the rest is HOLE
# ---------------------------------------------------------------------------------------------------------------------------

_WORDS_RE = re.compile(r"[A-Za-z]{3}")                              # (a text that can be a part of a command)
_AWK_TOKEN_RE = re.compile(r'"(?:[^"\\\n]|\\.)*"|#[^\n]*|\\\n|\$\s*(?:\d+|[A-Za-z_]\w*|(?=\())|[A-Za-z_]\w*\(?|\d+(?:\.\d+)?|/(?:[^/\\\n]|\\.)+/|[ \t]+|[=!<>]=|.', re.S)
_AWK_CHANGES = frozenset(("sub(", "gsub(", "gensub(", "sprintf(", "substr(", "toupper(", "tolower(", "split("))
_SUMS = frozenset("+-*/%^")
_AWK_ENDS = frozenset((";", "\n", "}", ">", "|"))
_DATE_RE = re.compile(r"%(?:([%nt])|[-_0^#+]*\d*[EO]?:{0,3}[A-Za-z])")
_FILES_RE = re.compile(r"%(?:(%)|[-#0 +.\d]*(?:[HL][dr]|[ABCT].|[A-Za-z]))")                       # stat -c, find -printf
_JQ_TAKES = {"--arg": 2, "--argjson": 2, "--slurpfile": 2, "--rawfile": 2, "--indent": 1, "-L": 1, "--library-path": 1}
_JQ_CHANGES_RE = re.compile(r"\b(?:g?sub|join|implode|ascii_downcase|ascii_upcase|reverse|explode|tojson|fromjson|[lr]trimstr|[lr]?trim|splits?|add|def|reduce|foreach)\b|"
                            r"@base(?:64|32)d|\*|\[\s*-?\d*\s*:")
_JQ_ASKS_RE = re.compile(r"\b(?:select|test|has|startswith|endswith|contains|inside|r?index|indices|split|match|capture|scan|error|IN|[lr]trimstr)\s*\([^()]*\)|"
                         r"\([^()\x02\x03]*\)|[=!<>]=\s*\x02[\d,]+\x03|\x02[\d,]+\x03\s*[=!<>]=|(?:\.|(?<=[\w\])]))\[\s*\x02[\d,]+\x03\s*\]|\.\x02[\d,]+\x03|\x02[\d,]+\x03\s*:")
BY_THEMSELVES = frozenset(("sed", "awk", "gawk", "mawk", "nawk", "jq", "date", "stat", "find", "xargs", "nl", "paste", "column", "pr", "fmt", "join", "cut", "m4"))


def by_itself(name: str, args: List[str], finds: bool) -> str:
    """HIDDEN: it puts words of its own there that are not followed. `finds`: what it looks for is there"""
    try:
        if name == "sed":
            return jh_sed.sed_by_itself(args, finds) or HOLE
        if name[-3:] == "awk":
            return _awk_by_itself(args, name) if finds else HOLE
        if name == "jq":
            return _jq_by_itself(args) if finds else HOLE
        if name == "date":
            shape = next((one[1:] for one in args if one[:1] == "+"), "%s")
            return _DATE_RE.sub(lambda m: {"%": "%", "n": "\n", "t": "\t"}.get(m.group(1), HOLE), shape) + "\n"
        if name in ("stat", "find"):
            for i, one in enumerate(args):
                m = re.match(r"(?s)(?:-c|--format=|--printf=)(.+)" if name == "stat" else r"(?!)", one)
                if m is not None or one in (("-c", "--format") if name == "stat" else ("-printf",)):
                    shape = _FILES_RE.sub(lambda m: "%" if m.group(1) else HOLE, m.group(1) if m is not None else args[i + 1])
                    return escaped(shape, "printf") if "printf" in one else shape + "\n"
            return HOLE
        if name == "xargs":
            return _for_each(args, HOLE, [])
        return HIDDEN if any(" " in one and _WORDS_RE.search(one) for one in args) else HOLE       # paste -d, nl -s, column -o
    except Refuses:
        return ""
    except (ValueError, IndexError, KeyError, re.error, RecursionError):
        return HIDDEN if any(map(_WORDS_RE.search, _own_words(name, args))) else HOLE


def _own_words(name: str, args: List[str]) -> List[str]:
    """The texts in the code of sed, awk and jq that can come out of it"""
    whole = "\n".join(args)
    if name == "sed":
        return re.findall(r"(?:^|[\s;}\d$/])[aic](?:\\\s*|\s+)(\S[^\n]*)", whole) + [
            new for _, new in re.findall(r"s([^\w\s\\])(?:(?!\1)[^\\\n]|\\.)*\1((?:(?!\1)[^\\\n]|\\.)*)\1", whole)]
    if name == "xargs":
        return args if any(one in ("echo", "printf") for one in args) else []
    if name == "jq" and re.search(r"\d[^\"]*\bimplode\b", whole):
        return ["implode"]                                          # [97, 98] | implode
    return re.findall(r'(?s)"((?:[^"\\]|\\.)*)"', whole)


def _awk_by_itself(args: List[str], name: str = "awk") -> str:
    """What print and printf say in an awk program: their texts as they are, HOLE for fields and all else"""
    values: Dict[str, str] = {}
    rest = list(args)
    while rest and rest[0][:1] == "-":
        one = rest.pop(0)
        if one[:2] not in ("-F", "-v"):
            raise ValueError
        said = one[2:] or rest.pop(0)
        if one[1] == "v":
            values[said.partition("=")[0]] = _awk_text(said.partition("=")[2], name)
    tokens = [one for one in (m.group() for m in _AWK_TOKEN_RE.finditer(rest.pop(0))) if one[0] not in "# \t" and one != "\\\n"]
    for i, one in enumerate(tokens):
        if one == "=" or one in _AWK_CHANGES:                       # (a text of its own that goes elsewhere first)
            if one == "=" and i:
                values.pop(tokens[i - 1], None)
            _awk_unknown(tokens[i:next((j for j in range(i, len(tokens)) if tokens[j] in (";", "\n", "}")), len(tokens))])
    out: List[str] = []
    for i, one in enumerate(tokens):
        if one.rstrip("(") not in ("print", "printf"):
            continue
        body, deep, at = ["("] * (one[-1] == "("), int(one[-1] == "("), i + 1
        while at < len(tokens) and (deep > 0 or tokens[at] not in _AWK_ENDS):
            deep += (tokens[at][-1] == "(") - (tokens[at] == ")")
            body.append(tokens[at])
            at += 1
        if tokens[at:at + 1] == [">"] and tokens[at + 1:at + 2] != ['"/dev/stdout"'] or tokens[at:at + 1] == ["|"]:
            continue                                                # (it goes elsewhere)
        if body[:1] == ["("] and _awk_end(body, 0) == len(body) - 1:                                # print("a", $1)
            body = body[1:-1]
        words = [_awk_word(item, values) for item in _awk_items(body)]
        if one[:6] == "printf":
            out.append(_formed(words[0], words[1:]))
        else:
            out.append((values.get("OFS", HOLE if "OFS" in tokens else " ").join(words) if words else HOLE) + "\n")
    return "".join(out) or HOLE


def _awk_end(tokens: List[str], i: int) -> int:
    """Where the bracket that opens at i is closed"""
    deep = 0
    for j in range(i, len(tokens)):
        deep += (tokens[j][-1] == "(") - (tokens[j] == ")")
        if not deep:
            return j
    raise ValueError


def _awk_items(tokens: List[str]) -> List[List[str]]:
    """a, f(b, c): two of them"""
    items: List[List[str]] = [[]] if tokens else []
    deep = 0
    for one in tokens:
        deep += (one[-1] == "(") - (one == ")")
        if one == "," and not deep:
            items.append([])
        else:
            items[-1].append(one)
    return items


def _awk_unknown(tokens: List[str]) -> str:
    if any(one[0] == '"' and _WORDS_RE.search(one) for one in tokens):
        raise ValueError
    return HOLE


def _awk_word(item: List[str], values: Dict[str, str]) -> str:
    """"a" $1 "b": one text behind the other"""
    out: List[str] = []
    i = 0
    while i < len(item):
        one = item[i]
        if one in _SUMS and out and i + 1 < len(item):              # a + b: a number
            out[-1] = HOLE
            i += 1 + (item[i + 1] in ("+", "-", "$"))
            i = _awk_end(item, i) + 1 if i < len(item) and item[i][-1] == "(" else i + 1
            continue
        if one[-1] == "(" and one[0] != '"' or one == "$" and item[i + 1:i + 2] == ["("]:           # f(a), $(NF - 1), ("a" b)
            end = _awk_end(item, i + (one == "$"))
            out.append(_awk_word(item[i + 1:end], values) if one == "(" else _awk_unknown(item[i:end]))
            i = end
        elif one[0] == '"':
            out.append(_awk_text(one[1:-1]))
        elif one[0] == "$" and len(one) > 1 or re.match(r"\w+\Z", one) and one != "in":
            out.append(one if jh_sed.plain_digits(one[0]) else values.get(one, HOLE))
        else:
            return _awk_unknown(item)                               # a + b, a ? b : c
        i += 1
    return "".join(out)


def _formed(shape: str, words: List[str]) -> str:
    """printf where some of the words are not known"""
    rest = iter(words)

    def put(m: Match[str]) -> str:
        if m.group() == "%%":
            return "%"
        word = next(rest, "")
        if m.group(2) != "s":
            return HOLE
        return word if HOLE in word or not re.match(r"-?\d{0,3}(?:\.\d{1,3})?\Z", m.group(1)) else ("%" + m.group(1) + "s") % word
    return re.sub(r"%(?:%|([-+ #0'\d.]*)([A-Za-z]))", put, shape)


def _jq_by_itself(args: List[str]) -> str:
    """The texts that a filter of jq gives: "a \\(.b)" is a, a blank and something"""
    values: Dict[str, str] = {}
    rest, code, joined = list(args), None, False
    while rest:
        one = rest.pop(0)
        if one in _JQ_TAKES:
            given = [rest.pop(0) for _ in range(_JQ_TAKES[one])]
            if one == "--arg":
                values[given[0]] = given[1]
        elif one[:1] == "-" and len(one) > 1:
            if one == "--from-file" or one[1] != "-" and "f" in one:
                raise ValueError
            joined = joined or one == "--join-output" or one[1] != "-" and "j" in one
        elif code is None:
            code = one
    if code is None:
        raise ValueError
    texts: List[str] = []
    bare, i = "", 0                                                 # the filter, with the number of a text in its place
    while i < len(code):
        m = re.compile(r"\$([A-Za-z_]\w*)|#[^\n]*").match(code, i)
        if m is None and code[i] != '"':
            bare += code[i]
            i += 1
            continue
        i, said = (m.end(), values.get(m.group(1) or "")) if m is not None else _jq_text(code, i + 1, values)
        if said is not None:
            texts.append(said)
            bare += "\2%d\3" % (len(texts) - 1)
        elif m is not None and m.group(1):
            bare += "."
    changes, before = _JQ_CHANGES_RE.search(bare) is not None, None
    while before != bare:                                           # (what is only asked, and not said)
        before, bare = bare, _JQ_ASKS_RE.sub(".", bare)
    bare = re.sub(r"\x03\s*\+\s*\x02", ",", re.sub(r"\(\s*(\x02[\d,]+\x03)\s*\)", r"\1", bare))
    own = ["".join(texts[int(n)] for n in one.split(",")) for one in re.findall(r"\x02([\d,]+)\x03", bare)]
    if changes and (any(map(_WORDS_RE.search, own)) or "implode" in code and re.search(r"\d", bare)):
        raise ValueError
    return ("" if joined else "\n").join(own) + "\n" * (not joined) if own else HOLE


def _jq_text(code: str, i: int, values: Dict[str, str]) -> Tuple[int, str]:
    """A text of a filter, from behind its first quote on: where it ends, and what it says"""
    out: List[str] = []
    while code[i] != '"':
        if code[i] != "\\":
            out.append(code[i])
            i += 1
        elif code[i + 1] == "(":
            i += 2
            begin, deep = i, 1
            while deep:
                if code[i] == '"':
                    i = _jq_text(code, i + 1, values)[0]
                    continue
                deep += (code[i] == "(") - (code[i] == ")")
                i += 1
            name = code[begin:i - 1].strip()
            out.append(values.get(name[1:], HOLE) if name[:1] == "$" else HOLE)
        else:
            m = re.compile(r"\\(?:u([0-9a-fA-F]{4})|(.))", re.S).match(code, i)
            if m is None:
                raise ValueError
            out.append(chr(int(m.group(1), 16)) if m.group(1) else {"n": "\n", "t": "\t", "r": "\r", "b": "\b", "f": "\f"}.get(m.group(2), m.group(2)))
            i = m.end()
    return i + 1, "".join(out)


_TAKE_BYTES = frozenset(("cat", "tee", "tr", "head", "tail", "wc", "cut", "gunzip", "zcat", "gzip"))


Files = Optional[Sequence[Tuple[str, Optional[str]]]]


def prints(argv: List[str], given: Optional[str], reads: bool = False, sh: str = "", files: Files = None) -> Said:
    """What the program prints, for these arguments and this text on its input. `reads`: shopt -s xpg_echo, and echo reads \\x68 by itself. `sh`: the shell
    that echo and printf are a part of: bash, dash, ash; "": they are programs like others. `files`: those that grep and paste are given by name, each
    with its text (`given` is all of them together)"""
    name, args = argv[0].rpartition("/")[2], argv[1:]
    texts = [one for one in (*args, given, *(text for _, text in files or ())) if one is not None and not one.isascii() and HOMES_RE.search(one) is not None]
    if texts:                                                       # (a path that the machine knows)
        if any(OF_OTHERS in one for one in texts):
            if name in ("basename", "dirname") and args[0][:1] == OF_OTHERS and "/" in args[0].rstrip("/") and OF_OTHERS not in "".join(args)[1:]:
                return Said(_printed(name, args, given, reads, sh, [], files), 0)                   # (they look at nothing but the strokes)
            return Said(" ".join(args) + "\n", 0) if name == "echo" and args and args[0][:1] != "-" and "\\" not in "".join(args) else \
                Said(given, 0) if name in ("cat", "tee") and not args else Said(None, None)
        some = prints([argv[0], *map(at_home, args)], None if given is None else at_home(given), reads, sh,
                      None if files is None else [(one, None if text is None else at_home(text)) for one, text in files])
        return some if some.text is None else some._replace(text=homely(some.text))
    if given is not None and not given.isascii() and (NO_LETTER_RE.search(given) is not None or ZERO in given and name != "xargs") and name not in _TAKE_BYTES or \
            any(not one.isascii() and NO_LETTER_RE.search(one) is not None for one in args):
        return Said(None, None)                                     # (bytes that are no text: a few of these programs are known to hand them on as they are)
    went: List[Optional[int]] = []
    try:
        text = _printed(name, args, given, reads, sh, went, files)
    except Refuses as e:
        return Said("", e.status, True)
    except (ValueError, IndexError, KeyError, re.error, ArithmeticError, binascii.Error, zlib.error, RecursionError, MemoryError):
        text = None
    if text is None:                                                # (what it would make of a text is not followed, and of none it makes none)
        return Said("" if given == "" and _reads_only(name, argv[1:]) else None, None)
    return Said(text, went[0] if went else 0)


def _reads_only(name: str, args: List[str]) -> bool:
    """Does it print something only where it reads something, and read nothing but its input?"""
    try:
        return name == "tr" or name in ("cut", "head", "tail", "sort", "uniq", "fold", "rev", "tac") and all(one[:1] == "-" and "v" not in one for one in args) or \
            name == "sed" and not jh_sed.files_of(args)
    except (ValueError, IndexError):
        return False


SUMS = {one + "sum": one for one in ("md5", "sha1", "sha224", "sha256", "sha384", "sha512")}


def _side_by_side(args: List[str], files: Sequence[Tuple[str, Optional[str]]]) -> str:
    """paste a b: their lines side by side; -s: each of them is a line"""
    asked = _options(args, "d", "s", {"--delimiters": "d"})
    if asked.get("d") == "" and jh_sed.of("box"):
        raise Refuses
    signs = [escaped("\\" + one, "printf") if len(one) == 1 and before else one for before, one in re.findall(r"(\\?)(.)", asked.get("d", "\t"), re.S)]
    signs = ["" if one == ZERO else one for one in signs] or [""]
    rows = [text.split("\n") for _, text in files if text is not None]
    if len(rows) < len(files) or any(HOLE in text or HIDDEN in text for _, text in files if text is not None):
        raise ValueError
    rows = [row[:-1] if row[-1] == "" else row for row in rows]
    shared = [i for i, (one, _) in enumerate(files) if one == "-"]
    if len(shared) > 1 and "s" not in asked:                        # (paste - -: they take the lines of one input in turn)
        for k, i in enumerate(shared):
            rows[i] = rows[shared[0]][k::len(shared)] if k else rows[i]
        rows[shared[0]] = rows[shared[0]][::len(shared)]
    if "s" not in asked:
        if len(set(map(len, rows))) > 1 and jh_sed.of("box"):       # (what stands behind the last line of the shorter one: not with every version)
            raise ValueError
        rows = [[row[i] if i < len(row) else "" for row in rows] for i in range(max(map(len, rows)))]
    if any(not row for row in rows) and jh_sed.of("box", "rust"):
        raise ValueError
    return "".join("".join(one + signs[i % len(signs)] for i, one in enumerate(row[:-1])) + "".join(row[-1:]) + "\n" for row in rows)


def _printed(name: str, args: List[str], given: Optional[str], reads: bool, sh: str, went: List[Optional[int]], files: Files = None) -> Optional[str]:
    """`went`: the number that it ends with, where that is not plain"""
    if name == "echo":
        return _echo(args, reads, sh)
    if name == "printf":
        if args and len(args[0]) > 1 and args[0][0] == "-" and args[0] != "--":                     # (bash and dash know no options but -v a. To the others
            if sh in ("bash", "dash"):                              # that is a text like others)
                raise Refuses(2)
            if args[0][:2] == "--":
                return None
        args = args[1:] if args[:1] == ["--"] else args
        return _printf(args[0], args[1:], sh, went) if args else None
    if name in _SILENT:
        went.append(None)
        return ""
    if name in ("basename", "dirname") and args and (args[0][:1] != "-" or args[0] == "--"):
        args = args[args[0] == "--":]
        if len(args) > (2 if name == "basename" else 1) and (name == "basename" or of("box")):
            raise Refuses
        path = args[0].rstrip("/") or "/" * bool(args[0])
        if name == "dirname":
            if any(re.match(r"//+[^/]*/*\Z", one) for one in args) and of("box"):                  # (//a: / to one busybox, // to another)
                raise ValueError
            return "".join((one.rstrip("/").rpartition("/")[0].rstrip("/") or ("/" if "/" in (one.rstrip("/") or one) else ".")) + "\n" for one in args)
        last = path.rpartition("/")[2] or path
        return (last[:-len(args[1])] if len(args) > 1 and args[1] and last.endswith(args[1]) and last != args[1] else last) + "\n"
    if name == "date" and len(args) == 1 and args[0][:1] == "+" and "%" not in args[0]:
        return args[0][1:] + "\n"
    if name in ("awk", "gawk", "mawk"):
        return _awk(list(args), given, name)
    if name == "expr" and args:
        beyond = [one for one in args if not one.isascii() and BEYOND_RE.search(one) is not None]
        if beyond and (":" in args or "match" in args):             # (what a letter is, and what a . is like: the machine decides)
            raise ValueError
        said = _expr(args)
        if beyond and by_letter(_expr([by_byte(one) for one in args])) != said:                     # (its letters to one expr, its bytes to another)
            raise ValueError
        went.append(int(_is_nothing(said)))
        return said + "\n"
    if name == "seq" and args:
        return _seq(args)
    if given is None:
        return None
    if name in ("cat", "tee") and args in ([], ["-"], ["/dev/stdin"], ["/dev/null"]):
        return given if name == "tee" or args != ["/dev/null"] else ""
    if name in ("rev", "tac") and not args:
        return either_way(given, lambda text: _each_line(text, lambda line: line[::-1])) if name == "rev" else "".join(reversed(_lines(given)))
    if name == "tr":
        return _tr(list(args), given)
    if name == "bc":
        return _bc(args, given, went)
    if name == "cut":
        return _cut(args, given)
    if name == "sed":
        said, status = jh_sed.sed(args, given)
        went.append(status)
        return said
    if name in jh_sed.GREPS and files is not None:
        said, ended = jh_sed.grep_in(name, args, files)
        went.append(ended)
        return said
    if name in jh_sed.GREPS:
        said, found = jh_sed.grep(name, args, given)
        went.append(int(not found))
        return said
    if name == "paste" and files is not None:
        return _side_by_side(args, files)
    if name in SUMS:                                                # md5sum a b
        rows = [("-", given)] if files is None else files
        if args or any(text is None or HOLE in text or HIDDEN in text or re.search(r"[\\\n]", one) for one, text in rows):
            raise ValueError
        return "".join("%s  %s\n" % (hashlib.new(SUMS[name], _in_bytes(text or "")).hexdigest(), one) for one, text in rows)
    if name in ("head", "tail"):
        return _ends(name, args, given)
    if name in ("base64", "base32", "xxd", "openssl"):
        return _decoded(name, args, given, went)
    if name in ("gunzip", "zcat") or name == "gzip" and any("d" in one for one in args):
        if any(one[:1] != "-" for one in args):
            raise ValueError
        if not given:
            went.append(0 if any(re.match("-[a-zA-Z]*f|--f", one) for one in args) and not jh_sed.of("box") else 1)
        return _unpacked(given)
    if name == "sort":
        return _sorted(args, given)
    if name == "uniq" and not args and not given.isascii() and BEYOND_RE.search(given) is not None:
        return None                                                 # (are two lines the same: for letters beyond ASCII a machine's language decides)
    if name == "uniq" and not args:
        return "".join(line for i, line in enumerate(_ended(given)) if _ended(given)[i - 1:i] != [line]) if len(given) < 4000 else None
    if name == "wc":
        return _counted(args, given)
    if name == "xargs":
        return _for_each(args, given, went)
    if name == "fold":
        return _folded(given, _options(args, "w", "s", {"--width": "w"}))
    if name == "paste":
        asked = _options([one for one in args if one != "-"], "d", "s", {"--delimiters": "d"})
        if "s" in asked and (not given or asked.get("d") == "") and of("box"):
            if given or asked.get("d") == "":
                raise Refuses
            return ""
        mark = escaped(asked.get("d", "\t"), "printf") if asked.get("d") != "\\0" else ""
        return mark.join(one.rstrip("\n") for one in _lines(given)) + "\n" if len(mark) < 2 and "s" in asked else None
    return None
