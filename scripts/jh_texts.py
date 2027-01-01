"""What the text functions of several languages share: what is written in base 64, in hex or in percent signs, numbers in another base, and
the units in which a language counts. "éeval" is five letters, six bytes to PHP, and what lies beyond U+FFFF is two signs to JavaScript:
who counts in other units than the program reads another name than the one it calls."""
import base64
import binascii
import bisect
import codecs
import re
from typing import Any, List, Optional, Sequence, Tuple
from urllib.parse import unquote

LONGEST = 4096                      # characters of a text that is put together
MOST_LETTERS = 1_000_000            # and of one that a function makes out of a long one: replace, join, reverse
_BINARY = 0x10ff00


class Either(tuple):                # type: ignore[type-arg]
    """Values of which it can be each"""


class _Nothing:
    def __repr__(self) -> str:
        return "NOTHING"


NOTHING = _Nothing()                # Python's None, where it is known that it stands there


FIGURES = "0123456789abcdefghijklmnopqrstuvwxyz"
_LONG_ROW = 4000                    # figures that Python reads in one piece (it refuses more than 4,300, of a base that is no power of two)


def of_figures(figures: str, base: int = 10) -> int:
    """int(figures, base), however many figures there are: a long row is read in pieces, and zeros in front of it count for nothing.
    (What Python refuses to read is no error of the program that is read here)"""
    try:
        return int(figures, base)
    except ValueError:
        figures = figures.strip()
        row = figures[figures[:1] in ("+", "-"):]
        if len(row) <= _LONG_ROW or not row.replace("_", "").isalnum() or "__" in row or "_" in (row[0], row[-1]):
            raise
    short = row.replace("_", "").lstrip("0")
    value, step, head = 0, base ** _LONG_ROW, len(short) % _LONG_ROW
    for begin in range(head, len(short), _LONG_ROW):
        value = value * step + int(short[begin:begin + _LONG_ROW], base)
    return (int(short[:head] or "0", base) * base ** (len(short) - head) + value) * (-1 if figures[:1] == "-" else 1)


def in_base(number: int, base: int) -> Optional[str]:
    if not 2 <= base <= 36:
        return None
    left, out = abs(number), []
    if base in (2, 8, 16):
        return format(number, {2: "b", 8: "o", 16: "x"}[base])
    while left:
        left, digit = divmod(left, base)
        out.append(FIGURES[digit])
    return ("-" if number < 0 else "") + ("".join(reversed(out)) or "0")


def decoded(text: Any, how: str) -> Optional[str]:
    """The bytes that are written in this text, as the text they are in Latin-1"""
    try:
        if how == "url":
            return unquote(text)
        raw = text.encode("latin-1") if isinstance(text, str) else bytes(text)
        if how in ("rot13", "rot_13"):
            return codecs.decode(text, "rot13")
        if how in ("hex", "hex_codec"):
            return binascii.unhexlify(raw).decode("latin-1")
        if how == "unicode_escape":
            return codecs.decode(raw, "unicode_escape")
        if how == "b32":
            return base64.b32decode(raw).decode("latin-1")
        if how == "b16":
            return base64.b16decode(raw, casefold=True).decode("latin-1")
        if how == "a85":
            return base64.a85decode(raw).decode("latin-1")
        if how == "b85":
            return base64.b85decode(raw).decode("latin-1")
        raw = raw.replace(b"-", b"+").replace(b"_", b"/") if how == "b64" else raw
        raw = re.sub(rb"[^0-9A-Za-z+/=]", b"", raw)
        if how == "php b64":                                        # (passes over every = as well)
            raw = raw.replace(b"=", b"")
        elif how == "plain b64":                                    # (Ruby: only one behind two letters or three ends it)
            m = re.match(rb"(?:=*[^=]=*[^=][^=]{2})*(?:=*[^=]=*[^=][^=]?)?", raw)
            raw = m.group().replace(b"=", b"") if m else b""
        raw = raw.split(b"=")[0]                              # (what is no such letter is passed over)
        raw = raw[:-1] if len(raw) % 4 == 1 else raw
        return base64.b64decode(raw + b"=" * (-len(raw) % 4)).decode("latin-1")
    except (ValueError, TypeError, AttributeError, UnicodeError, binascii.Error, OverflowError):
        return None


def halves(text: str) -> str:
    """A text as JavaScript counts it: what lies beyond U+FFFF is two signs"""
    if text.isascii() or max(text) <= "\uffff":
        return text
    return "".join(c if c <= "\uffff" else chr(0xd7c0 + (ord(c) >> 10)) + chr(0xdc00 | ord(c) & 0x3ff) for c in text)


def joined(text: str) -> str:
    """The letters that such signs write"""
    return text if text.isascii() else text.encode("utf-16-le", "surrogatepass").decode("utf-16-le", "surrogatepass")


def as_bytes(text: str) -> str:
    """A text as PHP counts it: a sign for each byte, up to \\xff"""
    return text if text.isascii() else text.encode("utf-8", "surrogatepass").decode("latin-1")


def as_text(said: str) -> str:
    """The letters that these bytes write; as they are when they write none"""
    try:
        return said if said.isascii() else said.encode("latin-1").decode("utf-8")
    except UnicodeError:
        return said


class Units:
    """A file in the units in which its language counts. `odd`: the bytes behind each \\ufffd of the text that its reader put there; PHP
    and Ruby count them one by one. `bytewise`: is it written in UTF-8, and declares an encoding of single bytes?"""

    def __init__(self, text: str, lang: str, odd: Sequence[bytes] = (), bytewise: bool = False) -> None:
        self.text = text
        self.ends: List[int] = []                                   # behind each letter that is no single unit
        self.more: List[int] = []                                   # how many units there are more than letters, up to there
        by_bytes = lang == "php" or bytewise
        if text.isascii() or not by_bytes and not (odd and lang == "ruby"):
            return
        out, at, more, behind = [], 0, 0, iter(odd)
        for m in re.finditer(r"[^\x00-\x7f]", text):
            letter = m.group()
            raw = next(behind, b"") if letter == "\ufffd" else b""
            if raw or by_bytes:
                broken = raw if raw else letter.encode("utf-8", "surrogatepass")
                letter = broken.decode("latin-1") if by_bytes else broken.decode("utf-8", "surrogateescape")
            out += [text[at:m.start()], letter]
            at = m.end()
            if len(letter) != 1:
                more += len(letter) - 1
                self.ends.append(at + more)
                self.more.append(more)
        self.text = "".join(out) + text[at:]

    def back(self, at: int) -> int:
        """Where this unit stands in the text"""
        i = bisect.bisect_right(self.ends, at)
        at -= self.more[i - 1] if i else 0
        return min(at, self.ends[i] - self.more[i] - 1) if i < len(self.ends) else at             # (inside a letter: where that begins)


def odd_bytes(raw: bytes, text: str) -> Tuple[bytes, ...]:
    """The bytes behind each \\ufffd in the text of a file that was read as UTF-8"""
    if "\ufffd" not in text:
        return ()
    found = [(m.start(), m.group()) for m in re.finditer(b"\xef\xbf\xbd", raw)]

    def broken(exc: UnicodeError) -> Tuple[str, int]:
        assert isinstance(exc, UnicodeDecodeError)
        found.append((exc.start, raw[exc.start:exc.end]))
        return "\ufffd", exc.end
    codecs.register_error("jankhunt42-odd", broken)
    raw.decode("utf-8", "jankhunt42-odd")
    return tuple(said for _, said in sorted(found))
