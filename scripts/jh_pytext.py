"""What Python's own functions make of texts, bytes and numbers that are known. A byte is a sign of its own here, \\U0010ff00 to
\\U0010ffff, for b"eval" is no text: it is made of numbers, and str(b"eval") begins with a b. The functions that are called are Python's own,
with a bound on what they can make and on how long they can take; nothing of the file is run. Programs for Python 2 are read as well, where bytes are
the texts: when the two make other things of something, both are told (Either). What is not worked out here is ... and never a guess."""
import ast
import base64
import binascii
import codecs
import html
import json
import math
import operator
import quopri
import re
import shlex
import string
import struct
import sys
import textwrap
import unicodedata
import urllib.parse
import warnings
import zlib
from typing import Any, Callable, Dict, List, Mapping, Sequence

import jh_patterns
from jh_texts import LONGEST, MOST_LETTERS, NOTHING, Either, of_figures

try:
    import bz2
    import lzma
except ImportError:                                                 # (a Python can be built without them)
    bz2 = lzma = None                                               # type: ignore[assignment]

_BYTE = 0x10ff00
_SIGNS = {i: _BYTE + i for i in range(256)}
_LETTERS = {_BYTE + i: i for i in range(256)}
_MOST = 4 * LONGEST
_BIG_RE = re.compile(r"[1-9][0-9]{4}")                             # a width of five digits (zeros in front of a number count for nothing)
_WIDEST = 9999
_FIELD_RE = re.compile(r"\{\{|\}\}|\{\w*(?:\[\w+\])*(?:![rsa])?(?::[^{}]*)?\}")
# they give the text, or the bytes, that they are asked of
_SAME = frozenset(("tobytes", "read", "getvalue", "getbuffer", "copy", "__str__", "__bytes__", "toreadonly"))
_WIDE = frozenset(("zfill", "center", "ljust", "rjust", "__mul__", "__rmul__", "expandtabs"))
ANSWERS = frozenset(("find", "rfind", "index", "rindex", "count", "startswith", "endswith", "isalpha", "isdigit", "isupper", "islower", "isalnum", "isspace", "isnumeric",
                      "isidentifier", "isprintable", "istitle", "isascii", "isdecimal", "__len__", "__contains__", "__eq__"))
METHODS = _SAME | _WIDE | frozenset((
    "replace", "lower", "upper", "strip", "lstrip", "rstrip", "swapcase", "casefold", "capitalize", "title", "split", "rsplit", "removeprefix", "removesuffix", "join", "splitlines",
    "partition", "rpartition", "format", "translate", "format_map", "encode", "decode", "hex", "__add__", "__mod__", "__getitem__"))
NUMBER_METHODS = frozenset(("to_bytes", "bit_length", "__index__", "__int__", "conjugate"))
_STOPS = (ValueError, TypeError, AttributeError, LookupError, ArithmeticError, MemoryError, RecursionError, SyntaxError, EOFError, OSError, AssertionError, struct.error, re.error,
          binascii.Error, zlib.error) + ((lzma.LZMAError,) if lzma is not None else ())
_OTHER_CODES = frozenset(("mbcs", "oem", "ansi", "idna", "undefined", "unicode_internal", "string_escape"))
_PRESSED = {"zlib": "zlib", "zip": "zlib", "zlib_codec": "zlib", "bz2": "bz2", "bz2_codec": "bz2"}
_TURNED = frozenset(("rot13", "rot_13", "hex", "hex_codec", "base64", "base64_codec", "base_64", "quopri", "quopri_codec", "quoted_printable", "quotedprintable", "uu", "uu_codec"))
_FLAGS = {"i": re.I, "m": re.M, "s": re.S, "x": re.X, "a": re.A}
CONSTANTS: Dict[str, Any] = {
    **{"string." + name: getattr(string, name) for name in ("ascii_lowercase", "ascii_uppercase", "ascii_letters", "digits", "hexdigits", "octdigits", "punctuation", "printable", "whitespace")},
    **{"re." + name: int(getattr(re, name)) for name in ("I", "IGNORECASE", "M", "MULTILINE", "S", "DOTALL", "X", "VERBOSE", "A", "ASCII")}}


BEGINS, ENDS = "\x00begins", "\x00ends"      # where a match begins and ends, among its groups


class Unknown(Exception):
    """This is not worked out here"""


# -- how values are held ----------------------------------------------------------------------------------------------------


def has_bytes(text: str) -> bool:
    return not text.isascii() and max(text) >= "\U0010ff00"


def is_bytes(text: str) -> bool:
    return text[:1] >= "\U0010ff00" and min(text) >= "\U0010ff00"


def held(value: Any) -> Any:
    """A value of Python, as it is held here"""
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).decode("latin-1").translate(_SIGNS)
    if isinstance(value, str):
        if has_bytes(value):
            raise Unknown                                           # (nobody gave these letters a meaning; and they are no bytes)
        return value
    if isinstance(value, Either):
        return value
    if isinstance(value, (list, tuple)):
        return [held(one) for one in value]
    if isinstance(value, dict):
        return {str(held(name)): held(one) for name, one in value.items()}
    if isinstance(value, bool):
        return int(value)
    if value is None:
        return NOTHING
    if isinstance(value, float) and not math.isfinite(value):
        raise Unknown
    if isinstance(value, (int, float)):
        return value
    raise Unknown


def letters_of(text: str) -> str:
    """Bytes as the letters with these numbers: what they are to Python 2"""
    return text.translate(_LETTERS) if has_bytes(text) else text


def shown(text: str) -> str:
    """The letters that a text, or these bytes, write"""
    if not has_bytes(text):
        return text
    said = text.translate(_LETTERS)
    try:
        return said.encode("latin-1").decode("utf-8") if is_bytes(text) else said
    except UnicodeError:
        return said


def _real(value: Any, raw: bool = False) -> Any:
    """The value that is held. raw: an empty text beside bytes is one of bytes"""
    if value is None or value is ...:
        raise Unknown
    if value is NOTHING:
        return None
    if isinstance(value, str):
        return value.translate(_LETTERS).encode("latin-1") if is_bytes(value) else b"" if raw and not value else letters_of(value)
    if isinstance(value, list):
        return [_real(one, raw) for one in value]
    if isinstance(value, tuple) and value[:1] == ("t",):
        if isinstance(value[1], tuple):
            return str.maketrans({_real(a): _real(b) for a, b in value[1]})
        given = [_real(one, raw) for one in value[1:]]
        return bytes.maketrans(*given[:2]) if raw else str.maketrans(*given)
    return value


def _in_letters(value: Any) -> Any:
    """To Python 2, where a truth value is one as well"""
    if isinstance(value, list):
        return [_in_letters(one) for one in value]
    return letters_of(value) if isinstance(value, str) else _real(value)


def _with_bytes(value: Any) -> bool:
    return is_bytes(value) if isinstance(value, str) else any(map(_with_bytes, value)) if isinstance(value, (list, tuple)) else False


def _run(function: Callable[..., Any], given: Sequence[Any], named: Mapping[str, Any] = {}) -> Any:
    raw = any(map(_with_bytes, given)) or any(map(_with_bytes, named.values()))
    try:
        return held(function(*[_real(one, raw) for one in given], **{name: _real(one, raw) for name, one in named.items()}))
    except (TypeError, AttributeError, struct.error):
        if not raw and "" not in given:
            raise
    if not raw:                                                     # (is it an empty text, or are they no bytes?)
        return held(function(*[_real(one, True) for one in given], **{name: _real(one, True) for name, one in named.items()}))
    return held(function(*[_in_letters(one) for one in given], **{name: _in_letters(one) for name, one in named.items()}))


def _other(value: Any) -> Any:
    """What this can be as well: 1 is True, a list is a row in round brackets, and bytes are a text to Python 2"""
    if isinstance(value, int) and value in (0, 1):
        return bool(value)
    return tuple(map(_real, value)) if isinstance(value, list) else _in_letters(value)


def _either(make: Callable[[List[Any]], Any], given: Sequence[Any]) -> Any:
    """What it makes of these, and of what they can be as well"""
    out: List[Any] = []
    for form in (_real, _other, lambda one: _real(one, True)) if "" in given else (_real, _other):      # type: ignore[attr-defined]
        try:
            got = held(make([form(one) for one in given]))
        except _STOPS:
            continue
        if got not in out:
            out.append(got)
    if not out:
        raise ValueError
    return out[0] if len(out) == 1 else Either(out)


# -- texts of values --------------------------------------------------------------------------------------------------------


def in_text(value: Any) -> Any:
    """str(value), and what stands in f"{value}" """
    return value if value and isinstance(value, str) and not has_bytes(value) else _either(lambda v: str(v[0]), [value])


def filled(value: Any, shape: str) -> str:
    """The shape of a field for a text: a 0 in front of the width fills it up with zeros. (An error before Python 3.10; and the machine that reads a
    program here is not the one it runs on)"""
    return "0<" + shape if shape[:1] == "0" and shape[1:2] not in ("<", ">", "=", "^") and isinstance(value, str) else shape


class _Fields(string.Formatter):
    """text.format(), and format() itself, as from Python 3.10 on"""

    def format_field(self, value: Any, shape: str) -> Any:
        return format(value, filled(value, shape))


_OLD = _Fields() if sys.version_info < (3, 10) else None


def in_field(value: Any, how: str, shape: str = "") -> Any:
    """f"{value!r:>8}": how is r, s, a or nothing"""
    if _BIG_RE.search(shape):
        return ...
    try:
        return _either(lambda v: (_OLD.format_field if _OLD is not None else format)({"r": repr, "a": ascii, "s": str}.get(how, lambda x: x)(v[0]), shape), [value])
    except Unknown:
        return ...
    except _STOPS:
        return None


def too_wide(shape: str) -> bool:
    """Does the shape of a field ask for more letters than a text has here?"""
    return _BIG_RE.search(shape) is not None


def sizes_fit(text: str, row: Sequence[Any]) -> bool:
    """Is no width and no precision of text % row more than a text has here? They are read as Python reads them: a key in brackets, the flags (every 0 in
    front is one), the width, a dot and the precision, one of h l L, the letter; a star takes its number from the row. (Not: five digits anywhere in the
    text. A port in an address is no width; and bytes have widths too)"""
    at, size, taken = 0, len(text), 0
    while True:
        at = text.find("%", at) + 1
        if not at:
            return True
        if text[at:at + 1] == "(":
            deep = 1
            at += 1
            while at < size and deep:
                deep += (text[at] == "(") - (text[at] == ")")
                at += 1
            taken = len(row)                                        # (with a key nothing is taken from a row: a star finds no number)
        while at < size and text[at] in "-+ #0":
            at += 1
        for second in (False, True):
            if text[at:at + 1] == "*":
                one = row[taken] if taken < len(row) else None
                taken += 1
                at += 1
                if isinstance(one, int) and abs(one) > _WIDEST:
                    return False
            else:
                end = at
                while end < size and text[end] in "0123456789":
                    end += 1
                if len(text[at:end].lstrip("0")) > 4:
                    return False
                at = end
            if second or text[at:at + 1] != ".":
                break
            at += 1
        if text[at:at + 1] in ("h", "l", "L"):
            at += 1
        taken += text[at:at + 1] != "%"
        at += 1


def by_percent(text: str, value: Any) -> Any:
    """text % value"""
    row = value if isinstance(value, list) else [value]
    if text.count("%") > 64 or not sizes_fit(letters_of(text), row):
        raise Unknown
    if is_bytes(text):
        return _run(lambda shape, given: shape % tuple(given), [text, row])
    return _either(lambda v: letters_of(text) % tuple(v), row)


def _by_fields(text: str, given: Sequence[Any], named: Mapping[str, Any]) -> Any:
    """text.format(...)"""
    if text.count("{") > 64 or re.search("[{}]", _FIELD_RE.sub("", text)) or any(_BIG_RE.search(m.group()) for m in _FIELD_RE.finditer(text)):
        raise Unknown                                               # (a width of five digits in a field; five digits beside the fields are a part of the text)
    many = len(given)
    write = letters_of(text).format if _OLD is None else lambda *row, **names: _OLD.vformat(letters_of(text), row, names)
    return _either(lambda v: write(*v[:many], **dict(zip(named, v[many:]))), [*given, *named.values()])


# -- encodings --------------------------------------------------------------------------------------------------------------


def _pressed(how: str, raw: Any, wide: int = 15) -> bytes:
    """What was made shorter, when it is no longer than a text here can be"""
    data = raw.encode("latin-1") if isinstance(raw, str) else raw
    if not data and how in ("gzip", "bz2"):
        return b""
    if how in ("bz2", "lzma"):
        if bz2 is None:
            raise Unknown
        opened: Any = bz2.BZ2Decompressor() if how == "bz2" else lzma.LZMADecompressor(memlimit=1 << 26)
        out = opened.decompress(data, _MOST)
    else:
        opened = zlib.decompressobj(31 if how == "gzip" else wide)
        out = opened.decompress(data, _MOST)
    if not opened.eof:
        if len(out) < _MOST:
            raise ValueError
        raise Unknown
    if opened.unused_data and how != "zlib":
        raise Unknown                                               # (there is another one behind it)
    return bytes(out)


def _coded(text: str, name: str, how: str = "utf-8", errors: str = "strict", any_: bool = False) -> Any:
    """text.encode(how, errors) and its way back. any_: by codecs.encode, that knows more than how letters are written"""
    how_ = how.lower().replace("-", "_").replace(" ", "_")
    if how_ in _OTHER_CODES or name == "encode" and how_ in _PRESSED:
        raise Unknown
    value = _real(text)
    if how_ in _PRESSED:
        return held(_pressed(_PRESSED[how_], value))
    if how_ in _TURNED:                                             # (Python 2 knows them in "...".decode() as well)
        if how_ in ("rot13", "rot_13"):
            return held(codecs.encode(value.decode("latin-1") if isinstance(value, bytes) else value, "rot13"))
        return held((codecs.encode if name == "encode" else codecs.decode)(value.encode("latin-1") if isinstance(value, str) else value, how_.replace("base_64", "base64")))
    try:
        codecs.lookup(how)
        if errors != "strict":
            codecs.lookup_error(errors)
    except LookupError:
        raise Unknown from None                                     # (the program can bring one of its own)
    if name == "encode":
        return held((value.decode("latin-1") if isinstance(value, bytes) else value).encode(how, errors))
    return held((value.encode("utf-8") if isinstance(value, str) else value).decode(how, errors))


# -- methods ----------------------------------------------------------------------------------------------------------------


def _too_long(text: str, name: str, given: Sequence[Any]) -> bool:
    if name in _WIDE:
        return any(isinstance(one, int) and one * (len(text) + 1) > _MOST for one in given)
    if name == "replace" and len(given) > 1 and isinstance(given[0], str) and isinstance(given[1], str):
        return (text.count(given[0]) + 1) * len(given[1]) > MOST_LETTERS
    return name == "join" and bool(given) and isinstance(given[0], list) and sum(len(one) + len(text) for one in given[0] if isinstance(one, str)) > MOST_LETTERS


def _method(text: str, name: str, given: List[Any], named: Mapping[str, Any]) -> Any:
    if name in _SAME:
        return text
    if name in ("encode", "decode"):
        said = dict(zip(("encoding", "errors"), given), **named)
        if not all(isinstance(one, str) for one in said.values()):
            raise Unknown
        return _coded(text, name, letters_of(said.get("encoding", "utf-8")), letters_of(said.get("errors", "strict")))
    if name == "format":
        return _by_fields(text, given, named)
    if name == "__mod__":
        return by_percent(text, given[0])
    if name not in METHODS and name not in ANSWERS or name == "format_map" or _too_long(text, name, given):
        raise Unknown
    if name == "join" and isinstance(given[0], list) and given[0] and all(isinstance(one, int) and 0 <= one < 256 for one in given[0]):
        given = [[chr(one) for one in given[0]]]                    # (the letters of bytes, to Python 2)
    return _run(lambda owner, *rest, **more: getattr(owner, name)(*rest, **more), [text, *given], named)


def method(text: str, name: str, given: List[Any], named: Mapping[str, Any] = {}) -> Any:
    """What a method of a text, or of bytes, gives; ... when it is not worked out here, None where the program stops"""
    try:
        return _method(text, name, given, named)
    except Unknown:
        return ...
    except _STOPS:
        return None


def of_number(number: int, name: str, given: List[Any], named: Mapping[str, Any] = {}) -> Any:
    """(1702257004).to_bytes(4, "big")"""
    try:
        if name == "to_bytes" and any(isinstance(one, int) and one > LONGEST for one in (*given, *named.values())):
            return ...
        if name == "to_bytes" and len(given) + len(named) < 2:      # (what is left out has a value since Python 3.11)
            given = [*given, *[1, "big"][len(given):]] if not named else given
        return _run(lambda n, *rest, **more: getattr(n, name)(*rest, **more), [number, *given], named) if name in NUMBER_METHODS else ...
    except Unknown:
        return ...
    except _STOPS:
        return None


# -- patterns ---------------------------------------------------------------------------------------------------------------


def pattern_of(said: Any, flags: int = 0) -> str:
    """re.compile(said, flags) as it is held: /said/im, or /said/b... for one of bytes"""
    if not isinstance(said, str) or flags & ~sum(map(int, _FLAGS.values())) & ~int(re.U):
        raise Unknown
    return "/%s/%s" % (letters_of(said), "".join(name for name, one in _FLAGS.items() if flags & one) + "b" * _with_bytes(said))


def said_by(pattern: str) -> str:
    """The text of /said/im"""
    text, _, flags = pattern[1:].rpartition("/")
    return str(held(text.encode("latin-1"))) if "b" in flags else text


def by_pattern(name: str, pattern: str, given: List[Any], named: Mapping[str, Any] = {}) -> Any:
    """re.compile(...).sub(by, text), findall, split; match, search and fullmatch give the groups under their numbers and names"""
    try:
        return _by_pattern(name, pattern, given, dict(named))
    except Unknown:
        return ...
    except _STOPS:
        return None


def _by_pattern(name: str, pattern: str, given: List[Any], named: Dict[str, Any]) -> Any:
    order = {"sub": ("repl", "string", "count"), "subn": ("repl", "string", "count"), "split": ("string", "maxsplit")}.get(name, ("string",))
    if len(given) > len(order) or name not in ("sub", "subn", "split", "findall", "finditer", "match", "search", "fullmatch"):
        raise Unknown
    said = dict(zip(order, given), **named)
    text, most = said["string"], said.get(order[-1], 0) if len(order) > 1 and order[-1] in said and order[-1] != "string" else 0
    raw = pattern[pattern.rindex("/"):].endswith("b")
    if not isinstance(text, str) or set(said) - set(order) or not isinstance(most, int):
        raise Unknown
    letters = letters_of(text)
    made = jh_patterns.compiled(pattern[:-1] + "a" * ("a" not in pattern[pattern.rindex("/"):]) if raw else pattern, "python", letters)
    if made is None:
        raise Unknown

    def back(one: Any) -> Any:
        return held(one.encode("latin-1") if raw and isinstance(one, str) else one)
    if name in ("sub", "subn"):
        by = said["repl"]
        if not isinstance(by, str) or (sum(1 for _ in made.made.finditer(letters)) + 1) * len(by) > _MOST:
            raise Unknown
        got = made.made.subn(letters_of(by), letters, count=most)
        return back(got[0]) if name == "sub" else [back(got[0]), got[1]]
    if name in ("split", "findall"):
        row = made.made.split(letters, maxsplit=most) if name == "split" else made.made.findall(letters)
        return [[back(part) for part in one] if isinstance(one, tuple) else back(one) for one in row]

    def found(m: "re.Match[str]") -> Dict[str, Any]:
        return {**{str(i): back(one) for i, one in enumerate((m.group(), *m.groups()))}, **{key: back(one) for key, one in m.groupdict().items()}, BEGINS: m.start(), ENDS: m.end()}
    if name == "finditer":
        return [found(m) for m in made.made.finditer(letters)]
    m = getattr(made.made, name)(letters)
    return NOTHING if m is None else found(m)


# -- functions --------------------------------------------------------------------------------------------------------------


def _to_bytes(value: Any, *how: Any) -> Any:
    if isinstance(value, int):
        if value > LONGEST:
            raise Unknown
        return bytes(value)
    if isinstance(value, str):                                      # (without an encoding: Python 2)
        return value.encode(*how) if how else value
    return bytes(value)


def _exact_int(*given: Any, **named: Any) -> Any:
    """int(...), and of figures however many. (The Python that reads refuses more than 4,300 in one piece; the program that is read can switch that off,
    and an older Python never had it: what stands behind the call is followed with the number)"""
    try:
        return int(*given, **named)
    except ValueError:
        said = given[0].decode("latin-1") if given and isinstance(given[0], (bytes, bytearray)) else given[0] if given else None
        base = named.get("base", given[1] if len(given) > 1 else 10)
        m = re.fullmatch(r"\s*([+-]?)((?:[0-9a-zA-Z]_?)*[0-9a-zA-Z])\s*", said) if isinstance(said, str) and len(said) > 4300 else None
        if m is None or len(given) + len(named) > 2 or not isinstance(base, int) or isinstance(base, bool) or not 2 <= base <= 36:
            raise
        return of_figures(m.group(1) + m.group(2).replace("_", ""), base)


def _power(a: int, b: int, *by: int) -> Any:
    if not by and (b < 0 or a.bit_length() * b > 1 << 14) or by and max(a.bit_length(), b.bit_length(), by[0].bit_length()) > 512:
        raise Unknown
    return pow(a, b, *by)


def _literal(text: Any) -> Any:
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        return ast.literal_eval(text.decode("utf-8") if isinstance(text, bytes) else text)


def _struct(how: Callable[..., Any]) -> Callable[..., Any]:
    def one(shape: Any, *given: Any) -> Any:
        if _BIG_RE.search(shape if isinstance(shape, str) else shape.decode("latin-1")) or struct.calcsize(shape) > _MOST:
            raise Unknown
        return how(shape, *given)
    return one


_FUNCTIONS: Dict[str, Callable[..., Any]] = {
    "chr": chr, "unichr": chr, "ord": lambda c: c if isinstance(c, int) else ord(c), "int": _exact_int, "hex": hex, "oct": oct, "bin": bin, "abs": abs, "round": round, "sum": sum, "divmod": divmod, "pow": _power,
    "bytes": _to_bytes, "bytearray": _to_bytes, "memoryview": lambda raw: raw, "bytes.fromhex": bytes.fromhex, "bytearray.fromhex": bytes.fromhex, "int.from_bytes": int.from_bytes,
    "base64.decodebytes": base64.decodebytes, "base64.decodestring": base64.decodebytes, "base64.encodebytes": base64.encodebytes, "base64.encodestring": base64.encodebytes,
    "urllib.parse.unquote": urllib.parse.unquote, "urllib.parse.unquote_plus": urllib.parse.unquote_plus, "urllib.parse.unquote_to_bytes": urllib.parse.unquote_to_bytes,
    "urllib.parse.quote": urllib.parse.quote, "urllib.parse.quote_plus": urllib.parse.quote_plus, "urllib.unquote": urllib.parse.unquote, "urllib.unquote_plus": urllib.parse.unquote_plus,
    "html.unescape": html.unescape, "html.escape": html.escape, "textwrap.dedent": textwrap.dedent, "quopri.decodestring": quopri.decodestring, "json.loads": json.loads,
    "ast.literal_eval": _literal, "struct.pack": _struct(struct.pack), "struct.unpack": _struct(struct.unpack), "shlex.split": shlex.split, "shlex.quote": shlex.quote,
    "shlex.join": lambda row: " ".join(map(shlex.quote, row)), "unicodedata.normalize": unicodedata.normalize, "unicodedata.lookup": unicodedata.lookup, "string.capwords": string.capwords,
    "zlib.decompress": lambda raw, wbits=15, bufsize=0: _pressed("zlib", raw, wbits), "gzip.decompress": lambda raw: _pressed("gzip", raw), "bz2.decompress": lambda raw: _pressed("bz2", raw),
    "lzma.decompress": lambda raw: _pressed("lzma", raw), "float": float, "bool": bool, "math.floor": math.floor, "math.ceil": math.ceil, "math.trunc": math.trunc,
    "textwrap.wrap": textwrap.wrap, "textwrap.fill": textwrap.fill, "array.array": lambda kind, items=b"": items if kind == "u" else _to_bytes(items) if kind in ("B", "b", "c") else None,
    "io.StringIO": lambda text="": text, "io.BytesIO": lambda raw=b"": raw, "operator.neg": operator.neg, "operator.invert": operator.invert, "operator.inv": operator.inv,
    **{"base64." + name: getattr(base64, name) for name in ("b64decode", "standard_b64decode", "urlsafe_b64decode", "b32decode", "b32hexdecode", "b16decode", "a85decode", "b85decode", "b64encode",
                                                            "standard_b64encode", "urlsafe_b64encode", "b32encode", "b16encode", "a85encode", "b85encode") if hasattr(base64, name)},
    **{"binascii." + name: getattr(binascii, name) for name in ("unhexlify", "a2b_hex", "a2b_base64", "a2b_qp", "a2b_uu", "hexlify", "b2a_hex", "b2a_base64", "b2a_qp", "b2a_uu")}}
_SIGNED = {"operator." + name: sign for name, sign in (("xor", ast.BitXor), ("sub", ast.Sub), ("floordiv", ast.FloorDiv), ("truediv", ast.Div), ("and_", ast.BitAnd), ("or_", ast.BitOr),
                                                       ("lshift", ast.LShift), ("rshift", ast.RShift), ("pow", ast.Pow))}
FUNCTIONS = frozenset(_FUNCTIONS) | frozenset(_SIGNED) | {"str", "repr", "ascii", "format", "codecs.decode", "codecs.encode", "operator.mod", "operator.mul"} | \
    {"re." + name for name in ("sub", "subn", "split", "findall", "finditer", "match", "search", "fullmatch", "compile")}
# they give a number, and a list
NUMBERS = frozenset(("ord", "int", "abs", "round", "sum", "pow", "float", "bool", "int.from_bytes", "math.floor", "math.ceil", "math.trunc", "operator.neg", "operator.invert", "operator.inv", *_SIGNED))
LISTS = frozenset(("divmod", "re.findall", "re.split", "re.finditer", "re.subn", "shlex.split", "struct.unpack", "textwrap.wrap"))


def _function(name: str, given: List[Any], named: Dict[str, Any]) -> Any:
    first = given[0]
    if name not in FUNCTIONS and name[:4] != "str." and name[:6] != "bytes.":
        raise Unknown
    if name[:4] == "str." or name[:6] == "bytes." and name != "bytes.fromhex":
        return _method(first, name.partition(".")[2], given[1:], named) if isinstance(first, str) else None
    if name == "str":
        return in_text(first) if len(given) + len(named) < 2 else _method(first, "decode", given[1:], named)
    if name in ("bytes", "bytearray") and isinstance(first, str) and len(given) + len(named) > 1:
        return _method(first, "encode", given[1:], named)
    if name in ("repr", "ascii", "format"):
        return in_field(first, name[0] if name != "format" else "", letters_of(given[1]) if len(given) > 1 else "")
    if name in ("codecs.decode", "codecs.encode"):
        said = {"encoding": "utf-8", **dict(zip(("encoding", "errors"), given[1:])), **named}
        return _coded(first, name[7:], letters_of(said["encoding"]), letters_of(said.get("errors", "strict")), True) if set(said) <= {"encoding", "errors"} else ...
    if name in _SIGNED:
        return reckoned(_SIGNED[name], first, given[1])
    if name == "operator.mod":
        return by_percent(first, given[1]) if isinstance(first, str) else first % given[1]
    if name == "operator.mul":
        return _method(first, "__mul__", given[1:], {}) if isinstance(first, str) else first * given[1] if isinstance(first, int) and isinstance(given[1], int) else ...
    if name[:3] == "re.":
        flags = named.pop("flags", 0)
        places = {"re.compile": 1, "re.sub": 4, "re.subn": 4, "re.split": 3}.get(name, 2)
        flags = given.pop() if len(given) > places else flags
        if not isinstance(flags, int):
            raise Unknown
        said_ = first[1] if isinstance(first, tuple) and first[0] == "x" else pattern_of(first, flags)
        return ("x", said_) if name == "re.compile" else _by_pattern(name[3:], said_, given[1:], named)
    if name in ("urllib.parse.quote", "urllib.parse.quote_plus", "shlex.quote", "shlex.join") and _with_bytes(given):
        raise Unknown
    return _run(_FUNCTIONS[name], given, named)


def function(name: str, given: List[Any], named: Mapping[str, Any] = {}) -> Any:
    """What a function gives; ... when it is not worked out here, None where the program stops"""
    try:
        if not given:
            return "" if name in ("str", "bytes", "bytearray", "io.StringIO", "io.BytesIO") else 0 if name in ("int", "float", "bool") else None if name in FUNCTIONS else ...
        return _function(name, list(given), dict(named))
    except Unknown:
        return ...
    except _STOPS:
        return None


def reckoned(sign: type, a: Any, b: Any) -> Any:
    """a // b, a << b of two numbers; ... for what would be too long, and None where the program stops"""
    try:
        if sign is ast.Pow and isinstance(a, int) and isinstance(b, int) and b >= 0:
            return ... if a.bit_length() * b > 1 << 14 else a ** b
        if sign in (ast.LShift, ast.RShift):
            return None if b < 0 else ... if b > 4096 or a.bit_length() > 1 << 14 else a << b if sign is ast.LShift else a >> b
        if sign is ast.Mult:
            return a * b if abs(a) < 1 << 32 and abs(b) < 1 << 32 else ...
        how = _RECKONS.get(sign)
        got = how(a, b) if how is not None else ...
        return got if isinstance(got, int) or isinstance(got, float) and math.isfinite(got) else ...
    except _STOPS:
        return None


_RECKONS: Dict[type, Callable[[Any, Any], Any]] = {
    ast.Pow: operator.pow,
    ast.Sub: operator.sub, ast.FloorDiv: operator.floordiv, ast.Mod: operator.mod, ast.Div: operator.truediv, ast.BitXor: operator.xor, ast.BitOr: operator.or_, ast.BitAnd: operator.and_}


# -- what the program's own functions are asked for ------------------------------------------------------------------------


def places(pattern: str, text: str, most: int) -> Any:
    """Where re.sub(pattern, function, text) asks its function: from, to, and what is found there under its numbers and names; ... when that is not worked out"""
    try:
        got = _by_pattern("finditer", pattern, [text], {})
    except _STOPS + (Unknown,):
        return ...
    return got[:most or None]


def template(text: str, named: Mapping[str, Any]) -> Any:
    """string.Template(text).substitute(...)"""
    try:
        return in_text(string.Template(letters_of(text)).substitute({name: _real(one) for name, one in named.items()}))
    except Unknown:
        return ...
    except _STOPS:
        return None


def template_names(text: str) -> List[str]:
    return [m.group("named") or m.group("braced") for m in string.Template.pattern.finditer(text) if m.group("named") or m.group("braced")]
