"""What JavaScript's own functions make of texts and numbers that are known. To JavaScript a letter beyond U+FFFF is two signs, and so
it is here (jh_texts.halves): "😀eval".slice(2) is "eval". What is in a Buffer are bytes: one that is no ASCII sign is held as \\udc80 to
\\udcff, a half of a letter that stands alone. Nothing is run. What is not worked out here is ... and never a guess."""
import base64
import binascii
import itertools
import json
import posixpath
import re
import unicodedata
from typing import Any, List, Optional
from urllib.parse import quote

import jh_patterns
from jh_texts import LONGEST, MOST_LETTERS, decoded, halves, in_base, joined

BLANK = " \t\n\r\v\f\xa0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a\u2028\u2029\u202f\u205f\u3000\ufeff"
_LETTERS = (joined, halves)
_WHOLE_RE = re.compile(r"[+-]?(?:[0-9]+\.?[0-9]*|\.[0-9]+)(?:[eE][+-]?[0-9]+)?")
_BYTE_RE = re.compile(r"(?<![\ud800-\udbff])[\udc80-\udcff]")


class Unknown(Exception):
    """This is not worked out here"""


class Stops(Unknown):
    """The program ends with an error there"""


def text_of(value: Any) -> str:
    """String(value)"""
    if isinstance(value, str):
        return value
    if isinstance(value, bool) or not isinstance(value, (int, list)):
        raise Unknown
    if isinstance(value, list):
        return ",".join(map(text_of, value))
    if abs(value) >= 1 << 53:
        raise Unknown
    return str(value)


def number_of(value: Any) -> Any:
    """Number(value): None is no number (NaN)"""
    if isinstance(value, int):
        return value
    said = text_of(value).strip(BLANK)
    if not said:
        return 0
    m = re.fullmatch(r"0([xX][0-9a-fA-F]+|[bB][01]+|[oO][0-7]+)", said)
    if m:
        return int(said, 0)
    if said in ("Infinity", "+Infinity", "-Infinity"):
        raise Unknown
    if re.fullmatch(r"[+-]?[0-9]+", said):
        short = said.lstrip("+-").lstrip("0")                       # (zeros in front count for nothing, however many)
        if len(short) > 308:
            raise Unknown                                           # (Infinity)
        return int(short or "0") * (-1 if said[:1] == "-" else 1)
    return float(said) if _WHOLE_RE.fullmatch(said) else None


def whole_of(value: Any) -> int:
    """Where a whole number is wanted, NaN is 0"""
    got = number_of(value)
    return int(got) if got is not None and abs(got) < 1 << 53 else 0 if got is None else 1 << 53 if got > 0 else -(1 << 53)


# -- the bytes of a Buffer --------------------------------------------------------------------------------------------------


def as_buffer(raw: bytes) -> str:
    return raw.decode("ascii") if raw.isascii() else "".join(chr(b if b < 128 else 0xdc00 + b) for b in raw)


def bytes_of(said: str) -> bytes:
    """The bytes this Buffer holds"""
    if said.isascii():
        return said.encode()
    if any(c > "\x7f" and not "\udc80" <= c <= "\udcff" for c in said):
        raise Unknown
    return bytes(ord(c) & 0xff for c in said)


def is_buffer(said: str) -> bool:
    return not said.isascii() and _BYTE_RE.search(said) is not None


def _code(how: Any) -> str:
    said = str(how).lower()
    return {"utf-8": "utf8", "binary": "latin1", "ucs2": "utf16le", "ucs-2": "utf16le", "utf-16le": "utf16le"}.get(said, said)


def _shown(raw: bytes, how: str) -> str:
    """buffer.toString(how)"""
    if how == "utf8":
        return halves(raw.decode("utf-8", "replace"))
    if how == "latin1":
        return raw.decode("latin-1")
    if how == "ascii":
        return "".join(chr(b & 0x7f) for b in raw)
    if how == "hex":
        return raw.hex()
    if how == "base64":
        return base64.b64encode(raw).decode()
    if how == "base64url":
        return base64.urlsafe_b64encode(raw).decode().rstrip("=")
    if how == "utf16le":
        return "".join(chr(raw[i] | raw[i + 1] << 8) for i in range(0, len(raw) - 1, 2))
    raise Unknown


def _held(said: str, how: str) -> bytes:
    """Buffer.from(said, how)"""
    if how == "utf8":
        return joined(said).encode("utf-8", "replace") if not re.search("[\ud800-\udfff]", joined(said)) else re.sub("[\ud800-\udfff]", "\ufffd", joined(said)).encode()
    if how in ("latin1", "ascii"):
        return bytes(ord(c) & 0xff for c in said)
    if how == "hex":
        m = re.match(r"(?:[0-9a-fA-F]{2})*", said)
        return bytes.fromhex(m.group() if m else "")
    if how in ("base64", "base64url"):
        got = decoded(said, "b64")
        if got is None:
            raise Unknown
        return got.encode("latin-1")
    if how == "utf16le":
        return said.encode("utf-16-le", "surrogatepass")
    raise Unknown


# -- the methods of a text --------------------------------------------------------------------------------------------------


def put_in(by: str, whole: str, m: jh_patterns.Match, names: Any) -> str:
    """What replace puts in the place of a match: $$, $&, $` and $' are not themselves in it."""
    parts = len(m.groups) - 1

    def of(sign: "re.Match[str]") -> str:
        said = sign.group(1)
        if said:
            two, one = int(said), int(said[0])
            if len(said) == 2 and 0 < two <= parts:
                return m.groups[two] or ""
            return (m.groups[one] or "") + said[1:] if 0 < one <= parts else sign.group()
        if sign.group(2) is not None:
            return sign.group() if not names else (m.groups[names[sign.group(2)]] or "") if sign.group(2) in names else ""
        return {"$$": "$", "$&": m.groups[0] or "", "$`": whole[:m.begin], "$'": whole[m.end:]}[sign.group()]
    return re.sub(r"\$(?:[$&`']|([0-9]{1,2})|<([^>]*)>)", of, by)


def pattern_of(said: Any, text: str) -> Optional[jh_patterns.Pattern]:
    """/a/g as it is to be used with this text"""
    return jh_patterns.compiled(said[1], "js", text, _LETTERS) if isinstance(said, tuple) else None


def _by_pattern(text: str, name: str, given: List[Any]) -> Any:
    pattern, flags, back = pattern_of(given[0], text), given[0][1].rpartition("/")[2], [...] if name[0] in "sm" and name != "search" else ...
    if pattern is None:
        return back
    if name == "split":
        limit = None if len(given) < 2 else whole_of(given[1]) & 0xffffffff
        return jh_patterns.splits(pattern, text, limit) if limit != 0 else []
    if name == "search":
        first = pattern.first(text)
        return first.begin if first else -1
    if name == "matchAll":
        return [m.groups for m in itertools.islice(pattern.each(text), LONGEST)] if "g" in flags else back
    if name == "match":
        if "g" in flags:
            return [m.groups[0] for m in pattern.each(text)] or None
        first = pattern.first(text)
        return back if first and pattern.names else first.groups if first else None
    by = text_of(given[1])
    return _short(pattern.put(text, lambda m: put_in(by, text, m, pattern.names), 0 if "g" in flags else 1))


def _short(text: str) -> Any:
    return text if len(text) <= MOST_LETTERS else ...


def _replaced(text: str, old: str, by: str, every: bool) -> Any:
    out, at = [], 0
    while True:
        begin = text.find(old, at + (not old and bool(out)))
        if begin < 0 or not old and out and at + 1 > len(text):
            break
        out += [text[at:begin], put_in(by, text, jh_patterns.Match(begin, begin + len(old), [old]), {})]
        at = begin + len(old)
        if not every:
            break
        if len(out) > MOST_LETTERS // 4:
            return ...
    return _short("".join(out) + text[at:])


def method(text: str, name: str, given: List[Any]) -> Any:
    """What a method of a text gives; ... when it gives something that is not followed, None for nothing."""
    try:
        return _method(text, name, given)
    except (Unknown, IndexError, TypeError, ValueError, KeyError, OverflowError, MemoryError):
        return [...] if name in ("split", "match", "matchAll") else ...


def _method(text: str, name: str, given: List[Any]) -> Any:
    if name in ("toString", "valueOf"):
        if name == "valueOf":
            return text
        raw = bytes_of(text) if given or is_buffer(text) else b""   # (bytes.toString("base64"))
        ends = [whole_of(one) for one in given[1:3]]
        return _shown(raw[slice(*(ends if len(ends) == 2 else [*ends, None]))] if ends else raw, _code(given[0]) if given else "utf8") if given or raw else text
    if name == "normalize":
        return halves(unicodedata.normalize(given[0] if given else "NFC", joined(text)))
    if name in ("replace", "replaceAll", "split", "match", "matchAll", "search") and given and isinstance(given[0], tuple):
        return _by_pattern(text, name, given)
    if name in ("replace", "replaceAll"):
        return _replaced(text, text_of(given[0]), text_of(given[1]), name != "replace") if len(given) > 1 else ...
    if name == "split":
        parts = [text] if not given else list(text) if given[0] == "" else text.split(text_of(given[0]))
        return parts if len(given) < 2 else parts[:whole_of(given[1]) & 0xffffffff]
    if name in ("match", "matchAll", "search"):
        return _by_pattern(text, name, [("x", "/" + text_of(given[0]) + "/" + "g" * (name == "matchAll"))]) if given and given[0] else ... if name == "search" else [...]
    if name == "concat":
        return _short(text + "".join(map(text_of, given)))
    first, more = whole_of(given[0]) if given else 0, [whole_of(one) for one in given[1:]]
    if name == "at":
        return text[first] if -len(text) <= first < len(text) else None
    if name == "charAt":
        return text[first] if 0 <= first < len(text) else ""
    if name == "charCodeAt":
        return ord(text[first]) if 0 <= first < len(text) else None
    if name == "codePointAt":
        return ord(joined(text[first:first + 2])[0]) if 0 <= first < len(text) else None
    if name in ("slice", "subarray"):
        return text[first:more[0] if more else None]
    if name == "substring":
        a, b = max(0, first), max(0, more[0]) if more else len(text)
        return text[min(a, b):max(a, b)]
    if name == "substr":
        a = max(0, len(text) + first) if first < 0 else first
        return text[a:a + max(0, more[0])] if more else text[a:]
    if name == "repeat":
        return text * first if 0 <= first * len(text) <= LONGEST and first >= 0 else ...
    if name in ("padStart", "padEnd"):
        fill, wide = text_of(given[1]) if len(given) > 1 else " ", first - len(text)
        if first > LONGEST:
            return ...
        pad = (fill * wide)[:wide] if wide > 0 else ""
        return pad + text if name == "padStart" else text + pad
    if name == "indexOf":
        return text.find(text_of(given[0]), min(len(text), max(0, more[0]) if more else 0))
    if name == "lastIndexOf":
        what = text_of(given[0])
        if more and number_of(given[1]) is None:
            raise Unknown
        return text.rfind(what, 0, max(0, more[0]) + len(what) if more else None)
    if name[:4] == "trim":
        text = text.lstrip(BLANK) if name not in ("trimEnd", "trimRight") else text
        return text.rstrip(BLANK) if name not in ("trimStart", "trimLeft") else text
    if name in ("toLowerCase", "toLocaleLowerCase", "toUpperCase", "toLocaleUpperCase"):
        return halves(joined(text).lower() if "Lower" in name else joined(text).upper())
    return ...


# -- functions --------------------------------------------------------------------------------------------------------------


def _unquoted(said: str, kept: str) -> str:
    """decodeURI(Component): `kept`: what stays as it is written"""
    def one(m: "re.Match[str]") -> str:
        letters, out, at = bytes.fromhex(m.group().replace("%", "")).decode("utf-8"), [], 0
        for c in letters:
            size = len(c.encode()) * 3
            out.append(m.group()[at:at + size] if c in kept else c)
            at += size
        return halves("".join(out))
    if re.search(r"%(?![0-9a-fA-F]{2})", said):
        raise Stops
    try:
        return re.sub(r"(?:%[0-9a-fA-F]{2})+", one, said)
    except UnicodeDecodeError:
        raise Stops from None


def _integer(text: str, base: Any) -> Any:
    """parseInt"""
    base = whole_of(base) if base is not None else 0
    m = re.match(r"([+-]?)(0[xX])?([0-9A-Za-z]*)", text.strip(BLANK))
    assert m is not None
    if m.group(2) and base in (0, 16):
        base, said = 16, m.group(3)
    else:
        base, said = base or 10, (m.group(2) or "") + m.group(3)
    if not 2 <= base <= 36:
        return None
    said = "".join(itertools.takewhile(lambda c: int(c, 36) < base, said))
    if len(said.lstrip("0")) > 400:
        raise Unknown                                               # (Infinity, or a number that JavaScript holds only roughly)
    return int(m.group(1) + (said.lstrip("0") or "0"), base) if said else None


def function(name: str, given: List[Any]) -> Optional[Any]:
    """What a function gives, or NaN (None)"""
    try:
        return _function(name, given)
    except (Unknown, ValueError, TypeError, AttributeError, OverflowError, MemoryError, binascii.Error):
        return ...


def stops(name: str, given: List[Any]) -> bool:
    """Does the program end with an error there? decodeURIComponent("%6"), where the text is not all put together yet. (Then nothing comes out of it.)"""
    try:
        _function(name, given)
    except Stops:
        return True
    except (Unknown, ValueError, TypeError, AttributeError, OverflowError, MemoryError, binascii.Error):
        pass
    return False


def _function(name: str, given: List[Any]) -> Optional[Any]:
    first = given[0]
    if name == "String.fromCharCode":
        return "".join(chr(whole_of(g) & 0xffff) for g in given)
    if name == "String.fromCodePoint":
        return halves("".join(chr(whole_of(g)) for g in given))
    if name == "Number":
        got = number_of(first)
        return got if got is None or got == int(got) and abs(got) < 1 << 53 and not isinstance(got, float) else int(got) if got == int(got) and abs(got) < 1 << 53 else ...
    if name == "parseInt":
        return _integer(text_of(first), given[1] if len(given) > 1 else None)
    if name == "JSON.parse":
        return _parsed(text_of(first))
    if name == "btoa":
        return base64.b64encode(text_of(first).encode("latin-1")).decode()
    if name == "atob":
        said = re.sub(r"[ \t\n\f\r]", "", text_of(first))
        said = re.sub(r"==?\Z", "", said) if len(said) % 4 == 0 else said
        if len(said) % 4 == 1 or re.search(r"[^A-Za-z0-9+/]", said):
            raise Unknown
        return decoded(said, "b64")
    if name == "TextDecoder.decode":
        raw = bytes(first) if isinstance(first, list) else bytes_of(first)
        return _shown(raw[3:] if raw[:3] == b"\xef\xbb\xbf" else raw, "utf8")
    if name == "String":
        return text_of(first) if not isinstance(first, tuple) else ...
    if name == "Buffer.from":
        if isinstance(first, list):
            return as_buffer(bytes(whole_of(one) & 0xff for one in first))
        return first if is_buffer(first) and len(given) < 2 else as_buffer(_held(first, _code(given[1]) if len(given) > 1 else "utf8"))
    if name == "unescape":
        return re.sub(r"%u([0-9A-Fa-f]{4})|%([0-9A-Fa-f]{2})", lambda m: chr(int(m.group(1) or m.group(2), 16)), text_of(first))
    if name == "escape":
        return re.sub(r"[^A-Za-z0-9@*_+./-]", lambda m: "%%%02X" % ord(m.group()) if m.group() <= "\xff" else "%%u%04X" % ord(m.group()), text_of(first))
    if name in ("decodeURIComponent", "decodeURI"):
        return _unquoted(text_of(first), "" if name[-1] == "t" else ";/?:@&=+$,#")
    if name in ("encodeURIComponent", "encodeURI"):
        return quote(joined(text_of(first)).encode("utf-8"), safe="-_.!~*'()" + ("" if name[-1] == "t" else ";,/?:@&=+$#"))
    return ...


def _parsed(said: str) -> Any:
    """JSON.parse"""
    def refused(what: str) -> None:
        raise Stops

    def shown(value: Any) -> Any:
        return halves(value) if isinstance(value, str) else [shown(one) for one in value] if isinstance(value, list) else \
            {halves(k): shown(v) for k, v in value.items()} if isinstance(value, dict) else value
    try:
        return shown(json.loads(joined(said), parse_constant=refused))
    except json.JSONDecodeError:
        raise Stops from None


def in_radix(number: Any, given: List[Any]) -> Any:
    """(14).toString(16)"""
    try:
        base = whole_of(given[0]) if given else 10
        return in_base(number, base) or ... if isinstance(number, int) and abs(number) < 1 << 53 else ...
    except Unknown:
        return ...


_PATH_TAKES = {"join": 1 << 20, "resolve": 1 << 20, "basename": 2, "normalize": 1, "dirname": 1, "extname": 1}


def path(name: str, given: List[Any]) -> Any:
    """path.basename("/a/eval.js", ".js"). Of what is not worked out, and where it stops: nothing"""
    takes = _PATH_TAKES.get(name, 0)
    given = given[:takes]
    if not takes or not all(isinstance(one, str) for one in given) or not given and name != "join":
        return ...
    text = given[0] if given else ""
    if name == "resolve":                                           # (from the last one that begins at the root; without one: from where it runs)
        begin = max((i for i, one in enumerate(given) if one[:1] == "/"), default=None)
        return ... if begin is None else "/" + posixpath.normpath("/".join(given[begin:])).lstrip("/")
    if name in ("join", "normalize"):
        whole = "/".join(one for one in given if one)
        if not whole:
            return "."
        got = posixpath.normpath(whole)
        got = got[1:] if got[:2] == "//" else got
        return got + "/" if whole[-1] == "/" and got[-1] != "/" else got
    kept = text.rstrip("/")
    folder, _, last = kept.rpartition("/")
    if name == "dirname":
        if not text:
            return "."
        if not kept:
            return "/"
        return ("//" if folder == "/" and kept[:2] == "//" else folder) or ("/" if kept[:1] == "/" else ".") if "/" in kept else "."
    if name == "extname":
        end = last[last.rfind("."):] if last.rfind(".") > 0 else ""
        return end if not (last[:1] == "." and last.strip(".") == "") else "" if last == ".." else end
    if len(given) > 1 and given[1]:
        if given[1] == text:
            return ""
        return last[:-len(given[1])] if last.endswith(given[1]) and last != given[1] and kept == text else last if kept == text else ...
    return last


_QUERY_RE = re.compile(r"[A-Za-z0-9=&_.~*-]*", re.A)
_ADDRESS_RE = re.compile(r"(https?|ftp|wss?)://(?:([A-Za-z0-9_.~-]+)(?::([A-Za-z0-9_.~-]*))?@)?([a-z0-9-]+(?:\.[a-z0-9-]*[a-z][a-z0-9-]*)*)(?::([1-9][0-9]{0,4}))?"
                         r"((?:/[A-Za-z0-9_~-][A-Za-z0-9_.~-]*|/)*)(\?[A-Za-z0-9=&_.~*-]*)?(#[A-Za-z0-9=&_.~*-]*)?")
_PORTS = {"http": "80", "https": "443", "ftp": "21", "ws": "80", "wss": "443"}


def _query(said: str) -> Any:
    if not _QUERY_RE.fullmatch(said):
        return ...
    rows = [one.partition("=") for one in said.split("&") if one]
    return {k: v for k, _, v in reversed(rows)}


def address(name: str, said: Any) -> Any:
    """new URL("http://a/b?c=d#e") and what stands behind its "?\""""
    if not isinstance(said, str):
        return ...
    if name == "URLSearchParams":
        return _query(said[1:] if said[:1] == "?" else said)
    m = _ADDRESS_RE.fullmatch(said)
    if m is None or re.fullmatch(r"(?:.*\.)?(?:[0-9]+|0x[0-9a-f]*)", m.group(4)) or "xn--" in m.group(4):
        return ...
    scheme, user, word, host, port, way, query, mark = m.groups()
    port = "" if not port or port == _PORTS[scheme] else port
    if port and int(port) > 65535:
        return ...
    at = host + (":" + port if port else "")
    who = (user or "") + (":" + word if word else "")
    return {"href": "%s://%s%s%s%s%s" % (scheme, who + "@" * bool(who), at, way or "/", query or "", mark or ""), "protocol": scheme + ":", "origin": "%s://%s" % (scheme, at),
            "username": user or "", "password": word or "", "host": at, "hostname": host, "port": port, "pathname": way or "/", "search": query if query and query != "?" else "",
            "hash": mark if mark and mark != "#" else "", "searchParams": _query((query or "?")[1:])}
