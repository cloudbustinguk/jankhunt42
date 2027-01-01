"""What PHP's own functions make of texts, numbers and lists that are known. To PHP a text is a row of bytes, and so it is here: one
letter, up to \\xff, for each byte (as_bytes, and as_text for the way back). strlen("é") is 2, and substr("éa", 2) is "a": who counts
letters instead reads another name than the one that is called. Nothing is run. What is not worked out here is ... and never a guess."""
import base64
import json
import math
import re
import zlib
from html.entities import html5, name2codepoint
from typing import Any, Dict, List, Optional, Union
from urllib.parse import parse_qsl, quote

import jh_patterns
from jh_texts import FIGURES, LONGEST, Either, as_bytes, decoded, in_base

_UPPER = {i: i - 32 for i in range(97, 123)}
_LOWER = {i: i + 32 for i in range(65, 91)}
_BLANKS = " \t\n\r\0\v"
_NUMBER_RE = re.compile(r"[ \t\n\r\v\f]*([+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?)")
_FORMAT_RE = re.compile(r"%(?:([0-9]+)\$)?((?:[-+0 ]|'.)*)([0-9]*)(?:\.([0-9]+))?l?(.)", re.S)
_CODES = {"utf-8": "utf-8", "utf8": "utf-8", "iso-8859-1": "latin-1", "latin1": "latin-1", "8bit": "latin-1", "ascii": "ascii", "us-ascii": "ascii", "utf-16be": "utf-16-be",
          "utf-16le": "utf-16-le", "utf-32be": "utf-32-be", "utf-32le": "utf-32-le", "ucs-2be": "utf-16-be", "ucs-2le": "utf-16-le", "windows-1252": "cp1252", "cp1252": "cp1252"}


def _signs(said: str) -> str:
    """The letters of a text, for the functions that count those: mb_substr"""
    return said if said.isascii() else said.encode("latin-1").decode("utf-8")


def number(value: Any) -> Union[int, float]:
    """What a text is where a number is wanted: " 12abc" is 12, "1e2" is 100"""
    if isinstance(value, (int, float)):
        return value
    m = _NUMBER_RE.match(str(value))
    if m is None:
        return 0
    return _in_digits(m.group(1)) if re.fullmatch(r"[+-]?[0-9]+", m.group(1)) else float(m.group(1))


def _in_digits(said: str, base: int = 10) -> int:
    """-0012. Of a very long row only the begin: Python reads no more than 4300 figures, and it is far beyond 64 bits anyway"""
    figures = said.lstrip("+-").lstrip("0")
    return int(figures[:400] or "0", base) * (-1 if said[:1] == "-" else 1)


def held(value: Union[int, float]) -> int:
    """The nearest whole number of 64 bits: what is too large in a text becomes the largest one"""
    return 0 if isinstance(value, float) and not math.isfinite(value) else min(max(int(value), -1 << 63), (1 << 63) - 1)


def whole(value: Any, base: int = 10) -> int:
    """intval("0x1A", 16)"""
    if isinstance(value, float):                                    # (a number itself loses what stands before these 64 bits)
        return ((int(value) if math.isfinite(value) else 0) + (1 << 63)) % (1 << 64) - (1 << 63)
    if isinstance(value, int) or base == 10:
        return held(number(value))
    said = str(value).lstrip(" \t\n\r\v\f").lower()
    m = re.match(r"([+-]?)(0x|0b|0)?", said)
    assert m is not None
    base = base or {"0x": 16, "0b": 2, "0": 8}.get(m.group(2), 10)
    begins = m.end() if m.group(2) and {"0x": 16, "0b": 2}.get(m.group(2)) == base else m.end(1)
    digits = re.match("[%s]*" % "0123456789abcdefghijklmnopqrstuvwxyz"[:base], said[begins:])
    return held(_in_digits(m.group(1) + (digits.group() if digits else ""), base))


def in_figures(x: float, digits: int = 14) -> str:
    """echo $x: with 14 figures; with 17, and no more than it takes, for var_export"""
    if x != x or x in (math.inf, -math.inf):
        return "NAN" if x != x else "INF" if x > 0 else "-INF"
    if not x:
        return "-0" if math.copysign(1, x) < 0 else "0"
    said = "%.*e" % (digits - 1, abs(x)) if digits < 17 else _shortest(abs(x))
    front, _, behind = said.partition("e")
    power, figures = int(behind), front.replace(".", "").rstrip("0")
    at = power + 1
    if at < -3 or at > digits:
        text = figures[0] + "." + (figures[1:] or "0") + "E" + ("+" if power >= 0 else "-") + str(abs(power))
    elif at <= 0:
        text = "0." + "0" * -at + figures
    else:
        text = figures + "0" * (at - len(figures)) if len(figures) <= at else figures[:at] + "." + figures[at:]
    return "-" + text if x < 0 else text


def _shortest(x: float) -> str:
    for digits in range(1, 18):
        said = "%.*e" % (digits - 1, x)
        if float(said) == x:
            return said
    return "%.16e" % x


def written(value: Any) -> str:
    """A number as a text: 3.0 is "3", 1e25 is "1.0E+25" """
    return in_figures(value) if isinstance(value, float) else str(value)


def cut(size: int, given: List[Any]) -> slice:
    """array_slice, substr: from, how many"""
    a = given[0] if given[0] >= 0 else max(0, size + given[0])
    if len(given) < 2 or given[1] is None:
        return slice(a, None)
    return slice(a, a + given[1] if given[1] >= 0 else max(a, size + given[1]))


def formatted(text: str, given: List[Any]) -> Any:
    """sprintf("%2$s%1$05d", ...)"""
    out, at, i = [], 0, 0
    while True:
        begin = text.find("%", at)
        if begin < 0:
            break
        out.append(text[at:begin])
        if text[begin + 1:begin + 2] == "%":
            out.append("%")
            at = begin + 2
            continue
        m = _FORMAT_RE.match(text, begin)
        if m is None or m.group(5) not in "sducoxXbeEfF%":
            return ...
        at, how = m.end(), m.group(5)
        if how == "%":
            out.append("%")
            continue
        value = given[int(m.group(1)) - 1] if m.group(1) else given[i]
        i += not m.group(1)
        marks = re.findall(r"'.|.", m.group(2), re.S)
        fill = next((one[-1] for one in reversed(marks) if one not in "-+"), " ")
        left, plus = "-" in marks, "+" in marks
        wide, exact = min(int(m.group(3) or 0), LONGEST + 1), m.group(4)
        if how == "c":
            out.append(chr(int(number(value)) % 256))
            continue
        signed = False
        if how == "s":
            said = written(value)[:None if exact is None else int(exact)]
        elif how in "eEfF":
            n = float(number(value))
            n = n if n or how in "fF" else 0.0                      # (-0.0 has its sign there alone)
            said = ("%" + ("+" if plus else "") + "." + str(min(int(exact if exact is not None else 6), 53)) + how) % n
            said = re.sub(r"(?i)(e[+-])0+(?=[0-9])", r"\1", said)
            signed = said[:1] in "+-"
        elif how == "d":
            said = ("%+d" if plus else "%d") % int(number(value))
            signed = said[:1] in "+-"
        else:
            said = format(int(number(value)) % (1 << 64), {"u": "d"}.get(how, how))
        more = fill * (wide - len(said))
        out.append(said + more if left else said[0] + more + said[1:] if signed and fill == "0" else more + said)
    out.append(text[at:])
    return "".join(out)


def _marks(given: str) -> str:
    """The letters that trim takes away: "a..z" are all of them"""
    out, i = [], 0
    while i < len(given):
        if given[i + 1:i + 3] == ".." and i + 3 < len(given) and given[i + 3] >= given[i]:
            out += map(chr, range(ord(given[i]), ord(given[i + 3]) + 1))
            i += 4
            continue
        if given[i:i + 2] != "..":
            out.append(given[i])
        i += 1
    return "".join(out)


def replaced(old: Any, new: Any, text: Any, any_case: bool) -> Any:
    if isinstance(text, list):
        return [replaced(old, new, one, any_case) for one in text]
    for i, one in enumerate(old if isinstance(old, list) else [old]):
        by = written(new if not isinstance(new, list) else new[i] if i < len(new) else "")
        if written(one):
            text = re.sub(re.escape(written(one)), lambda _: by, written(text), flags=re.I | re.A) if any_case else written(text).replace(written(one), by)
        if len(text) > LONGEST:
            return ...
    return text


def pattern_of(said: Any, text: str) -> Optional[jh_patterns.Pattern]:
    """The pattern /a/u as it is to be used with this text"""
    return jh_patterns.compiled(said.lstrip(" \t\n\r\v\f"), "php", text, (_signs, as_bytes)) if isinstance(said, str) else None


def put_in(by: str, m: jh_patterns.Match) -> str:
    """What preg_replace puts in the place of a match: $1, ${1} and \\1"""
    def one(x: "re.Match[str]") -> str:
        which = x.group(1) or x.group(2) or x.group(3)
        return x.group(4) if which is None else (m.groups[int(which)] or "") if int(which) < len(m.groups) else ""
    return re.sub(r"\\([0-9]{1,2})|\$([0-9]{1,2})|\$\{([0-9]{1,2})\}|\\([\\$])", one, by)


def by_pattern(name: str, given: List[Any]) -> Any:
    """preg_replace, preg_split"""
    if name == "preg_split":
        text = written(given[1])
        flags, most = given[3] if len(given) > 3 else 0, given[2] if len(given) > 2 else -1
        pattern = pattern_of(given[0], text)
        if pattern is None or flags not in (0, 1) or not isinstance(most, int) or flags and most > 0:
            return [...]
        return [x for x in jh_patterns.splits(pattern, text, most) if x or not flags]
    if isinstance(given[2], list):
        return [by_pattern(name, given[:2] + [one] + given[3:]) for one in given[2]]
    text, most = written(given[2]), given[3] if len(given) > 3 else -1
    for i, said in enumerate(given[0] if isinstance(given[0], list) else [given[0]]):
        by = written(given[1] if not isinstance(given[1], list) else given[1][i] if i < len(given[1]) else "")
        pattern = pattern_of(said, text)
        if pattern is None or not isinstance(most, int):
            return ...
        text = pattern.put(text, lambda m, by=by: put_in(by, m), max(0, most)) if most else text     # type: ignore[misc]
        if len(text) > LONGEST:
            return ...
    return text


def told(m: jh_patterns.Match, names: Dict[str, int], all_of_them: bool = False) -> Any:
    """What a match is to a program: [0 => whole, "name" => a, 1 => a], up to the last part that is there"""
    last = max(i for i, one in enumerate(m.groups) if one is not None or all_of_them)
    return _with_names([one or "" for one in m.groups[:last + 1]], names)


def _with_names(row: List[Any], names: Dict[str, int]) -> Any:
    if not names:
        return row
    out: Dict[str, Any] = {}
    called = {i: name for name, i in names.items()}
    for i, one in enumerate(row):
        if i in called:
            out[called[i]] = one
        out[str(i)] = one
    return out


def groups(name: str, given: List[Any]) -> Any:
    """What preg_match puts into its third argument"""
    text, how = written(given[1]), given[2] if len(given) > 2 else 0
    pattern = pattern_of(given[0], text)
    if pattern is None or how not in ((0,) if name == "preg_match" else (0, 1, 2)):
        return [...]
    if name == "preg_match":
        first = pattern.first(text)
        return told(first, pattern.names) if first else []
    rows = [m for m, _ in zip(pattern.each(text), range(LONGEST))]
    if how == 2:
        return [told(m, pattern.names) for m in rows]
    return _with_names([[m.groups[i] or "" for m in rows] for i in range(pattern.made.groups + 1)], pattern.names)


def read_json(text: str) -> Any:
    """json_decode"""
    def refused(what: str) -> None:
        raise ValueError(what)

    def shown(value: Any) -> Any:
        return as_bytes(value) if isinstance(value, str) else [shown(one) for one in value] if isinstance(value, list) else \
            {as_bytes(k): shown(v) for k, v in value.items()} if isinstance(value, dict) else value
    return shown(json.loads(_signs(text), parse_constant=refused))


def _inflated(text: str, name: str) -> Any:
    """gzinflate, gzuncompress, gzdecode: as much of it as a name can be long"""
    raw = text.encode("latin-1")
    for how in {"gzinflate": (-15,), "gzuncompress": (15,), "gzdecode": (31,)}.get(name, (47, -15)):
        reader = zlib.decompressobj(how)
        try:
            out = reader.decompress(raw, LONGEST + 1)
        except zlib.error:
            continue
        return out.decode("latin-1") if reader.eof and len(out) <= LONGEST else ...
    return ...


def queried(text: Any) -> Any:
    """parse_str("a=b&c=d", $into)"""
    rows = parse_qsl(written(text), keep_blank_values=True, encoding="latin-1", max_num_fields=LONGEST)
    return {re.sub(r"[ .]", "_", k): v for k, v in rows} if not any("[" in k for k, _ in rows) else ...


def _folder(path: str) -> str:
    """dirname("/a/b") is "/a" """
    kept = path.rstrip("/")
    if not kept:
        return "/" if path else ""
    folder = kept.rpartition("/")[0]
    return folder.rstrip("/") or ("/" if "/" in kept else ".")


def parts(name: str, given: List[Any]) -> Any:
    """The parts of a path, an address or a settings text, by their names"""
    text, how = written(given[0]), given[1] if len(given) > 1 else None
    if name == "pathinfo":
        last = text.rstrip("/").rpartition("/")[2]
        stem, dot, end = last.rpartition(".")
        got = {**({"dirname": _folder(text)} if text else {}), "basename": last, **({"extension": end} if dot else {}), "filename": stem if dot else last}
        return got if how is None else got.get({1: "dirname", 2: "basename", 4: "extension", 8: "filename"}.get(how, "?"), "") if how in (1, 2, 4, 8) else got if how == 15 else ...
    if name == "parse_url":
        m = re.fullmatch(r"(?:([A-Za-z][\w+.-]*):)?//(?:([^/?#:@]*)(?::([^/?#@]*))?@)?([^/?#:@\[\]]+)(?::([0-9]{1,5}))?(/[^?#]*)?(?:\?([^#]*))?(?:#(.*))?", text, re.S | re.A)
        if m is None:
            m = re.fullmatch(r"()()()()()([^?#:]+)(?:\?([^#]*))?(?:#(.*))?", text, re.S)
        if m is None or how is not None and not isinstance(how, int) or re.search(r"[\0-\x1f\x7f]", text):
            return ...
        whole_names = ("scheme", "host", "port", "user", "pass", "path", "query", "fragment")
        names = ("scheme", "user", "pass", "host", "port", "path", "query", "fragment")
        known = {k: m.group(i + 1) for i, k in enumerate(names) if m.group(i + 1)}
        whole = {k: int(known[k]) if k == "port" else known[k] for k in whole_names if k in known}
        return whole if how in (None, -1) else whole.get(dict(enumerate(whole_names)).get(how, "?"))
    rows = [re.fullmatch(r"\s*([\w.]+)\s*=\s*(?:\"([^\"$\\]*)\"|'([^']*)'|([^\"';$&|^~!(){}]*?))\s*", line) for line in text.splitlines() if line.strip() and line.strip()[0] not in ";["]
    return {m.group(1): next(g for g in m.groups()[1:] if g is not None) for m in rows if m} if all(rows) and how is None else ...


def _numeric(value: Any) -> bool:
    return isinstance(value, (int, float)) or re.fullmatch(r"[ \t\n\r\v\f]*[+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?[ \t\n\r\v\f]*", str(value)) is not None


def equal(a: Any, b: Any) -> bool:
    """a == b: "10" is "1e1" """
    return number(a) == number(b) if _numeric(a) and _numeric(b) else written(a) == written(b)


def _greatest(name: str, given: List[Any]) -> Any:
    numeric = [_numeric(one) for one in given]
    if not given or any(numeric) and not all(numeric):
        return ...
    return (max if name == "max" else min)(given, key=number if numeric[0] else written)


def of_list(name: str, first: List[Any], rest: List[Any]) -> Any:
    """Of a list whose items are all known"""
    if name in ("count", "sizeof"):
        return len(first)
    if name in ("array_sum", "array_product"):
        total: Any = 1 if name[-1] == "t" else 0
        for one in first:
            total = total * number(one) if name[-1] == "t" else total + number(one)
        return total
    if name in ("max", "min"):
        return _greatest(name, first)
    if name == "array_unique":
        return list(dict.fromkeys(first))
    if name == "array_pad":
        many = abs(rest[0]) - len(first)
        return ([rest[1]] * many + first if rest[0] < 0 else first + [rest[1]] * many) if 0 < many <= LONGEST else first
    if name in ("array_diff", "array_intersect"):
        others = {written(x) for one in rest for x in one}
        return [x for x in first if (written(x) in others) == (name[-1] == "t")]
    if name in ("next", "key", "array_key_first", "array_key_last"):
        return (first[1] if len(first) > 1 else None) if name == "next" else None if not first else len(first) - 1 if name[-1] == "t" and name != "array_key_first" else 0
    return [...]


def _entities(text: str, flags: int, all_of_them: bool) -> str:
    """&lt;b&gt; &#101;val: only what ends with a ";" is one"""
    known: Any = html5 if flags & 48 == 48 else name2codepoint

    def one(m: "re.Match[str]") -> str:
        name = m.group(1)
        if name[0] == "#":
            code = int(name[2:], 16) if name[1] in "xX" else int(name[1:])
            if not (32 <= code < 127 or code in (9, 10, 13) or 160 <= code < 0xd800 or 0xe000 <= code < 0x110000):
                return m.group()
            said = chr(code)
        else:
            said = known.get(name + ";", "") if known is html5 else chr(known[name]) if name in known else "'" if name == "apos" and flags & 48 else ""
        if not said or said == '"' and not flags & 2 or said == "'" and flags & 3 != 3 or not all_of_them and said not in "&<>\"'":
            return m.group()
        return as_bytes(said)
    return re.sub(r"&(#[xX][0-9a-fA-F]{1,8}|#[0-9]{1,9}|[A-Za-z][A-Za-z0-9]{1,40});", one, text)


def _recoded(text: str, come: Any, to: Any) -> Any:
    """iconv, mb_convert_encoding"""
    a, b = (re.sub(r"(?i)//(?:translit|ignore)\Z", "", str(one)).lower() for one in (come, to))
    if a == "base64" and b in _CODES:
        return decoded(text, "php b64")
    if b == "base64" and a in _CODES:
        return base64.b64encode(text.encode("latin-1")).decode()
    if a in ("html-entities", "html") and b == "utf-8":
        return _entities(text, 3, True)
    return text.encode("latin-1").decode(_CODES[a]).encode(_CODES[b]).decode("latin-1") if a in _CODES and b in _CODES else ...


def _of_letters(name: str, text: str, rest: List[Any]) -> Any:
    """The functions that count letters, not bytes"""
    said = _signs(text)
    if name == "mb_substr":
        return as_bytes(said[cut(len(said), rest)])
    if name == "mb_strlen":
        return len(said)
    if name == "mb_ord":
        return ord(said[0]) if said else ...
    if name == "mb_str_split":
        size = rest[0] if rest else 1
        return [as_bytes(said[i:i + size]) for i in range(0, len(said), size)] if size > 0 else None
    if name in ("mb_strtolower", "mb_strtoupper", "mb_convert_case"):
        how = {"mb_strtolower": 1, "mb_strtoupper": 0}.get(name, rest[0] if rest else None)
        return as_bytes(said.upper() if how == 0 else said.lower()) if how in (0, 1) and (text.isascii() or name != "mb_convert_case") else ...
    if name in ("mb_strpos", "mb_strrpos", "mb_stripos"):
        what = _signs(written(rest[0]))
        at = -1 if len(rest) > 1 else said.lower().find(what.lower()) if name == "mb_stripos" else said.rfind(what) if name == "mb_strrpos" else said.find(what)
        return at if at >= 0 else ... if len(rest) > 1 else 0
    if name == "mb_str_pad":
        return as_bytes(_padded(said, rest[0], _signs(written(rest[1])) if len(rest) > 1 else " ", rest[2] if len(rest) > 2 else 1))
    if name == "mb_strrev":
        return as_bytes(said[::-1])
    return ...


def _padded(text: str, wide: int, fill: str, how: int) -> Any:
    room = wide - len(text)
    if room <= 0:
        return text
    if wide > LONGEST or not fill:
        return ...
    before = room if how == 0 else room // 2 if how == 2 else 0
    return (fill * before)[:before] + text + (fill * (room - before))[:room - before]


def _wrapped(text: str, wide: int, by: str, hard: bool) -> Any:
    """wordwrap: a new line where a word would go over the edge"""
    if not by or wide == 0 and hard or len(text) * (len(by) + 1) > LONGEST or text.endswith(by):         # (that end is not the same in every version)
        return ...
    out, last, blank, i = [], 0, 0, 0
    while i < len(text):
        if text[i] == by[0] and text.startswith(by, i) and i + len(by) < len(text):
            out.append(text[last:i + len(by)])
            i += len(by) - 1
            last = blank = i + 1
        elif text[i] == " ":
            if i - last >= wide:
                out.append(text[last:i] + by)
                last = i + 1
            blank = i
        elif i - last >= wide and hard and last >= blank:
            out.append(text[last:i] + by)
            last = blank = i
        elif i - last >= wide and last < blank:
            out.append(text[last:blank] + by)
            last = blank = blank + 1
        i += 1
    return "".join(out) + text[last:]


_BY_HAND: Dict[str, Any] = {
    "strrev": lambda t: t[::-1], "strtolower": lambda t: t.translate(_LOWER), "strtoupper": lambda t: t.translate(_UPPER), "ucfirst": lambda t: t[:1].translate(_UPPER) + t[1:],
    "lcfirst": lambda t: t[:1].translate(_LOWER) + t[1:], "strval": lambda t: t, "strlen": len, "count": len, "ord": lambda t: ord(t[0]) if t else 0,
    "bin2hex": lambda t: t.encode("latin-1").hex(), "base64_encode": lambda t: base64.b64encode(t.encode("latin-1")).decode(),
    "hex2bin": lambda t: bytes.fromhex(t).decode("latin-1") if re.fullmatch(r"(?:[0-9a-fA-F]{2})*", t) else None, "str_rot13": lambda t: decoded(t, "rot13"),
    "rawurldecode": lambda t: re.sub(r"%([0-9a-fA-F]{2})", lambda m: chr(int(m.group(1), 16)), t),
    "urldecode": lambda t: re.sub(r"%([0-9a-fA-F]{2})", lambda m: chr(int(m.group(1), 16)), t.replace("+", " ")),
    "rawurlencode": lambda t: quote(t.encode("latin-1"), safe="-_.~"), "urlencode": lambda t: quote(t.encode("latin-1"), safe="-_. ").replace("~", "%7E").replace(" ", "+"),
    "stripslashes": lambda t: re.sub(r"(?s)\\(.?)", lambda m: "\0" if m.group(1) == "0" else m.group(1), t),
    "stripcslashes": lambda t: re.sub(r"(?s)\\(?:x([0-9a-fA-F]{1,2})|([0-7]{1,3})|(.?))", lambda m: chr(int(m.group(1), 16)) if m.group(1) else chr(int(m.group(2), 8) & 255) if m.group(2) else
                                      {"n": "\n", "t": "\t", "r": "\r", "a": "\a", "v": "\v", "b": "\b", "f": "\f"}.get(m.group(3), m.group(3) or "\\"), t),
    "addslashes": lambda t: re.sub(r"(['\"\\])", r"\\\1", t).replace("\0", "\\0"), "nl2br": lambda t: re.sub(r"(\r\n|\n\r|\n|\r)", r"<br />\1", t),
    "htmlspecialchars": lambda t: t.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;").replace("'", "&#039;"),
    "strip_tags": lambda t: t if "<" not in t and "\0" not in t else ..., "utf8_encode": lambda t: t.encode("utf-8").decode("latin-1"),
    "utf8_decode": lambda t: _signs(t) if all(ord(c) < 256 for c in _signs(t)) else ..., "quotemeta": lambda t: re.sub(r"([.\\+*?\[^\]$()])", r"\\\1", t),
    "quoted_printable_decode": lambda t: re.sub(r"=([0-9a-fA-F]{2})|=[ \t]*\r?\n", lambda m: chr(int(m.group(1), 16)) if m.group(1) else "", t),
}


def worked_out(name: str, given: List[Any]) -> Optional[Any]:
    """What a function gives for these texts, numbers and lists; ... when it is not worked out here, None for nothing"""
    try:
        return _worked_out(name, given[0], given[1:])
    except (ValueError, TypeError, AttributeError, IndexError, OverflowError, KeyError, re.error, UnicodeError, RecursionError, MemoryError):
        return ...


def _number_in(text: str, base: int) -> Union[int, float]:
    """What these figures are, in this base: a whole number of 64 bits, and a floating one from there on. Other signs are left out"""
    n: Union[int, float] = 0
    for c in text.lower():
        digit = FIGURES.find(c)
        if 0 <= digit < base:
            if isinstance(n, int) and n * base + digit >= 1 << 63:
                n = float(n)
            n = n * base + digit
    return n


def _figures_of(n: Union[int, float], base: int) -> Any:
    """A number in this base. A floating one is divided again and again, and what does not fit into it comes out wrong: as it does there"""
    if isinstance(n, int):
        return in_base(n, base) or ...
    if not 2 <= base <= 36 or not math.isfinite(n):
        return ...
    n, out = float(math.floor(n)), ""
    while not out or n >= 1:
        n, out = n / base, FIGURES[int(math.fmod(n, base))] + out
    return out


def _worked_out(name: str, first: Any, rest: List[Any]) -> Any:
    given = [first, *rest]
    if name in ("implode", "join"):
        glue, items = (first, rest[0]) if rest else ("", first)
        return written(glue).join(map(written, items)) if isinstance(items, list) else written(items).join(map(written, glue))
    if name in ("sprintf", "vsprintf"):
        return formatted(written(first), rest if name[0] == "s" else list(rest[0]))
    if name in ("str_replace", "str_ireplace"):
        return replaced(first, rest[0], rest[1], name == "str_ireplace")
    if name in ("preg_replace", "preg_split"):
        return by_pattern(name, given)
    if name == "range":
        a, b, by = first, rest[0], abs(rest[1]) if len(rest) > 1 else 1
        letters = isinstance(a, str) and isinstance(b, str) and not (_numeric(a) or _numeric(b)) and a and b
        a, b = (ord(a[0]), ord(b[0])) if letters else (whole(a), whole(b))
        row = range(a, b + (1 if b >= a else -1), by if b >= a else -by)
        return [chr(x) if letters else x for x in row] if len(row) <= LONGEST else [...]
    if name == "array_fill":
        return [rest[1]] * rest[0] if 0 <= rest[0] <= LONGEST else [...]
    if name in ("array_search", "in_array"):
        return next((i if name[0] == "a" else 1 for i, x in enumerate(rest[0]) if equal(x, first)), 0)
    if name in ("max", "min") and rest:
        return _greatest(name, given)
    if isinstance(first, list):
        return of_list(name, first, rest)
    if name in ("floor", "ceil", "round", "abs", "sqrt"):
        x = number(first)
        if name == "round" and rest and rest[0]:
            return ...
        return abs(x) if name == "abs" else math.floor(x) if name == "floor" else math.ceil(x) if name == "ceil" else math.sqrt(x) if name == "sqrt" and x >= 0 else \
            int(math.copysign(math.floor(abs(x) + 0.5), x)) if name == "round" else ...
    if name in ("intdiv", "pow", "fmod"):
        x, y = number(first), number(rest[0])
        if name == "pow":
            return x ** y if abs(y) < 64 and abs(x) < 1 << 32 and (x or y >= 0) else ...
        if not y:
            return ...
        if name == "fmod":
            return math.fmod(x, y)
        return abs(int(x)) // abs(int(y)) * (1 if int(x) * int(y) >= 0 else -1)
    if name in ("intval", "dechex", "decbin", "decoct", "chr", "mb_chr"):
        n = whole(first, rest[0] if name == "intval" and rest else 10)
        if name == "mb_chr":
            return as_bytes(chr(n)) if 0 <= n < 0xd800 or 0xe000 <= n < 0x110000 else ...
        return n if name == "intval" else chr(n % 256) if name == "chr" else format(n % (1 << 64), {"dechex": "x", "decbin": "b", "decoct": "o"}[name])
    text = written(first)
    if name in ("hexdec", "bindec", "octdec", "base_convert"):
        base = {"hexdec": 16, "bindec": 2, "octdec": 8}.get(name) or whole(rest[0])
        if not 2 <= base <= 36:
            return ...
        return _number_in(text, base) if name != "base_convert" else _figures_of(_number_in(text, base), whole(rest[1]))
    if name in ("gzinflate", "gzuncompress", "gzdecode", "zlib_decode"):
        return _inflated(text, name) if not rest else ...
    if name == "json_decode":
        return read_json(text) if len(rest) < 2 else ...
    if name[:3] == "mb_" and name != "mb_convert_encoding":
        return _of_letters(name, text, rest)
    if name == "explode":
        if not text:
            return None
        got = written(rest[0]).split(text)
        if len(rest) > 1 and isinstance(rest[1], int):
            got = written(rest[0]).split(text, max(0, rest[1] - 1)) if rest[1] >= 0 else got[:rest[1]]
        return got
    if name == "substr":
        return text[cut(len(text), rest)]
    if name == "substr_replace":
        if isinstance(rest[0], list) or isinstance(rest[1], list):
            return ...
        part = cut(len(text), rest[1:])
        stop = len(text) if part.stop is None else min(part.stop, len(text))
        return text[:part.start] + written(rest[0]) + text[max(stop, min(part.start, len(text))):]
    if name == "strtr":
        if len(rest) > 1:
            return text.translate({ord(x): y for x, y in zip(written(rest[0]), written(rest[1]))})
        pairs = {k: written(v) for k, v in rest[0].items() if k}
        return re.sub("|".join(re.escape(k) for k in sorted(pairs, key=len, reverse=True)), lambda m: pairs[m.group()], text) if pairs else text
    if name == "str_repeat":
        return text * rest[0] if 0 <= rest[0] * len(text) <= LONGEST else ...
    if name in ("str_split", "chunk_split"):
        size = rest[0] if rest else 76 if name == "chunk_split" else 1
        pieces = [text[i:i + size] for i in range(0, len(text), size)] if size > 0 else []
        return "".join(x + (written(rest[1]) if len(rest) > 1 else "\r\n") for x in pieces or [""]) if name == "chunk_split" else \
            pieces or (Either(([], [""])) if size > 0 else None)    # (of an empty text it is empty since PHP 8.2)
    if name == "wordwrap":
        return _wrapped(text, rest[0] if rest else 75, written(rest[1]) if len(rest) > 1 else "\n", bool(rest[2]) if len(rest) > 2 else False)
    if name in ("trim", "ltrim", "rtrim", "chop"):
        return getattr(text, {"trim": "strip", "ltrim": "lstrip"}.get(name, "rstrip"))(_marks(written(rest[0])) if rest else _BLANKS) if not rest or rest[0] != "" else text
    if name == "base64_decode":
        said = re.sub(r"[ \t\r\n]", "", text)
        ends = len(said) - len(said.rstrip("="))
        if rest and rest[0] and (not re.fullmatch(r"[A-Za-z0-9+/]*={0,2}", said) or (len(said) - ends) % 4 == 1 or ends and len(said) % 4):
            return None                                             # (false)
        return decoded(text, "php b64")
    if name == "basename":
        last = text.rstrip("/").rpartition("/")[2]
        return last[:-len(rest[0])] if rest and rest[0] and last.endswith(rest[0]) and last != rest[0] else last
    if name == "dirname":
        for _ in range(min(rest[0], 64) if rest else 1):
            text = _folder(text)
        return text
    if name == "strtok":
        return next((part for part in re.split("[" + re.escape(written(rest[0])) + "]", text) if part), None) if rest and rest[0] else ...
    if name == "str_getcsv":
        return text.split(written(rest[0]) if rest else ",") if '"' not in text and text and len(rest) < 2 else [...]
    if name == "filter_var":
        return text if not rest else ...
    if name in ("strpos", "stripos", "strrpos"):
        what = written(rest[0])
        if name == "stripos":
            text, what = text.translate(_LOWER), what.translate(_LOWER)
        at = ... if len(rest) > 1 and name == "strrpos" else text.rfind(what) if name == "strrpos" else text.find(what, cut(len(text), rest[1:]).start if len(rest) > 1 else 0)
        return at if at is ... or at >= 0 else 0
    if name in ("strstr", "stristr", "strrchr"):
        what = written(rest[0])
        at = text.find(what) if name == "strstr" else text.translate(_LOWER).find(what.translate(_LOWER)) if name == "stristr" else text.rfind(what[:1] or "\0")
        return None if at < 0 else text[:at] if len(rest) > 1 and rest[1] else text[at:]
    if name in ("str_contains", "str_starts_with", "str_ends_with"):
        return int({"str_contains": text.__contains__, "str_starts_with": text.startswith, "str_ends_with": text.endswith}[name](written(rest[0])))
    if name in ("strcmp", "strncmp", "strcasecmp", "strncasecmp"):              # (how far they are apart is not the same everywhere)
        a, b = (text, written(rest[0])) if len(rest) < 2 else (text[:rest[1]], written(rest[0])[:rest[1]])
        return 0 if (a.translate(_LOWER) == b.translate(_LOWER) if "case" in name else a == b) else ...
    if name == "substr_count":
        return text.count(written(rest[0])) if len(rest) < 2 and rest[0] else ...
    if name in ("strspn", "strcspn"):
        m = re.match("[%s%s]*" % ("^" if name == "strcspn" else "", re.escape(written(rest[0]))), text) if len(rest) < 2 and rest[0] else None
        return len(m.group()) if m else ...
    if name == "strpbrk":
        m = re.search("(?s)[" + re.escape(written(rest[0])) + "].*", text) if rest[0] else None
        return m.group() if m else None
    if name == "str_pad":
        return _padded(text, rest[0], written(rest[1]) if len(rest) > 1 else " ", rest[2] if len(rest) > 2 else 1)
    if name == "ucwords":
        return re.sub(r"(?s)(\A|[%s])([a-z])" % re.escape(written(rest[0]) if rest and rest[0] else " \t\r\n\f\v"), lambda m: m.group(1) + m.group(2).upper(), text) if not rest or rest[0] else ...
    if name in ("html_entity_decode", "htmlspecialchars_decode"):
        return _entities(text, rest[0] if rest and isinstance(rest[0], int) else 3, name[4] == "_")
    if name in ("iconv", "mb_convert_encoding"):
        return _recoded(written(rest[1]), first, rest[0]) if name == "iconv" else _recoded(text, rest[1] if len(rest) > 1 else "utf-8", rest[0])
    return _BY_HAND[name](text) if name in _BY_HAND else ...
