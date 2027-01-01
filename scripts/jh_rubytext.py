"""What Ruby's own methods make of texts and numbers that are known. To Ruby a text is a row of letters; a byte that is no letter is a
sign of its own, and so is every byte of a binary text ("é".b is two of them). Here the first is \\udc80 to \\udcff, as Python writes it,
and the second \\U0010ff80 to \\U0010ffff. Nothing is run. What is not worked out here is ... and never a guess."""
import base64
import json
import re
import unicodedata
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import quote, quote_plus

import jh_patterns
from jh_texts import LONGEST, MOST_LETTERS, decoded, in_base, of_figures

_BINARY = 0x10ff00
_BLANKS = " \t\n\v\f\r"
_LOWER = {i: i + 32 for i in range(65, 91)}
_UTF8, _BYTES = ("utf-8", "utf8"), ("binary", "ascii-8bit", "us-ascii", "ascii")
_DIGITS = "0123456789abcdefghijklmnopqrstuvwxyz"


class Unknown(Exception):
    """This is not worked out here"""


# -- letters and bytes ------------------------------------------------------------------------------------------------------


def as_letters(text: str) -> str:
    """Bytes that stand side by side are the letter that they write"""
    return text if text.isascii() or not re.search("[\udc80-\udcff]", text) else text.encode("utf-8", "surrogateescape").decode("utf-8", "surrogateescape")


def is_binary(text: str) -> bool:
    return not text.isascii() and max(text) >= "\U0010ff80"


def as_binary(raw: bytes) -> str:
    return raw.decode("ascii") if raw.isascii() else "".join(chr(b if b < 128 else _BINARY + b) for b in raw)


def bytes_of(text: str) -> bytes:
    if is_binary(text):
        if any("\x7f" < c < "\U0010ff80" for c in text):
            raise Unknown                                           # (the program stops: two encodings in one text)
        return bytes(ord(c) & 0xff for c in text)
    return text.encode("utf-8", "surrogateescape")


def shown(text: str) -> str:
    """The letters that a text writes on a screen"""
    return text if text.isascii() or not (is_binary(text) or re.search("[\udc80-\udcff]", text)) else bytes_of(text).decode("utf-8", "replace")


def encoded(text: str, name: str, given: List[Any]) -> Any:
    """What b, encode, force_encoding, scrub and unicode_normalize give"""
    how = given[0].lower() if given and isinstance(given[0], str) else None
    if name == "b" or name == "force_encoding" and how in _BYTES:
        return as_binary(bytes_of(text)) if name == "b" or how in _BYTES[:2] or text.isascii() else ...
    if name == "force_encoding":
        return bytes_of(text).decode("utf-8", "surrogateescape") if how in _UTF8 else ...
    if name in ("unicode_normalize", "unicode_normalize!"):
        form = given[0].upper() if given else "NFC"
        return unicodedata.normalize(form, text) if form in ("NFC", "NFD", "NFKC", "NFKD") and shown(text) == text else ...
    if name == "strict_encode" or text.isascii() and (how is None or how in _UTF8 + _BYTES + ("iso-8859-1", "utf-8-mac", "windows-1252")):
        return text
    return text if (name == "scrub" or how in _UTF8 or not given) and shown(text) == text and len(given) < 2 else ...


# -- sets of letters --------------------------------------------------------------------------------------------------------


def _set(said: str) -> Tuple[bool, List[str]]:
    """The letters of a-z, ^a-z, a\\-z: are they the ones that are not meant, and which"""
    no = len(said) > 1 and said[0] == "^"
    row = re.findall(r"(?s)\\.|.", said[no:])
    out: List[str] = []
    i = 0
    while i < len(row):
        a = row[i][-1]
        if i + 2 < len(row) and row[i + 1] == "-":
            b = row[i + 2][-1]
            if b < a or ord(b) - ord(a) > LONGEST:
                raise Unknown                                       # (the program stops there)
            out += map(chr, range(ord(a), ord(b) + 1))
            i += 3
            continue
        out.append(a)
        i += 1
    return no, out


def _among(given: List[Any]) -> Any:
    """Is a letter in all of these sets?"""
    sets = [_set(one) for one in given]
    if not sets:
        raise Unknown
    return lambda c: all((c in letters) != no for no, letters in sets)


def _translated(text: str, given: List[Any], once: bool) -> str:
    (no, old), (_, new) = _set(given[0]), _set(given[1])
    if given[1][:1] == "^" and len(given[1]) > 1:
        raise Unknown
    if not new:
        return "".join(c for c in text if (c in old) == no)
    kept = once and no and (not old or max(old) < "\u0100") and not is_binary(text)          # (tr_s leaves the letters beyond them as they are)
    by: Dict[str, str] = {}
    for i, c in enumerate(old):
        by[c] = new[min(i, len(new) - 1)]
    out: List[str] = []
    last = None
    for c in text:
        put = (new[-1] if c not in by and not (kept and c > "\xff") else None) if no else by.get(c)
        if put is None:
            out.append(c)
        elif not once or put != last:
            out.append(put)
        last = put
    return "".join(out)


# -- numbers in texts -------------------------------------------------------------------------------------------------------


def _number(text: str, base: int, strict: bool) -> Optional[int]:
    """"0x1f".hex, "12abc".to_i, Integer("0b11"): None is no number at all"""
    m = re.match(r"[ \t\n\v\f\r]*([+-]?)(0[xXbBoOdD])?([0-9A-Za-z_]*)", text)
    assert m is not None
    sign, begins, rest = m.groups()
    of = {"x": 16, "b": 2, "o": 8, "d": 10}.get((begins or " ")[-1].lower(), 0)
    if begins and of == abs(base) or base <= 0 and begins:
        base = of
        if rest[:1] == "_":
            raise Unknown
    elif begins:                                                    # (no sign of another base there: digits)
        rest = begins + rest
    if base == 0:
        base = 8 if rest[:1] == "0" and len(rest) > 1 else 10
    base = abs(base)
    if not 2 <= base <= 36:
        raise Unknown
    digits = re.match("(?i)(?:[%s](?:_(?=[%s]))?)*" % ((_DIGITS[:base],) * 2), rest)
    said = digits.group() if digits else ""
    if strict and (not said or text[m.start(3) if base != 10 else 0:] and re.sub(r"[ \t\n\v\f\r]+\Z", "", text[m.start(3) - len(rest) + len(m.group(3)) + len(said):]) != ""):
        return None
    if not said:
        return None if strict else 0
    return of_figures(sign + said.replace("_", ""), base)             # (however many figures: Ruby reads them all)


def integer(given: List[Any]) -> Any:
    """Integer("0x1A", 16)"""
    value, base = given[0], given[1] if len(given) > 1 else 0
    if not isinstance(value, str) or not isinstance(base, int):
        return value if isinstance(value, int) and len(given) < 2 else ...
    if "\0" in value or base < 0:
        return ...
    try:
        got = _number(value, base, True)
    except Unknown:
        return ...
    return got


def of_number(name: str, given: List[Any]) -> Any:
    """What a method of a whole number gives"""
    n, rest = given[0], given[1:]
    try:
        if name == "chr":
            if n < 128:
                return chr(n)
            if not rest:
                return as_binary(bytes([n]))
            return chr(n) if str(rest[0]).lower() in _UTF8 and not 0xd800 <= n < 0xe000 and n < 0x10ff80 else ...
        if name in ("to_s", "inspect", "to_sym"):
            return in_base(n, rest[0] if rest else 10)
        if name == "digits":
            base, out = rest[0] if rest else 10, []
            if n < 0 or base < 2:
                return None
            while n or not out:
                n, digit = divmod(n, base)
                out.append(digit)
            return out
        return {"divmod": lambda: list(divmod(n, rest[0])), "[]": lambda: n >> rest[0] & 1 if len(rest) < 2 and rest[0] >= 0 else ...,
                "pow": lambda: pow(n, rest[0], *rest[1:]) if 0 <= rest[0] < 1 << 16 and len(str(n)) < 20 and (len(rest) < 2 or rest[1] > 0) else ...}.get(name, lambda: ...)()
    except (ValueError, TypeError, IndexError, OverflowError, ZeroDivisionError):
        return None


# -- format -----------------------------------------------------------------------------------------------------------------

_WIDTH_RE = re.compile(r"([0-9]*)(?:\.([0-9]*))?([A-Za-z%\n\0]|\Z|\{\w+\})")       # 5.2d: the width, the precision and the letter
_NAMED_RE = re.compile(r"<\w+>")
_PLACE_RE = re.compile(r"(?<![0-9])([0-9]+)\$")              # 1$: the number of a place (looked for where digits begin, and not at each of them)
_ASCII_DIGITS = "0123456789"


def _so_many(digits: Optional[str]) -> int:
    """A width, a precision or the number of a place: no more than any text has, however many digits are written"""
    short = (digits or "").lstrip("0")
    return int(short or 0) if len(short) <= 9 else 10 ** 9


def _directive(text: str, begin: int) -> Optional[Tuple[int, str, str, Optional[str], str]]:
    """%-05.2d at `begin`: where it ends, its flags (with the numbers and the names of places), its width, its precision and its letter. Each sign is read
    once and in one way: a 0 is a flag only where the digits that it begins are not the number of a place (1$). (One pattern for all of it read a 0 in two
    ways, and tried a text that fits in neither in all of them)"""
    at, size = begin + 1, len(text)
    while at < size:
        sign = text[at]
        if sign in "-+ #":
            at += 1
        elif sign in _ASCII_DIGITS:
            end = at + 1
            while end < size and text[end] in _ASCII_DIGITS:
                end += 1
            if end < size and text[end] == "$":
                at = end + 1
                continue
            while at < end and text[at] == "0":
                at += 1
            if at < end:                                    # (what is left of the digits is the width)
                break
        else:
            named = _NAMED_RE.match(text, at) if sign == "<" else None
            if named is None:
                break
            at = named.end()
    rest = _WIDTH_RE.match(text, at)
    return None if rest is None else (rest.end(), text[begin + 1:at], rest.group(1), rest.group(2), rest.group(3))


def formatted(text: str, given: List[Any]) -> Any:
    """"%2$s%1$05d" % ["a", 1]"""
    out: List[str] = []
    at = i = 0
    while True:
        begin = text.find("%", at)
        if begin < 0:
            break
        out.append(text[at:begin])
        m = _directive(text, begin)
        if m is None or m[4][:1] == "{" or "<" in m[1]:
            return ...
        at, marks, how = m[0], m[1], m[4]
        if how == "%" or not how or how in "\n\0":
            if at - begin != 2:
                return ... if how == "%" else None
            out.append("%" if how == "%" else "%" + how)
            continue
        which = _PLACE_RE.search(marks)
        value = given[_so_many(which.group(1)) - 1] if which else given[i]
        i += which is None
        wide, exact = min(_so_many(m[2]), LONGEST), m[3]
        fill = "0" if "0" in _PLACE_RE.sub("", marks) and "-" not in marks else " "
        if how in "sp":
            if how == "p" or not isinstance(value, (str, int)):
                return ...
            said, fill = str(value)[:None if exact is None else _so_many(exact)], " "
        elif how == "c":
            said, fill = str(value)[:1] if isinstance(value, str) else of_number("chr", [value, "utf-8"]), " "
            if not isinstance(said, str) or not said:
                return ...
        elif how in "diu" or how in "xXobB" and "#" not in marks:
            number = value if isinstance(value, int) else integer([value])
            if not isinstance(number, int) or number < 0 and how not in "diu" and not re.search("[+ ]", marks):
                return ...
            said = (in_base(abs(number), {"x": 16, "X": 16, "o": 8, "b": 2, "B": 2}.get(how, 10)) or "")
            said = said.upper() if how == "X" else said
            if exact is not None:
                said, fill = said.rjust(min(_so_many(exact), LONGEST), "0"), " "
            sign = "-" if number < 0 else "+" if "+" in marks else " " if " " in marks else ""
            if fill == "0":
                said = said.rjust(wide - len(sign), "0")
            said = sign + said
        else:
            return ...
        out.append(said.ljust(wide) if "-" in marks else said.rjust(wide, " "))
    return "".join(out) + text[at:]


# -- pack and unpack --------------------------------------------------------------------------------------------------------

_KINDS = {"c": 1, "C": 1, "n": 2, "N": 4, "v": 2, "V": 4, "s": 2, "S": 2, "l": 4, "L": 4, "q": 8, "Q": 8, "j": 8, "J": 8}


def _part(how: str, raw: bytes, many: str) -> Tuple[Any, int]:
    """What stands under one sign that takes a text: that, and how many bytes it takes"""
    if how in "Hh":
        size = len(raw) * 2 if many == "*" else min(int(many or 1), len(raw) * 2)
        said = "".join("%02x" % b if how == "H" else "%02x"[::1] % ((b & 15) << 4 | b >> 4) for b in raw)[:size]
        return said, (size + 1) // 2
    if how in "Bb":
        size = len(raw) * 8 if many == "*" else min(int(many or 1), len(raw) * 8)
        return "".join(format(b, "08b") if how == "B" else format(b, "08b")[::-1] for b in raw)[:size], (size + 7) // 8
    size = len(raw) if many == "*" else min(int(many or 1), len(raw))
    said_ = raw[:size]
    if how == "A":
        said_ = said_.rstrip(b" \0")
    elif how == "Z":
        end = said_.find(b"\0")
        if end >= 0:
            said_, size = said_[:end], end + 1 if many == "*" else size
    return as_binary(said_), size


def unpacked(text: str, template: Any, offset: int = 0, one: bool = False) -> Any:
    """"eval".unpack("C*"). `one`: only the first of it"""
    raw, out, at = bytes_of(text), [], offset
    if re.sub(r"[a-zA-Z@][<>_!]*(?:\*|[0-9]+)?|\s+", "", template):
        return [...]
    for how, big, many in re.findall(r"([a-zA-Z@])([<>_!]*)(\*|[0-9]+)?", template):
        if one and out:
            return out
        if how in "HhBbaAZ":
            said, size = _part(how, raw[at:], many)
            out.append(said)
            at += size
        elif how in "mM" and how == "m":
            got = decoded(as_binary(raw[at:]) if raw[at:].isascii() else raw[at:].decode("latin-1"), "plain b64")
            if got is None:
                return [...]
            out.append(as_binary(got.encode("latin-1")))
            if not template.endswith(how + many):                   # (how much of it that takes is not said here)
                return [...]
        elif how in _KINDS and "!" not in big and "_" not in big or how == "U":
            left = LONGEST if many == "*" else int(many or 1)
            while how == "U" and left > 0 and at < len(raw):
                size = 1 if raw[at] < 0xc0 else 2 if raw[at] < 0xe0 else 3 if raw[at] < 0xf0 else 4
                out.append(ord(raw[at:at + size].decode("utf-8")))
                at, left = at + size, 0 if one else left - 1
            left = left if how != "U" else 0
            wide = _KINDS.get(how, 1)
            while left > 0 and at + wide <= len(raw):
                out.append(int.from_bytes(raw[at:at + wide], "big" if ">" in big or how in "nN" else "little", signed=how in "cslqj"))
                at, left = at + wide, left - 1
            out += [None] * (left if many != "*" and not one else 0)
        elif how == "x" and many != "*":
            at += int(many or 1)
        else:
            return [...]
    return out if None not in out else [...]


def _from_digits(said: str, how: str) -> bytes:
    """pack("H*"), pack("B*"): what is no digit counts by the last bits of its letter"""
    if how in "Bb":
        bits = "".join(str(ord(c) & 1) for c in said)
        bits += "0" * (-len(bits) % 8)
        return bytes(int(bits[i:i + 8] if how == "B" else bits[i:i + 8][::-1], 2) for i in range(0, len(bits), 8))
    digits = [int(c, 16) if c in "0123456789abcdefABCDEF" else (ord(c) & 15) + 9 & 15 if c.isascii() and c.isalpha() else ord(c) & 15 for c in said]
    digits += [0] * (len(digits) % 2)
    return bytes(b * 16 + a if how == "h" else a * 16 + b for a, b in zip(digits[::2], digits[1::2]))


def packed(template: str, items: List[Any]) -> Any:
    """[101, 118].pack("C*"); None where the program stops"""
    out: List[bytes] = []
    i, letters = 0, not re.search(r"[A-TV-Za-ln-z@]", template)
    if re.sub(r"[a-zA-Z@][<>_!]*(?:\*|[0-9]+)?|\s+", "", template):
        return ...
    for how, big, many in re.findall(r"([a-zA-Z@])([<>_!]*)(\*|[0-9]+)?", template):
        if how in "HhBb":
            said = as_binary(bytes_of(items[i]))[:None if many == "*" else int(many or 1)]
            if not said.isascii() or many not in ("", "*") and int(many) > len(said):
                return ...
            out.append(_from_digits(said, how))
            i += 1
        elif how in _KINDS and "!" not in big and "_" not in big or how == "U":
            count = len(items) - i if many == "*" else int(many or 1)
            row = items[i:i + count]
            if len(row) < count or not all(isinstance(one, int) for one in row):
                return None
            if len(row) > LONGEST:
                return ...
            wide, order = _KINDS.get(how, 1), "big" if ">" in big or how in "nN" else "little"
            out += [chr(one).encode("utf-8") if how == "U" else (one % (1 << 8 * wide)).to_bytes(wide, order) for one in row]        # type: ignore[arg-type]
            i += count
        elif how in "aAZ":
            raw = bytes_of(items[i])
            size = len(raw) + (how == "Z") if many == "*" else int(many or 1)
            if size > LONGEST:
                return ...
            out.append(raw[:size].ljust(size, b" " if how == "A" else b"\0"))
            i += 1
        elif how == "m":
            raw, wide = bytes_of(items[i]), 45 if not many or many == "*" else int(many) // 3 * 3 or 45 * (int(many) > 0)
            out.append(b"".join(base64.b64encode(raw[at:at + wide]) + b"\n" for at in range(0, len(raw), wide)) if wide else base64.b64encode(raw))
            i += 1
        elif how == "x" and many != "*":
            out.append(b"\0" * min(int(many or 1), LONGEST))
        else:
            return ...
    whole = b"".join(out)
    return whole.decode("utf-8", "surrogateescape") if letters else as_binary(whole)


# -- the methods of a text --------------------------------------------------------------------------------------------------


def after(text: str) -> Any:
    """"evak".succ is "eval": the last letter or digit goes one on, and at its end the one before it"""
    if not text:
        return ""
    if not text.isascii():
        return ...
    out, last, i = list(text), -1, len(text) - 1
    if not re.search(r"[A-Za-z0-9]", text):
        return text[:-1] + chr(ord(text[-1]) + 1) if text[-1] < "\x7f" else ...
    between = False
    while i >= 0:
        c = out[i]
        if between and last >= 0 and (out[last].isalpha() and c.isdigit() or out[last].isdigit() and c.isalpha()):
            break
        if not c.isalnum():
            between, i = True, i - 1
            continue
        between = False
        if c not in "zZ9":
            out[i] = chr(ord(c) + 1)
            return "".join(out)
        out[i] = {"z": "a", "Z": "A", "9": "0"}[c]
        last, i = i, i - 1
    out.insert(last, {"a": "a", "A": "A", "0": "1"}[out[last]])
    return "".join(out)


def _put_in(by: str, text: str, m: jh_patterns.Match, names: Dict[str, int]) -> str:
    """What sub puts in the place of a match: \\\\1, \\\\0, \\\\k<name>"""
    def one(x: "re.Match[str]") -> str:
        said = x.group(1)
        if said[0] in "0123456789":
            which = int(said)
            return (m.groups[which] or "") if which < len(m.groups) and not (names and which) else ""
        if said[0] == "k":
            name = said[2:-1]
            if name not in names:
                raise Unknown
            return m.groups[names[name]] or ""
        return {"&": m.groups[0] or "", "`": text[:m.begin], "'": text[m.end:], "\\": "\\"}[said]
    return re.sub(r"\\([0-9&`'\\]|k<\w+>)", one, by)


def with_byte(text: str, at: int, byte: int) -> Optional[str]:
    """text.setbyte(0, 101)"""
    raw = bytearray(bytes_of(text))
    if not -len(raw) <= at < len(raw):
        return None
    raw[at] = byte & 0xff
    return as_binary(bytes(raw)) if is_binary(text) else bytes(raw).decode("utf-8", "surrogateescape")


def _short(text: str) -> Any:
    return text if len(text) <= MOST_LETTERS else ...


def pattern_of(said: Any, text: str) -> Optional[jh_patterns.Pattern]:
    """/a/i, or a text, as it is to be looked for in this text"""
    if is_binary(text) and isinstance(said, tuple):
        return None
    return jh_patterns.plain(said, "ruby") if isinstance(said, str) else jh_patterns.compiled(said[1], "ruby", text) if isinstance(said, tuple) else None


def _by_pattern(text: str, name: str, given: List[Any]) -> Any:
    """What takes a pattern, or a text in its place"""
    pattern, back = pattern_of(given[0], text), [...] if name in ("scan", "split", "partition", "rpartition") else ...
    if pattern is None:
        return back
    if name in ("sub", "gsub"):
        if len(given) < 2 or not isinstance(given[1], (str, dict)):
            return ...
        by = given[1]
        if isinstance(by, dict):
            return _short(pattern.put(text, lambda m: str(by.get(m.groups[0], "")), int(name == "sub")))
        return _short(pattern.put(text, lambda m: _put_in(by, text, m, pattern.names), int(name == "sub")))
    if name == "scan":
        return [m.groups[1:] if len(m.groups) > 1 else m.groups[0] for m in pattern.each(text)]
    if name == "split":
        return jh_patterns.splits(pattern, text, given[1] if len(given) > 1 else None)
    first = pattern.first(text)
    if name in ("match?", "start_with?"):
        return int(first is not None) if name == "match?" and len(given) < 2 else ...
    if name in ("index", "=~", "partition"):
        if len(given) > 1:
            return back
        return ([text[:first.begin], first.groups[0], text[first.end:]] if first else [text, "", ""]) if name == "partition" else first.begin if first else None
    if name in ("slice", "[]"):
        which = given[1] if len(given) > 1 else 0
        which = pattern.names.get(which, -1) if isinstance(which, str) else which
        return first.groups[which] if first and 0 <= which < len(first.groups) else None
    return back


def _split(text: str, given: List[Any]) -> Any:
    most = given[1] if len(given) > 1 else 0
    if not isinstance(most, int):
        return [...]
    if given and given[0] != " ":
        if not text:
            return []
        if given[0] == "":
            return list(text) + [""] * (most != 0) if most <= 0 or most > len(text) else list(text[:most - 1]) + [text[most - 1:]]
        out = text.split(given[0]) if most <= 0 else text.split(given[0], most - 1)
    else:
        out = re.split("[%s]+" % _BLANKS, text.lstrip(_BLANKS), maxsplit=max(0, most - 1)) if most != 1 else [text]
        if not text:
            return []
    while not most and out and not out[-1]:                         # (the empty ones at the end are left out)
        out.pop()
    return out


def _lines(text: str, given: List[Any]) -> Any:
    chomp = isinstance(given[-1], dict) if given else False
    if len(given) > chomp or chomp and set(given[-1]) - {"chomp"}:
        return [...]
    out = re.findall(r"(?s)[^\n]*\n|[^\n]+", text)
    return [re.sub(r"\r?\n\Z", "", one) for one in out] if chomp else out


def method(text: Any, name: str, given: List[Any]) -> Optional[Any]:
    """What a method of a text gives; ... when it is not worked out here, None for nothing"""
    try:
        got = _method(text, name, given) if isinstance(text, str) else ...
        return as_letters(got) if isinstance(got, str) else got
    except Unknown:
        return ...
    except (ValueError, TypeError, AttributeError, IndexError, OverflowError, KeyError, UnicodeError):
        return None


_BY_BIT: Dict[str, Callable[[int, int], int]] = {"bitwise_and": lambda a, b: a & b, "bitwise_or": lambda a, b: a | b, "bitwise_xor": lambda a, b: a ^ b}


def by_bit(text: str, name: str, given: List[Any]) -> str:
    """"ab".bitwise_xor("cd"): the bytes of both, one by one"""
    mine = bytes_of(text)
    others = bytes_of(given[0]) if name in _BY_BIT else b"\xff" * len(mine)
    if len(mine) != len(others):
        raise ValueError
    return as_binary(bytes(map(_BY_BIT.get(name, _BY_BIT["bitwise_xor"]), mine, others)))


def _method(text: str, name: str, given: List[Any]) -> Optional[Any]:
    if name in ("b", "encode", "force_encoding", "scrub", "unicode_normalize", "strict_encode"):
        return encoded(text, name, given)
    if name in _BY_BIT or name == "bitwise_not":
        return by_bit(text, name, given)
    if given and isinstance(given[0], tuple) or name in ("sub", "gsub", "scan"):
        return _by_pattern(text, name, given)
    if name == "delete":
        inside = _among(given)
        return "".join(c for c in text if not inside(c))
    if name == "count":
        inside = _among(given)
        return sum(map(inside, text))
    if name == "squeeze":
        inside = _among(given) if given else lambda c: True
        return "".join(c for i, c in enumerate(text) if not i or text[i - 1] != c or not inside(c))
    if name in ("tr", "tr_s"):
        return _translated(text, given, name == "tr_s")
    if name in ("unpack1", "unpack"):
        got = unpacked(text, given[0], given[1].get("offset", 0) if len(given) > 1 else 0, name == "unpack1")
        return got if name == "unpack" else ... if got == [...] else got[0] if got else None
    if name == "split":
        return _split(text, given)
    if name in ("chars", "each_char"):
        return list(text)
    if name in ("grapheme_clusters", "each_grapheme_cluster"):
        return re.findall(r"(?s)\r\n|.", text) if text.isascii() else [...]
    if name in ("bytes", "each_byte"):
        return list(bytes_of(text))
    if name in ("codepoints", "each_codepoint"):
        return [ord(c) & 0xff if c >= "\U0010ff80" else ord(c) for c in text] if not re.search("[\udc80-\udcff]", text) else [...]
    if name in ("lines", "each_line"):
        return _lines(text, given)
    if name in ("succ", "next"):
        return after(text)
    if name == "insert":
        i = given[0] if given[0] >= 0 else len(text) + given[0] + 1
        return _short(text[:i] + given[1] + text[i:]) if 0 <= i <= len(text) else None
    if name in ("concat", "prepend", "replace"):
        if text.isascii() and any(isinstance(x, int) and x > 127 for x in given):
            return ...                                              # (a letter, or a byte: an empty text can be a binary one)
        said = "".join((chr(x) if not is_binary(text) else as_binary(bytes([x]))) if isinstance(x, int) else x for x in given)
        return _short(said if name == "replace" else text + said if name == "concat" else said + text)
    if name in ("delete_prefix", "delete_suffix"):
        cut = given[0]
        return (text[len(cut):] if text.startswith(cut) else text) if name == "delete_prefix" else text[:-len(cut)] if cut and text.endswith(cut) else text
    if name == "ord":
        return ord(text[0]) & 0xff if text[0] >= "\U0010ff80" else ord(text[0]) if not "\udc80" <= text[0] <= "\udcff" else None
    if name == "getbyte":
        return bytes_of(text)[given[0]]
    if name == "byteslice":
        raw = bytes_of(text)
        begin = given[0] + len(raw) if given[0] < 0 else given[0]
        size = given[1] if len(given) > 1 else 1
        if not 0 <= begin <= len(raw) or size < 0 or len(given) < 2 and begin == len(raw):
            return None
        part = raw[begin:begin + size]
        return as_binary(part) if is_binary(text) else part.decode("utf-8", "surrogateescape")
    if name in ("sum", "length", "size", "bytesize"):
        return sum(bytes_of(text)) & 0xffff if name == "sum" and not given else len(text) if name in ("length", "size") else len(bytes_of(text)) if name == "bytesize" else ...
    if name in ("hex", "to_i", "oct"):
        return _number(text, 16 if name == "hex" else -8 if name == "oct" else given[0] if given else 10, False)
    if name in ("ljust", "rjust", "center"):
        wide, fill = given[0], given[1] if len(given) > 1 else " "
        room = wide - len(text)
        if room <= 0 or wide > LONGEST or not fill:
            return text if room <= 0 and fill else ... if fill else None
        before = 0 if name == "ljust" else room if name == "rjust" else room // 2
        return (fill * before)[:before] + text + (fill * (room - before))[:room - before]
    if name in ("partition", "rpartition"):
        if given[0] == "":
            return ["", "", text] if name == "partition" else [text, "", ""]
        return list(text.partition(given[0]) if name == "partition" else text.rpartition(given[0]))
    if name in ("casecmp", "casecmp?") and is_binary(text) != is_binary(given[0]) and not text.isascii() and not given[0].isascii():
        return None
    if name in ("start_with?", "end_with?", "include?", "empty?", "match?", "eql?", "casecmp?"):
        return int({"start_with?": lambda: any(text.startswith(g) for g in given), "end_with?": lambda: any(text.endswith(g) for g in given), "include?": lambda: given[0] in text,
                    "empty?": lambda: not text, "eql?": lambda: text == given[0], "casecmp?": lambda: _folded(text) == _folded(given[0])}[name]())
    if name == "casecmp":
        a, b = (bytes_of(one.translate(_LOWER)) for one in (text, given[0]))
        return (a > b) - (a < b)
    if name == "index":
        begin = given[1] if len(given) > 1 else 0
        begin = begin + len(text) if begin < 0 else begin
        at = text.find(given[0], begin) if 0 <= begin <= len(text) else -1
        return at if at >= 0 else None
    if name == "rindex":
        last = given[1] if len(given) > 1 else len(text)
        last = last + len(text) if last < 0 else last
        at = text.rfind(given[0], 0, last + len(given[0])) if last >= 0 else -1
        return at if at >= 0 else None
    if name == "chr":
        return text[:1]
    if name == "chop":
        return text[:-2] if text.endswith("\r\n") else text[:-1] if not "\udc80" <= text[-1:] <= "\udcff" else ...
    if name == "chomp":
        if not given or given[0] == "\n":
            return re.sub(r"(?:\r?\n|\r)\Z", "", text)
        return re.sub(r"(?:\r?\n)+\Z", "", text) if given[0] == "" else text[:-len(given[0])] if text.endswith(given[0]) else text
    if name == "reverse":
        return text[::-1]
    if name in ("downcase", "upcase", "capitalize", "swapcase"):
        if given:
            return ...
        return "".join(c.lower() if name == "downcase" or name == "capitalize" and i else c.upper() if name == "upcase" else c.title() if name == "capitalize" else c.swapcase()
                       for i, c in enumerate(text)) if not is_binary(text) else ...
    if name in ("strip", "lstrip", "rstrip"):
        if name != "lstrip" and re.search("[\udc80-\udcff]", text):
            return None
        return getattr(text, name)(_BLANKS + "\0")
    if name == "dump":
        return '"' + text + '"' if re.fullmatch(r"[ !$-\[\]-~]*", text) else ...
    return ...


def _folded(text: str) -> str:
    return "".join(c.casefold() for c in text)


# -- functions of the language ----------------------------------------------------------------------------------------------


def in_base64(name: str, text: Any) -> Any:
    if not isinstance(text, str):
        return ...
    if name.endswith("decode64"):
        if name != "decode64":                                      # (these stop at what is not written as it should be)
            said = text.translate({45: 43, 95: 47}) if name.startswith("url") else text
            said += "=" * (-len(said) % 4) if name.startswith("url") and "=" not in said else ""
            if not re.fullmatch(r"(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?", said):
                return None
            text = said
        got = decoded(bytes_of(text).decode("latin-1"), "plain b64")
        return as_binary(got.encode("latin-1")) if got is not None else ...
    if name.endswith("encode64"):
        raw = bytes_of(text)
        if name == "encode64":
            return packed("m", [text])
        said = base64.b64encode(raw).decode()
        return said if name == "strict_encode64" else said.translate({43: 45, 47: 95}) if name.startswith("url") else ...
    return ...


def in_address(name: str, text: Any) -> Any:
    """URI and CGI: what is written in percent signs"""
    if not isinstance(text, str):
        return ...
    if name in ("decode_www_form_component", "unescape", "decode_uri_component", "decode", "unescapeURIComponent", "decodeURIComponent"):
        if name == "unescape":                                      # (what begins with a % at the very end stays as it is, and what is behind it)
            raw = bytes_of(text)
            end = raw.find(b"%", max(0, len(raw) - 2))
            if end >= 0:
                return (bytes_of(in_address(name, raw[:end].decode("utf-8", "surrogateescape"))) + raw[end:]).decode("utf-8", "surrogateescape")
        said = text if name in ("decode_uri_component", "decode", "unescapeURIComponent", "decodeURIComponent") else text.replace("+", " ")
        if name[:6] == "decode" and re.search(r"%(?![0-9a-fA-F]{2})", said):
            return None
        raw = re.sub(rb"%([0-9a-fA-F]{2})", lambda m: bytes([int(m.group(1), 16)]), bytes_of(said))
        return raw.decode("utf-8", "surrogateescape")
    if name in ("encode_www_form_component", "escape"):
        said = quote_plus(bytes_of(text), safe="*-._" if name[0] == "e" and name != "escape" else "*-._~")
        return said.replace("~", "%7E") if name != "escape" else said.replace("*", "%2A") if "*" in said and False else said
    if name in ("encode_uri_component", "escapeURIComponent", "encodeURIComponent"):
        return quote(bytes_of(text), safe="*-._")
    return ...


def path(name: str, given: List[Any]) -> Any:
    """File.basename("/a/eval.rb", ".rb")"""
    if name == "join":
        parts = [path(name, one) if isinstance(one, list) else one for one in given]
        if not all(isinstance(one, str) for one in parts):
            return ...
        out = [one for one in parts[:1] if one]                     # (no empty one stands in it)
        for one in parts[1:]:
            if one[:1] == "/":
                while out:
                    out[-1] = out[-1].rstrip("/")
                    if out[-1]:
                        break
                    out.pop()
            elif not out or out[-1][-1] != "/":
                out.append("/")
            out += [one] if one else []
        return "".join(out)
    text = given[0]
    if not isinstance(text, str) or name != "basename" and len(given) > 1:
        return ...
    kept = text.rstrip("/")
    last = kept.rpartition("/")[2]
    stem = last.lstrip(".")
    begin = stem.rfind(".")
    end = stem[begin:] if begin > 0 else ""
    if name == "extname":
        return end
    if name == "basename":
        if text and not kept:
            return "/"
        cut = "" if len(given) < 2 else end if given[1] == ".*" else given[1]
        return last[:-len(cut)] if cut and last.endswith(cut) and last != cut else last
    if name != "dirname":
        return ...
    if not kept:
        return "/" if text else "."
    folder = kept.rpartition("/")[0].rstrip("/")
    return folder or ("/" if "/" in kept else ".")


def read_json(text: Any) -> Any:
    """JSON.parse"""
    def refused(what: str) -> None:
        raise ValueError(what)
    try:
        return json.loads(text, parse_constant=refused)
    except (ValueError, TypeError, RecursionError):
        return ...                                                  # (it reads a little more than JSON)
