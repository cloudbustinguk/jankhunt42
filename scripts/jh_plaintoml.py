"""One plain layout for a TOML file, however it is written.

An agent's safety settings and a project's dependencies stand in such files, and the rules look for `[section]` and
`key = "value"` on lines of their own. TOML has other ways to say the same:

    "approval_policy" = "never"        a key in quotes
    profiles.fast.sandbox_mode = "x"   a key that names its section
    [ mcp_servers . x ]                spaces in a header
    tools = { web_search = true }      a section on one line
    policy = \"\"\"never\"\"\"               a text in three quotes, or with letters as escapes

plain_toml() writes the file with each section once, one entry to a line and each text in plain quotes, and says for each
line where it stands in the file. A line it cannot read is kept as it is."""

from __future__ import annotations

import re
from typing import Any, Dict, List, Tuple

from jh_plainyaml import Line, without_returns

DEPTH = 60
LIMIT = 2000                                    # characters of a list that is written on one line


class NotToml(ValueError):
    pass


_BLANK_RE = re.compile(r"[ \t]*")
_SPACE_RE = re.compile(r"(?:[ \t\r\n]+|#[^\n]*)*")
_BARE_RE = re.compile(r"[A-Za-z0-9_\-]+")
_WORD_RE = re.compile(r"[^\s,\[\]{}#=\"']+(?:[ ]\d{2}:[^\s,\[\]{}#]*)?")        # a number, true, a date (and its time behind a space)
_ESCAPES = {"b": "\\b", "t": "\t", "n": "\n", "f": "\\f", "r": "", '"': '"', "\\": "\\", "e": "\\e"}
_HEX = {"x": 2, "u": 4, "U": 8}
_CONTROL_RE = re.compile(r"[\x00-\x08\x0a-\x1f\x7f]")
_END_RE = {'"': re.compile(r'["\\\n]'), "'": re.compile(r"['\n]"), '"""': re.compile(r'"""+|\\'), "'''": re.compile(r"'''+")}


class _Reader:
    def __init__(self, text: str) -> None:
        self.text, self.size, self.i = text, len(text), 0

    def blanks(self) -> None:
        self.i = _BLANK_RE.match(self.text, self.i).end()               # type: ignore[union-attr]

    def key(self) -> Tuple[str, ...]:
        names: List[str] = []
        while True:
            self.blanks()
            c = self.text[self.i:self.i + 1]
            if c in ("'", '"') and c:
                names.append(self.quoted())
            else:
                m = _BARE_RE.match(self.text, self.i)
                if not m:
                    raise NotToml(self.i)
                names.append(m.group())
                self.i = m.end()
            self.blanks()
            if self.text[self.i:self.i + 1] != ".":
                return tuple(names)
            self.i += 1

    def quoted(self) -> str:
        text, at = self.text, self.i
        quote = text[at]
        many = text.startswith(quote * 3, at)
        mark = quote * 3 if many else quote
        i, out, end_re = at + len(mark), [], _END_RE[mark]              # type: Tuple[int, List[str], Any]
        if many and text.startswith("\n", i):
            i += 1
        while True:
            m = end_re.search(text, i)
            if m is None or m.group() == "\n":
                raise NotToml(at)
            out.append(text[i:m.start()])
            i = m.end()
            if m.group() != "\\":
                out.append(m.group()[len(mark):])                       # """a"""" ends in a quote of its own
                self.i = i
                return "".join(out)
            c = text[i:i + 1]
            if c in _HEX:
                digits = text[i + 1:i + 1 + _HEX[c]]
                try:
                    letter = chr(int(digits, 16))
                except (ValueError, OverflowError):
                    raise NotToml(i)
                out.append(letter if letter.isprintable() or letter in "\t\n" else "\\" + c + digits)
                i += 1 + _HEX[c]
            elif many and _BLANK_RE.match(text, i).end() == text.find("\n", i):     # type: ignore[union-attr]
                while i < self.size and text[i] in " \t\r\n":           # the line goes on
                    i += 1
            elif c in _ESCAPES:
                out.append(_ESCAPES[c])
                i += 1
            else:
                raise NotToml(i)

    def value(self, depth: int = 0) -> Any:
        """A text as ("s", text), a list, a table as a dict of key paths, or a word (number, date, true) as it stands."""
        self.blanks()
        c = self.text[self.i:self.i + 1]
        if depth > DEPTH or not c:
            raise NotToml(self.i)
        if c in "'\"":
            return ("s", self.quoted())
        if c in "[{":
            closing, items, table = "]" if c == "[" else "}", [], {}    # type: Tuple[str, List[Any], Dict[Tuple[str, ...], Any]]
            self.i += 1
            while True:
                self.i = _SPACE_RE.match(self.text, self.i).end()       # type: ignore[union-attr]
                c = self.text[self.i:self.i + 1]
                if c == closing:
                    self.i += 1
                    return items if closing == "]" else table
                if closing == "]":
                    items.append(self.value(depth + 1))
                else:
                    names = self.key()
                    if self.text[self.i:self.i + 1] != "=":
                        raise NotToml(self.i)
                    self.i += 1
                    table[names] = self.value(depth + 1)
                self.i = _SPACE_RE.match(self.text, self.i).end()       # type: ignore[union-attr]
                c = self.text[self.i:self.i + 1]
                if c == ",":
                    self.i += 1
                elif c != closing:
                    raise NotToml(self.i)
        m = _WORD_RE.match(self.text, self.i)
        if not m:
            raise NotToml(self.i)
        self.i = m.end()
        return m.group()

    def ended(self) -> None:
        self.blanks()
        c = self.text[self.i:self.i + 1]
        if c == "#":
            end = self.text.find("\n", self.i)
            self.i = end if end >= 0 else self.size
        elif c not in ("", "\n"):
            raise NotToml(self.i)


def _name(name: str) -> str:
    return name if _BARE_RE.fullmatch(name) else _text(name)


def _text(value: str) -> str:
    if ('"' in value or "\\" in value) and "'" not in value and not _CONTROL_RE.search(value):
        return "'" + value + "'"
    return '"' + "".join("\\" + c if c in "\"\\" else c if c >= " " and c != "\x7f" or c == "\t" else "\\u%04x" % ord(c)
                         for c in value) + '"'


def _rows(value: str) -> Tuple[List[str], str]:
    """The lines of a longer text, with the closing mark behind the last one, and that mark."""
    if "'''" not in value and not value.endswith("'") and not _CONTROL_RE.search(value.replace("\n", "")):
        return (value + "'''").split("\n"), "'''"
    rows = [_text(row)[1:-1] if '"' not in row and "\\" not in row else _text(row + "'")[1:-2] for row in value.split("\n")]
    last = rows[-1][:-2] + "\\u0022" if rows[-1].endswith('\\"') else rows[-1]           # (so that nobody has to look for where the mark begins)
    return rows[:-1] + [last + '"""'], '"""'


def _shown(value: Any) -> str:
    if isinstance(value, tuple):
        return _text(value[1])
    if isinstance(value, list):
        return "[" + ", ".join(map(_shown, value)) + "]"
    if isinstance(value, dict):
        return "{ " + ", ".join(".".join(map(_name, k)) + " = " + _shown(v) for k, v in value.items()) + " }" if value else "{}"
    return value


class _Section:
    def __init__(self, head: str, at: int, end: int) -> None:
        self.head, self.at, self.end = head, at, end
        self.lines: List[Line] = []


def plain_toml(text: str) -> List[Line]:
    """The file's sections and entries, one to a line, each with where it begins and ends in the file."""
    return without_returns(_plain, text)


def _plain(text: str) -> List[Line]:
    reader = _Reader(text)
    root = _Section("", 0, 0)
    order: List[_Section] = [root]
    known: Dict[Tuple[str, ...], _Section] = {(): root}
    path: Tuple[str, ...] = ()

    def section(names: Tuple[str, ...], at: int) -> _Section:
        if names not in known:
            known[names] = _Section("[" + ".".join(map(_name, names)) + "]", at, at)
            order.append(known[names])
        return known[names]

    def put(names: Tuple[str, ...], value: Any, at: int, end: int) -> None:
        if isinstance(value, dict) and value:
            for more, inner in value.items():
                put(names + more, inner, at, end)
            return
        lines = section(names[:-1], at).lines
        head = _name(names[-1]) + " = "
        if isinstance(value, tuple) and "\n" in value[1]:
            rows, mark = _rows(value[1])
            lines.append((head + mark, at, at))
            lines.extend((row, at, end) for row in rows)
        elif isinstance(value, list) and len(value) > 1 and len(head) + len(_shown(value)) > LIMIT:
            lines.append((head + "[", at, at))
            lines.extend(("  " + _shown(item) + ",", at, end) for item in value)
            lines.append(("]", at, end))
        else:
            lines.append((head + _shown(value), at, end))

    while True:
        reader.i = _SPACE_RE.match(text, reader.i).end()                # type: ignore[union-attr]
        at = reader.i
        if at >= len(text):
            break
        try:
            if text[at] == "[":
                many = text.startswith("[[", at)
                reader.i += 2 if many else 1
                names = reader.key()
                if not text.startswith("]]" if many else "]", reader.i):
                    raise NotToml(reader.i)
                reader.i += 2 if many else 1
                end = reader.i
                reader.ended()
                path = names
                if many:                                                # another one of a list of sections: its parts are its own
                    for other in [k for k in known if k[:len(names)] == names]:
                        del known[other]
                    known[names] = _Section("[[" + ".".join(map(_name, names)) + "]]", at, end)
                    order.append(known[names])
                else:
                    section(names, at).end = end
                continue
            names = reader.key()
            if text[reader.i:reader.i + 1] != "=":
                raise NotToml(reader.i)
            reader.i += 1
            value = reader.value()
            end = reader.i
            reader.ended()
            put(path + names, value, at, end)
        except (NotToml, RecursionError):                               # kept as it is
            end = text.find("\n", at)
            end = end if end >= 0 else len(text)
            reader.i = end
            (known.get(path) or section(path, at)).lines.append((text[at:end].rstrip(), at, end))
    out: List[Line] = []
    for part in order:
        if part.head:
            out.append((part.head, part.at, part.end))
        out += part.lines
    return out
