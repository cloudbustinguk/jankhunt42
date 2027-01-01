"""One plain layout for a YAML file, however it is written.

The rules look for a setting the way it usually stands: `key: value` on a line of its own. YAML has many other ways to say
the same, and a workflow or a manifest that uses one of them does the same thing:

    "pull_request_target":             a key in quotes, or with a space before its colon
    on: {pull_request_target: {}}      brackets in place of lines
    privileged: &p true                a name given to a value
    image:                             a value on the next line, or over several lines
      nginx:latest
    <<: *defaults                      what another part of the file says, filled in here

plain_yaml() writes the file with one entry to a line, names as they are and text without needless quotes, and says for each
line where it stands in the file. A file that is not YAML as it stands (a Helm or Jinja template) is put right line by line.

It reads what YAML 1.2 and the readers of workflows, Compose files and manifests accept, and never runs or resolves anything:
a tag is dropped, a value stays the text it is."""

from __future__ import annotations

import bisect
import re
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

import jh_yaml

DEPTH = jh_yaml.MAX_DEPTH - 4                   # deeper than this a part is kept as the text it is: the checks must be able to read the rest
Line = Tuple[str, int, int]                     # the text, and where what it says begins and ends in the file


class NotYaml(ValueError):
    pass


class _Node:
    """kind: "s" a scalar, "m" a mapping, "q" a sequence, "n" nothing, "o" text that is kept as it stands."""
    __slots__ = ("kind", "value", "at", "end", "plain", "starts")

    def __init__(self, kind: str, value: Any, at: int, end: int, plain: bool = False, starts: Optional[List[int]] = None) -> None:
        self.kind, self.value, self.at, self.end, self.plain = kind, value, at, end, plain
        self.starts = starts                    # for text of several lines: where each of them begins in the file


_COLON_RE = re.compile(r":(?=[ \t\n]|\Z)|(?<=[ \t])#")                       # ends a plain scalar in a block
_FLOW_STOP_RE = re.compile(r"[,\[\]{}\n]|:(?=[ \t\n,\[\]{}]|\Z)|(?<=[ \t])#")   # ends one inside brackets
_BLOCK_RE = re.compile(r"([|>])(?:([1-9])([+-]?)|([+-])([1-9]?))?[ \t]*(?:(?<=[ \t])#[^\n]*)?(?=\n|\Z)")
_ANCHOR_RE = re.compile(r"[^\s,\[\]{}]+?(?=:?(?:[\s,\[\]{}]|\Z))")          # (*name: value has its colon to itself)
_TAG_RE = re.compile(r"!(?:<[^>\n]*>|[^\s,\[\]{}]*)")
_MARK_RE = re.compile(r"(?:---|\.\.\.)(?=[ \t\n]|\Z)")
_BLANK_RE = re.compile(r"[ \t]*")
# what cannot be seen stays the escape it is written as: it is only hidden where it stands as itself
_ESCAPES = {"t": "\t", "\t": "\t", "n": "\n", "r": "", " ": " ", '"': '"', "/": "/", "\\": "\\", "_": " ",
            **{c: "\\" + c for c in "0abvfeNLP"}}
_HEX = {"x": 2, "u": 4, "U": 8}
_DOUBLE_STOP_RE = re.compile(r'["\\\n]')
_SINGLE_STOP_RE = re.compile(r"['\n]")
_NESTED_RE = re.compile(r"""[\[\]{}]|"(?:[^"\\]|\\.)*"|'(?:[^']|'')*'""", re.S)


class _Reader:
    def __init__(self, text: str) -> None:
        self.text, self.size, self.i = text, len(text), 0
        self.anchors: Dict[str, _Node] = {}

    # -- places -------------------------------------------------------------

    def col(self, at: int) -> int:
        return at - (self.text.rfind("\n", 0, at) + 1)

    def line_end(self, at: int) -> int:
        end = self.text.find("\n", at)
        return end if end >= 0 else self.size

    def blanks(self) -> None:
        self.i = _BLANK_RE.match(self.text, self.i).end()       # type: ignore[union-attr]

    def skip(self) -> bool:
        """Past white space, line ends and comments. Was there a line end?"""
        text, i, crossed = self.text, self.i, False
        while i < self.size:
            c = text[i]
            if c == "\n":
                crossed = True
                i += 1
            elif c in " \t":
                i += 1
            elif c == "#":                      # (between two marks it needs no space in front of it)
                i = self.line_end(i)
            else:
                break
        self.i = i
        return crossed

    def ended(self) -> bool:
        """At the end of the text or of the document?"""
        i = self.i
        return i >= self.size or (self.text[i] in "-." and (i == 0 or self.text[i - 1] == "\n")
                                  and _MARK_RE.match(self.text, i) is not None)

    def follows(self, chars: str) -> bool:
        """One of the characters stands here with white space or a line end behind it."""
        i = self.i
        return i < self.size and self.text[i] in chars and (i + 1 >= self.size or self.text[i + 1] in " \t\n")

    # -- documents ----------------------------------------------------------

    def documents(self) -> List[Tuple[int, _Node]]:
        found: List[Tuple[int, _Node]] = []
        while True:
            self.skip()
            directive = False
            while self.i < self.size and self.text[self.i] == "%" and self.col(self.i) == 0:
                directive, self.i = True, self.line_end(self.i)
                self.skip()
            at = self.i
            marked = _MARK_RE.match(self.text, self.i) if self.i < self.size and self.col(self.i) == 0 else None
            if directive and (marked is None or marked.group() != "---"):
                raise NotYaml(self.i)
            if self.i >= self.size:
                return found
            if marked:
                self.i = marked.end()
                if marked.group() == "...":
                    continue
            self.anchors = {}
            node = self.after(-1, 0, True)
            self.skip()
            if not self.ended():
                raise NotYaml(self.i)
            found.append((at if marked else -1, node))

    # -- blocks -------------------------------------------------------------

    def properties(self) -> Tuple[Optional[str], bool]:
        """Past a node's name (&name) and tag; the name, and whether there was either."""
        name, any_ = None, False
        while self.i < self.size:
            c = self.text[self.i]
            if c == "&":
                m = _ANCHOR_RE.match(self.text, self.i + 1)
                if not m:
                    raise NotYaml(self.i)
                name, self.i = m.group(), m.end()
            elif c == "!":
                self.i = _TAG_RE.match(self.text, self.i).end()         # type: ignore[union-attr]
            else:
                break
            any_ = True
            if self.i < self.size and self.text[self.i] not in " \t\n,]}":
                raise NotYaml(self.i)
            self.blanks()
        return name, any_

    def named(self, name: Optional[str], node: _Node) -> _Node:
        if name is not None:
            self.anchors[name] = node
        return node

    def after(self, parent: int, depth: int, top: bool = False, same: bool = False) -> _Node:
        """The value behind a `key:`, a `-` or the start of a document. It belongs to what stands at column `parent`; `same`
        says that a sequence may begin at that column."""
        start = self.i
        crossed = self.skip() or top and self.col(self.i) == len(self.text[self.text.rfind("\n", 0, self.i) + 1:self.i])
        if self.ended():
            return _Node("n", "", start, start)
        column = self.col(self.i)
        if crossed and column <= parent and not (same and column == parent and self.follows("-")):
            return _Node("n", "", start, start)
        if self.text[self.i] in "&!" and not (crossed or top) or self.text[self.i] in "&!" and not self.key_here():
            at = self.i
            name, _ = self.properties()
            if self.i >= self.size or self.text[self.i] == "\n" or self.text[self.i] == "#" and self.text[self.i - 1] in " \t":
                return self.named(name, self.after(parent, depth, top, same))
            node = self.inline(parent, depth, False)
            if node.kind == "n":
                node.at = node.end = at
            return self.named(name, node)
        return self.inline(parent, depth, crossed or top)

    def inline(self, parent: int, depth: int, block: bool) -> _Node:
        """The node that begins here; `block` says that a mapping or a sequence in lines may begin."""
        at, text = self.i, self.text
        if depth > DEPTH:
            return self.kept(parent)
        if block and self.follows("-"):
            return self.sequence(self.col(at), depth)
        if block and (self.follows("?") or self.key_here()):
            return self.mapping(self.col(at), depth)
        c = text[at]
        if c in "|>":
            return self.block_text(parent)
        if c in "[{":
            node = self.flow(depth)
        elif c == "*":
            node = self.alias()
        elif c in "\"'":
            node = self.quoted(parent)
        else:
            return self.plain(parent)
        self.blanks()                           # nothing may follow on the line (a remark may, and may touch the bracket)
        if self.i < self.size and text[self.i] == "#":
            self.i = self.line_end(self.i)
        if self.i < self.size and text[self.i] != "\n":
            raise NotYaml(self.i)
        return node

    def kept(self, parent: int) -> _Node:
        """What is nested too deeply to be read, as the text it is."""
        at, end = self.i, self.line_end(self.i)
        while end < self.size:
            stop = self.line_end(end + 1)
            line = self.text[end + 1:stop]
            if line.strip() and len(line) - len(line.lstrip(" ")) <= parent:
                break
            end = stop
        self.i = end
        return _Node("o", self.text[at:end], at, end)

    def key_here(self) -> bool:
        """Does an entry `key:` begin here?"""
        before, text = self.i, self.text
        try:
            end = self.line_end(before)
            self.properties()
            c = text[self.i:self.i + 1]
            if self.i >= end:
                return False
            if c in "\"'":
                self.quoted(-1)
            elif c == "*":
                self.i = _ANCHOR_RE.match(text, self.i + 1).end()       # type: ignore[union-attr]
            elif c in "[{":
                self.flow(DEPTH - 2)
            elif c in "|>%@`,]}#" or c in "-?:" and self.follows("-?:"):
                return False
            else:
                m = _COLON_RE.search(text, self.i, end)
                return bool(m) and m.group() == ":"                     # type: ignore[union-attr]
            if self.i > end:
                return False
            self.blanks()
            return self.follows(":")
        except (NotYaml, AttributeError):
            return False
        finally:
            self.i = before

    def mapping(self, column: int, depth: int) -> _Node:
        at, entries = self.i, []
        while True:
            if self.follows("?"):
                key = self.item(column, depth)
                if key.kind == "n" and not self.ended() and self.col(self.i) > column:
                    raise NotYaml(self.i)
                self.skip()
                value = _Node("n", "", self.i, self.i)
                if not self.ended() and self.col(self.i) == column and self.follows(":"):
                    value = self.item(column, depth)
            else:
                key = self.key()
                self.i += 1                                             # the colon
                value = self.after(column, depth + 1, same=True)
            entries.append((key, value))
            end = max(key.end, value.end)
            self.skip()
            if self.ended() or self.col(self.i) < column:
                return _Node("m", entries, at, end)
            if self.col(self.i) > column or not (self.follows("?") or self.key_here()):
                raise NotYaml(self.i)

    def key(self) -> _Node:
        name, _ = self.properties()
        at, text = self.i, self.text
        c = text[at]
        if c in "\"'":
            node = self.quoted(-1)
        elif c == "*":
            node = self.alias()
        elif c in "[{":
            node = self.flow(DEPTH - 2)
        else:
            m = _COLON_RE.search(text, at)
            if m is None or m.group() != ":":
                raise NotYaml(at)
            value = text[at:m.start()].rstrip(" \t")
            self.i = m.start()
            return self.named(name, _Node("s", value, at, at + len(value), True))
        self.blanks()
        if not self.follows(":"):
            raise NotYaml(self.i)
        return self.named(name, node)

    def sequence(self, column: int, depth: int) -> _Node:
        at, items = self.i, []
        while True:
            start = self.i + 1
            item = self.item(column, depth)
            items.append(item)
            self.skip()
            if self.ended() or self.col(self.i) < column or self.col(self.i) == column and not self.follows("-"):
                return _Node("q", items, at, max(item.end, start))
            if self.col(self.i) > column:
                raise NotYaml(self.i)

    def item(self, column: int, depth: int) -> _Node:
        """What stands behind the mark here (`-`, `?` or `:` at `column`), on the same line or below it."""
        self.i += 1
        start = self.i
        self.blanks()
        name = None
        if self.i < self.size and self.text[self.i] in "&!" and not self.key_here():
            name, _ = self.properties()
        if self.i >= self.size or self.text[self.i] == "\n" or self.text[self.i] == "#" and self.i > start:
            return self.named(name, self.after(column, depth + 1))
        return self.named(name, self.inline(column, depth + 1, True))

    # -- scalars ------------------------------------------------------------

    def alias(self) -> _Node:
        at = self.i
        m = _ANCHOR_RE.match(self.text, at + 1)
        if not m or m.group() not in self.anchors:
            raise NotYaml(at)
        self.i = m.end()
        return self.anchors[m.group()]

    def plain(self, parent: int) -> _Node:
        text, at = self.text, self.i
        if text[at] in ",[]{}#&*!|>'\"%@`" or text[at] in "-?:" and self.follows("-?:"):
            raise NotYaml(at)
        parts: List[str] = []
        end = at
        while True:
            stop = self.line_end(self.i)
            m = _COLON_RE.search(text, self.i, stop)
            if m and m.group() == ":":
                raise NotYaml(m.start())
            piece = text[self.i:m.start() if m else stop].rstrip(" \t")
            parts.append(piece)
            end = self.i + len(piece)
            self.i = stop
            if m:                                                       # a comment ends it
                break
            ahead, empty = stop + 1, 0
            while ahead < self.size and not text[ahead:self.line_end(ahead)].strip():
                ahead = self.line_end(ahead) + 1
                empty += 1
            if ahead >= self.size:
                break
            begin = ahead + len(text[ahead:self.line_end(ahead)]) - len(text[ahead:self.line_end(ahead)].lstrip(" \t"))
            indent = len(text[ahead:begin]) - len(text[ahead:begin].lstrip(" "))
            if indent <= parent or text[begin] == "#" or begin == ahead and _MARK_RE.match(text, ahead):
                break
            parts.append("\n" * empty if empty else " ")
            self.i = begin
        return self.scalar("".join(parts), at, end, True)

    def scalar(self, value: str, at: int, end: int, plain: bool = False) -> _Node:
        if "\n" not in value:
            return _Node("s", value, at, end, plain)
        # a rough place for each line: the reader of a finding needs the line it stands on
        starts, seek = [], at
        for line in value.split("\n"):
            words = line.split()
            found = self.text.find(words[0], seek, min(end, seek + 2000)) if words else -1
            seek = found if found >= 0 else seek
            starts.append(seek)
        return _Node("s", value, at, end, plain, starts)

    def quoted(self, parent: int) -> _Node:
        text, at = self.text, self.i
        quote = text[at]
        stop_re = _DOUBLE_STOP_RE if quote == '"' else _SINGLE_STOP_RE
        i, out = at + 1, []                                             # type: Tuple[int, List[str]]
        while True:
            m = stop_re.search(text, i)
            if m is None:
                raise NotYaml(at)
            out.append(text[i:m.start()])
            i, c = m.end(), m.group()
            if c == "\n":
                if parent < 0 and self.i != at:                         # (never: a key stands on one line)
                    raise NotYaml(at)
                if out[-1] or len(out) == 1 or not out[-1:] == [""]:
                    out[-1] = out[-1].rstrip(" \t")
                empty = 0
                while True:
                    i = _BLANK_RE.match(text, i).end()                  # type: ignore[union-attr]
                    if i < self.size and text[i] == "\n":
                        empty, i = empty + 1, i + 1
                    else:
                        break
                if text[i - 1:i] == "\n" and _MARK_RE.match(text, i):
                    raise NotYaml(i)
                out.append("\n" * empty if empty else " ")
            elif c == quote:
                if quote == "'" and text[i:i + 1] == "'":
                    out.append("'")
                    i += 1
                    continue
                break
            else:                                                       # a backslash
                c = text[i:i + 1]
                if c in _HEX:
                    digits = text[i + 1:i + 1 + _HEX[c]]
                    try:
                        letter = chr(int(digits, 16))
                    except (ValueError, OverflowError):
                        raise NotYaml(i)
                    out.append(letter if letter.isprintable() or letter in "\t\n" else "\\" + c + digits)
                    if len(digits) != _HEX[c]:
                        raise NotYaml(i)
                    i += 1 + _HEX[c]
                elif c == "\n":                                         # the line goes on; its indentation is not text
                    i += 1
                    empty = 0
                    while True:
                        i = _BLANK_RE.match(text, i).end()              # type: ignore[union-attr]
                        if i < self.size and text[i] == "\n":
                            empty, i = empty + 1, i + 1
                        else:
                            break
                    out.append("\n" * empty)
                elif c in _ESCAPES and c:
                    out.append(_ESCAPES[c])
                    i += 1
                else:
                    raise NotYaml(i)
        self.i = i
        return self.scalar("".join(out), at, i)

    def block_text(self, parent: int) -> _Node:
        text, at = self.text, self.i
        head = _BLOCK_RE.match(text, at)
        if head is None:
            raise NotYaml(at)
        given = head.group(2) or head.group(5)
        lines: List[Tuple[str, int]] = []
        indent = max(parent, 0) + int(given) if given else 0
        i = self.line_end(at) + 1
        while i <= self.size:
            stop = self.line_end(i)
            line = text[i:stop]
            lead = len(line) - len(line.lstrip(" "))
            if lead < len(line):
                if not indent:
                    if lead <= parent:
                        break
                    indent = lead
                if lead < indent:
                    break
            elif indent and lead < indent or not indent:
                line, lead = "", 0
            if parent < 0 and lead == 0 and _MARK_RE.match(line):
                break
            lines.append((line[indent:] if line else "", i + min(indent, len(line))))
            if stop >= self.size:
                i = self.size + 1
                break
            i = stop + 1
        self.i = min(i, self.size)
        if self.i < self.size:
            self.i -= 1                                                 # back to the line end before what follows
        while lines and not lines[-1][0]:
            lines.pop()
        end = lines[-1][1] + len(lines[-1][0]) if lines else head.end()
        if head.group(1) == ">":
            lines = _folded(lines)
        return _Node("s", "\n".join(line for line, _ in lines), at, end, False, [where for _, where in lines] or [at])

    # -- brackets -----------------------------------------------------------

    def flow(self, depth: int) -> _Node:
        """[ ... ] or { ... }, over as many lines as it takes."""
        text, at = self.text, self.i
        if depth > DEPTH or text.startswith("{{", at):          # {{ .Values.image }}: a template's, not a mapping
            return self.flow_kept()
        opened = text[at]
        closing = "]" if opened == "[" else "}"
        self.i += 1
        items: List[Any] = []
        while True:
            self.skip()
            if self.i >= self.size:
                raise NotYaml(at)
            c = text[self.i]
            if c == closing:
                self.i += 1
                return _Node("q" if opened == "[" else "m", items, at, self.i)
            if c == ",":
                raise NotYaml(self.i)
            explicit = self.follows("?")
            if explicit:
                self.i += 1
                self.skip()
            key = self.flow_node(depth + 1)
            value = None
            self.skip()
            if text[self.i:self.i + 1] == ":":
                self.i += 1
                self.skip()
                value = self.flow_node(depth + 1)
                self.skip()
            if opened == "{":
                items.append((key, value if value is not None else _Node("n", "", key.end, key.end)))
            elif value is not None or explicit:
                items.append(_Node("m", [(key, value if value is not None else _Node("n", "", key.end, key.end))], key.at,
                                   value.end if value is not None else key.end))
            else:
                items.append(key)
            c = text[self.i:self.i + 1]
            if c == ",":
                self.i += 1
            elif c != closing:
                raise NotYaml(self.i)

    def flow_node(self, depth: int) -> _Node:
        name, _ = self.properties()
        self.skip()
        at, text = self.i, self.text
        c = text[at:at + 1]
        if not c or c in ",]}" or c == ":" and (at + 1 >= self.size or text[at + 1] in " \t\n,[]{}"):
            return self.named(name, _Node("n", "", at, at))
        if c in "[{":
            return self.named(name, self.flow(depth))
        if c == "*":
            return self.alias()
        if c in "\"'":
            return self.named(name, self.quoted(0))
        if c in "#&!|>%@`" or c in "-?" and self.follows("-?"):
            raise NotYaml(at)
        parts, end = [], at                                             # type: Tuple[List[str], int]
        while True:
            m = _FLOW_STOP_RE.search(text, self.i)
            stop = m.start() if m else self.size
            piece = text[self.i:stop].rstrip(" \t")
            parts.append(piece)
            end = self.i + len(piece)
            self.i = stop
            if m is None or m.group() != "\n":
                break
            empty = 0
            while self.i < self.size and text[self.i] == "\n":
                empty += 1
                self.i += 1
                self.blanks()
            if self.i >= self.size or text[self.i] in ",[]{}#" or \
                    text[self.i] == ":" and text[self.i + 1:self.i + 2] in ("", " ", "\t", "\n", ",", "[", "]", "{", "}"):
                break
            parts.append("\n" * (empty - 1) if empty > 1 else " ")
        return self.named(name, self.scalar("".join(parts).rstrip(), at, end, True))

    def flow_kept(self) -> _Node:
        at, open_ = self.i, 0
        for m in _NESTED_RE.finditer(self.text, at):
            c = m.group()
            if c in ("[", "{"):
                open_ += 1
            elif c in ("]", "}"):
                open_ -= 1
                if not open_:
                    self.i = m.end()
                    return _Node("o", self.text[at:self.i], at, self.i)
        raise NotYaml(at)


def _folded(lines: List[Tuple[str, int]]) -> List[Tuple[str, int]]:
    """The lines of a `>` text as it is read: neighbours are one line, an empty line is a line end."""
    out: List[Tuple[str, int]] = []
    joined = False                              # the line before may take the next one in
    gaps = 0
    for line, where in lines:
        if not line:
            gaps += 1
            continue
        deeper = line[0] in " \t"
        if out and joined and not deeper and not gaps:
            out[-1] = (out[-1][0] + " " + line, out[-1][1])
        else:
            for _ in range(gaps - 1 if joined and not deeper and out else gaps):
                out.append(("", where))
            out.append((line, where))
        gaps, joined = 0, not deeper
    return out


# ---------------------------------------------------------------------------
# Writing it plainly
# ---------------------------------------------------------------------------

_PLAIN_KEY_RE = re.compile(r"[A-Za-z0-9_./$<+()][^\x00-\x1f\x7f#:\"'\[\]{},&]*\Z")
# text that is read as itself without quotes: no mark of YAML's at its start, no `: ` or ` #` in it
_PLAIN_TEXT_RE = re.compile(r"(?![-?:](?:\s|\Z)|[\s,\[\]{}#&*!|>'\"%@`=])(?:[^\x00-\x1f\x7f:#]|:(?!\s|\Z)|(?<!\s)#)*(?<!\s)\Z")
_ZERO_RE = re.compile(r"[-+]?0(?:[xob][0_]+|[0_]*(?:\.0*)?)\Z")        # 0x0, 00, +0 and 0.0 are 0
# and that is not taken for a number, a date, true or false, or nothing
_NOT_TEXT_RE = re.compile(r"(?i)(?:true|false|yes|no|on|off|y|n|null|~|[-+]?[\d.][\d_.,:eExXa-fA-F+-]*|[-+]?\.(?:inf|nan)|<<)?\Z")


# what readers of YAML 1.1 take for true and false (those of Kubernetes, Compose and Ansible files do)
_TRUE_RE, _FALSE_RE = re.compile(r"(?:yes|Yes|YES|on|On|ON|True|TRUE)\Z"), re.compile(r"(?:no|No|NO|off|Off|OFF|False|FALSE)\Z")
# a value under such a name is looked for in quotes, as it stands in a program
_SECRET_NAME_RE = re.compile(r"(?i)pass|pwd|secret|token|key|credential|auth|private")
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")
# several words in quotes are read as text, except where they are a command
_COMMAND_NAME_RE = re.compile(r"(?i)(?:run|runcmd|bootcmd|\w*scripts?|cmds?|commands?|args|entrypoint|entry|exec|shell|raw|bash|pwsh|"
                              r"powershell|test|install|before_\w+|after_\w+)\Z")


def _spelled(value: str, plain: bool, name: str = "") -> str:
    """The value of an entry `name`: without quotes when it is read as the same text without them."""
    if plain and len(value) < 6 and (_TRUE_RE.match(value) or _FALSE_RE.match(value)):
        return "true" if _TRUE_RE.match(value) else "false"
    if plain and value[:1] in "0+-" and _ZERO_RE.match(value):
        return "0"
    if plain or _PLAIN_TEXT_RE.match(value) and not _NOT_TEXT_RE.match(value) and not (
            len(value) > 7 and _SECRET_NAME_RE.search(name)) and (" " not in value or _COMMAND_NAME_RE.match(name)):
        return value
    if ('"' in value or "\\" in value) and not _CONTROL_RE.search(value):
        return "'" + value.replace("'", "''") + "'"
    return '"' + "".join(_shown(c) for c in value) + '"'


def _shown(c: str) -> str:
    return "\\" + c if c in "\"\\" else c if c >= " " and c != "\x7f" else c if c == "\t" else "\\x%02x" % ord(c)


_FIRST = {name: i for i, name in enumerate(("apiVersion", "kind", "name", "id", "uses"))}


_WORD_RE = re.compile(r"\S+\Z")


def _in_text(line: str) -> str:
    """A line of a text as jh_yaml can read it: that takes a tab in front for a fault and `---` for the end of the document."""
    rest = line.lstrip()
    return "# ---" if rest.rstrip() == "---" else " " * (len(line) - len(rest)) + rest


class _Writer:
    def __init__(self, text: str) -> None:
        self.lines: List[Line] = []
        self.open: List[int] = []
        # what a name stands for is written wherever it is used: to a limit, so that a few names cannot make millions of lines
        self.left = 3 * len(text) + 100000
        self.seen: Set[int] = set()
        self.again = 0                          # inside how many nodes that are written once more
        self.cut = False                        # something was left out

    def key(self, node: _Node) -> str:
        if node.kind == "s" and "\n" not in node.value and node.value:
            return node.value if _PLAIN_KEY_RE.match(node.value) and node.value == node.value.strip() \
                else _spelled(node.value, node.plain)
        return '""' if node.kind in "sn" else '"..."'

    def write(self, node: _Node, indent: int, head: str, at: int, name: str = "") -> None:
        """`head` (a key with its colon, or a dash) and what belongs to it; `name` is the key, or that of the list."""
        pad = " " * indent
        again = id(node) in self.seen
        if again or self.again:
            self.left -= indent + len(head) + (len(node.value) if node.kind in "so" else 0) + 8
            if id(node) in self.open or self.left < 0:
                self.cut = True
                self.lines.append((pad + head, at, max(at, node.end)))
                return
        if len(self.open) > DEPTH:
            self.cut = True
            self.lines.append((pad + head, at, max(at, node.end)))
            return
        self.seen.add(id(node))
        self.again += again
        self.write_out(node, indent, pad, head, at, name)
        self.again -= again

    def write_out(self, node: _Node, indent: int, pad: str, head: str, at: int, name: str) -> None:
        if node.kind == "s" and (node.starts is None or _WORD_RE.match(node.value)):        # (a word is a value, also under a |)
            self.lines.append((pad + head + " " + _spelled(node.value, node.plain, name), at, max(at, node.end)))
        elif node.kind == "s":
            text = node.value.split("\n")
            self.lines.append((pad + head + (" |2" if next((l for l in text if l), "")[:1] == " " else " |"), at, at))
            starts = node.starts or [node.at]
            self.lines += [(pad + "  " + _in_text(line) if line else "", starts[min(i, len(starts) - 1)],
                            starts[min(i, len(starts) - 1)] + len(line)) for i, line in enumerate(text)]
        elif node.kind == "o":
            self.lines.append((pad + head + " " + " ".join(node.value.split()), at, node.end))
        elif node.kind == "n" or not node.value:
            self.lines.append((pad + head + {"m": " {}", "q": " []"}.get(node.kind, ""), at, max(at, node.end)))
        else:
            self.open.append(id(node))
            if head == "-":
                first = len(self.lines)
                self.inside(node, indent + 2, name)
                if len(self.lines) > first:
                    text, begin, end = self.lines[first]
                    if text[indent + 2:indent + 3] in "-\"'":              # jh_yaml reads a list or a quoted key only on its own line
                        self.lines.insert(first, (pad + "-", at, at))
                    else:
                        self.lines[first] = (pad + "- " + text[indent + 2:], begin, end)
            else:
                self.lines.append((pad + head, at, at))
                self.inside(node, indent + 2, name)
            self.open.pop()

    def inside(self, node: _Node, indent: int, name: str = "") -> None:
        if node.kind == "q":
            for item in node.value:
                self.write(item, indent, "-", item.at, name)
            return
        entries = node.value
        names = {key.value for key, _ in entries if key.kind == "s"}
        if "<<" in names:
            entries = self.merged(entries, 0)
        elif names & _FIRST.keys():             # what says which thing this is stands first, as nearly everyone writes it
            entries = sorted(entries, key=lambda e: _FIRST.get(e[0].value, 9) if e[0].kind == "s" else 9)
        for key, value in entries:
            self.write(value, indent, self.key(key) + ":", key.at, key.value if key.kind == "s" else "")

    def merged(self, entries: List[Tuple[_Node, _Node]], depth: int) -> List[Tuple[_Node, _Node]]:
        """The entries with what `<<` brings in filled in: what the mapping says itself counts."""
        own = {key.value for key, _ in entries if key.kind == "s"}
        out: List[Tuple[_Node, _Node]] = []
        for key, value in entries:
            if key.kind != "s" or key.value != "<<":
                out.append((key, value))
                continue
            for part in value.value if value.kind == "q" else [value]:
                if part.kind != "m":            # nothing that can be merged
                    continue
                self.left -= 8 * len(part.value)
                if depth > DEPTH or self.left < 0:
                    self.cut = True
                    continue
                for k, v in self.merged(part.value, depth + 1):
                    if k.kind == "s" and k.value not in own:
                        own.add(k.value)
                        out.append((k, v))
        return out


# ---------------------------------------------------------------------------
# A file that is not YAML as it stands
# ---------------------------------------------------------------------------

_LINE_RE = re.compile(r"""([ \t]*(?:-[ \t]+)*)(?:(["'])([\w./$-]{1,200})\2|([\w./$-]{1,200}))[ \t]*:(?=[ \t]|\Z)[ \t]*(.*)\Z""")
_ITEM_RE = re.compile(r"([ \t]*(?:-[ \t]+)+)(.*)\Z")
_NAMED_RE = re.compile(r"(?:(?:&[^\s,\[\]{}]+|![\w!/:.-]*)[ \t]+)+")
_MARKS_RE = re.compile(r"""["'#]""")
_QUOTED_RE = {'"': re.compile(r'"(?:[^"\\]|\\.)*"'), "'": re.compile(r"'(?:[^']|'')*'")}
_TEXT_HEAD_RE = re.compile(r"[|>][-+0-9]*[ \t]*(?:#.*)?\Z")


def _without_remark(value: str) -> str:
    """The value on a line without the `# ...` behind it."""
    at, closed = 0, set("\"'")
    for m in _MARKS_RE.finditer(value):
        i, c = m.start(), m.group()
        if i < at:
            continue
        if c == "#":
            if i == 0 or value[i - 1] in " \t":
                return value[:i].rstrip()
        elif c in closed and (i == 0 or value[i - 1] in " \t[{,:"):
            whole = _QUOTED_RE[c].match(value, i)
            if whole:
                at = whole.end()
            else:
                closed.discard(c)               # none of this kind ends after here either
    return value


def _by_line(text: str) -> List[Line]:
    """Each line put right for itself: its key without quotes, its value without a name, a remark or needless quotes."""
    out: List[Line] = []
    at, inside = 0, -1                          # inside: the indentation of the key whose text (| or >) goes on
    for line in text.split("\n"):
        begin, at = at, at + len(line) + 1
        lead = len(line) - len(line.lstrip())
        if inside >= 0 and (not line.strip() or lead > inside):
            out.append((line, begin, begin + len(line)))
            continue
        inside = -1
        m = _LINE_RE.match(line)
        item = None if m else _ITEM_RE.match(line)
        if (m is None and item is None) or line.lstrip().startswith("#"):
            out.append((line, begin, begin + len(line)))
            continue
        value = m.group(5) if m else item.group(2)                      # type: ignore[union-attr]
        head = m.group(1) + (m.group(3) or m.group(4)) + ":" if m else item.group(1)    # type: ignore[union-attr]
        value = _NAMED_RE.sub("", value, count=1) if value[:1] in ("&", "!") else value
        if _TEXT_HEAD_RE.match(value):
            inside = lead
        value = _without_remark(value)
        if len(value) > 1 and value[0] in "\"'" and value[-1] == value[0] and value[0] not in value[1:-1] and "\\" not in value:
            value = _spelled(value[1:-1], False, (m.group(3) or m.group(4)) if m else "") if value[1:-1] else value
        out.append((head + (" " if m and value else "") + value, begin + lead, begin + len(line)))
    return out


def without_returns(read: Callable[[str], List[Line]], text: str) -> List[Line]:
    """What `read` makes of the text without its carriage returns, each place moved back by those in front of it."""
    if "\r\n" not in text:
        return read(text)
    gone = [m.start() - i for i, m in enumerate(re.finditer("\r\n", text))]
    return [(line, a + bisect.bisect_right(gone, a), b + bisect.bisect_right(gone, b))
            for line, a, b in read(text.replace("\r\n", "\n"))]


def plain_yaml(text: str, cut: Optional[List[bool]] = None) -> List[Line]:
    """The file's entries, one to a line, each with where it begins and ends in the file. `cut` gets an entry when something
    was left out: what a name stands for is written to a limit."""
    if "\f" in text:
        text = re.sub(r"(?m)^[ \t\f]*\f", lambda m: " " * len(m.group()), text)
    return without_returns(lambda t: _plain(t, cut), text)


def _plain(text: str, cut: Optional[List[bool]] = None) -> List[Line]:
    reader = _Reader(text)
    try:
        documents = reader.documents()
        writer = _Writer(text)
        for at, node in documents:
            if at >= 0 or writer.lines:
                writer.lines.append(("---", max(at, 0), max(at, 0) + 3))
            if node.kind in "mq" and node.value:
                writer.inside(node, 0)
            elif node.kind != "n":
                first = len(writer.lines)
                writer.write(node, 0, "-", node.at)
                writer.lines[first] = (writer.lines[first][0][2:],) + writer.lines[first][1:]
        if writer.cut and cut is not None:
            cut.append(True)
        return writer.lines
    except (NotYaml, RecursionError):
        return _by_line(text)
