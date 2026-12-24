"""JH104 in the plain layout (jh_layout): is the text of a query put together from a value?

There a whole statement stands on one line, so that the words of a query and a value put into some text can be far apart
on it and have nothing to do with each other. This reads the expression itself: the string that holds the query, what is
put into it or joined to it, and whose argument it is. Where that cannot be read, the answer is no: the first reading
has judged the lines as they are written."""
from __future__ import annotations

import functools
import re
from bisect import bisect_right
from typing import Callable, Dict, List, NamedTuple, Optional, Tuple

_TRIPLES = frozenset(("python", "kotlin", "java", "scala", "groovy", "swift", "csharp", "dart"))
_TEMPLATES = frozenset(("js", "ts", "vue", "svelte"))
_ADJACENT = frozenset(("python", "ruby", "c", "cpp", "dart"))                  # "a" "b" is one text
# a text in which a quote is text: Rust's r#"…"#, Swift's #"…"#, C++'s R"mark(…)mark"
_RAW_BEGINS_RE = {"rust": re.compile(r"(?<![A-Za-z0-9_])(?:b|c)?r(#{1,255})\Z"), "swift": re.compile(r"(#{1,255})\Z"),
                  "cpp": re.compile(r"(?<![A-Za-z0-9_])(?:L|u8|u|U)?R()\Z")}
_CPP_MARK_RE = re.compile(r"[^()\\\s\"]{0,16}\(")
_MARK_RE = re.compile(r"\"\"\"|'''|[\"'`{}]")
_WORDS_RE = re.compile(r"(?i)\b(?:select\b.{0,1000}?\bfrom|insert\s+into|update\s+\S{1,80}\s+set|delete\s+from)\b")
# how the text of a query begins, or a later part of one
_BEGINS_RE = re.compile(
    r"(?i)[\s(;]*(?:--|/\*|[$#]?\{|%s|(?:select|insert|update|delete|with|explain|merge|upsert|replace|create|alter|drop|truncate|begin|"
    r"start|commit|set|reset|do|declare|call|exec|execute|use|grant|revoke|union|copy|where|and|or|not|in|from|join|left|right|inner|"
    r"outer|cross|on|order|group|having|limit|offset|values|returning|if|pragma|lock|show|describe|refresh|comment|as|distinct)\b)")
_CALL_RE = re.compile(r"(?i)\b(?:execute|executemany|query|exec|raw)\s*\(")
PATTERNS = [_WORDS_RE, _CALL_RE]                    # where to look: the words of a query, and a call that is handed one
_NAME_BEFORE_RE = re.compile(r"[\w$][\w$.?:>-]*\Z")
_FUNCTION_BEFORE_RE = re.compile(r"\b(?:function|func|fn|def|fun|sub)\s+[\w$.:]*\Z")
# the last name of a call whose text is a message or something to compare with, and is not run
_MESSAGE_RE = re.compile(
    r"(?i)(?:log|info|warn|warning|error|debug|trace|fatal|print|println|printf|eprintln|puts|echo|writeline|fail|skip|describe|it|test|"
    r"expect|tobe|toequal|tostrictequal|tocontain|tomatch|tothrow|tohavebeencalledwith|equal|equals|strictequal|deepequal|notequal|"
    r"include|includes|startswith|endswith|assert\w*|\w*error|\w*exception|gettext)\Z")
# a tag that only shapes the text: the values stay in it. Any other tag is handed them apart from the text
_SHAPES = frozenset(("raw", "unsafe", "dedent", "outdent", "stripindent", "stripindents", "trimindent", "noop", "identity"))
_NO_TAG = frozenset(("return", "await", "yield", "case", "throw", "typeof", "in", "of", "else", "default", "do", "new", "void", "delete",
                     "extends", "instanceof", "export", "import", "from"))
_HERE_HOLE_RE = re.compile(r"(?:[$#]\{|\{(?=\$))([^{}]*)\}")
_PREFIX_RE = re.compile(r"(?<![\w$])[fFrRbBuU@$]{1,3}\Z")
_LAST_NAME_RE = re.compile(r"[\w$][\w$.]*\Z")
# a number: no text of the caller's comes out of it
_NUMBER_RE = re.compile(r"(?:\d[\d_.]*|[\w$.]+\.(?:length|size|Count|Length)(?:\s*[-+*]\s*\d+)?|(?:len|int|float|count|Number|parseInt|parseFloat|intval|"
                        r"Math\.\w+)\([^()]*(?:\([^()]*\)[^()]*)*\)|\+[\w$.]+|[\w$]+\s*[-+*]\s*\d+|\d+\s*[-+*]\s*[\w$]+|"
                        r"\"[^\"\\]*\"\s*\*\s*\d+|'[^'\\]*'\s*\*\s*\d+)\Z")                  # "0" * 64
_LEADING_RE = re.compile(r"(?:(?:return|await|yield|throw|case|echo|print|in|and|or|not|else|do|=>|->)\s+)*")


_NAMED_RE = re.compile(r"(?:([A-Za-z_]\w*)\s*=(?!=)|[\"']([\w.-]+)[\"']\s*:)\s*")


class Text(NamedTuple):
    start: int                              # its opening quote
    end: int                                # behind its closing quote
    holes: Tuple[Tuple[int, int], ...]      # the code put into it


class Chain(NamedTuple):
    """An expression that puts a text together."""
    start: int
    end: int
    texts: List[Text]                       # its strings, in order
    joined: List[Tuple[int, str]]           # what is joined to them, and where it stands
    filled: Dict[str, List[Tuple[str, str]]]    # what is put into their %s ("%") and {} ("{"): its name there, if any, and what it is


class Statement:
    """One line of the plain layout: its code (strings blank, the code in them shown) and the same with the text of its strings."""

    def __init__(self, code: str, kept: str, lang: str) -> None:
        self.code, self.kept, self.lang = code, kept, lang
        self.raw: Dict[int, Tuple[int, int, int]] = {}      # where a raw text begins: its end, and where its inside begins and ends
        self.texts = self._read()
        self.starts = [t.start for t in self.texts]
        self.by_end = {t.end: t for t in self.texts}
        self.pairs = self._brackets()
        self.chains: Dict[int, Chain] = {}
        self.here: Optional[Text] = None
        self.known: Dict[Tuple[int, bool], Tuple[Callable[[str], bool], bool]] = {}     # what dynamic() said of an expression

    def _read(self) -> List[Text]:
        """The strings, each with its holes. (In the code view the marks around a hole are blank, and the code in it is shown.)"""
        code, kept, triples = self.code, self.kept, self.lang in _TRIPLES
        done: List[Text] = []
        frames: List[List] = [[None, 0]]                    # [None, depth of braces] in code, [quote, start, holes] in a text
        at = 0
        while True:
            m = _MARK_RE.search(kept, at)
            if m is None:
                break
            mark, i, at = m.group(), m.start(), m.end()
            top, shown = frames[-1], code[i] == mark[0]
            hole = mark == "{" and not shown and self._shows(at)
            if top[0] is None:
                if mark == "{":
                    top[1] += shown
                elif mark == "}":
                    if shown and top[1]:
                        top[1] -= 1
                    elif len(top) > 2:                      # the hole ends
                        top[2][1] = i
                        frames.pop()
                elif shown:
                    raw = self._raw(i) if self.lang in _RAW_BEGINS_RE and mark[0] == '"' else None
                    if raw is not None:
                        self.raw[i], at = raw, raw[0]
                        done.append(Text(i, at, ()))
                    elif len(mark) == 3 and not triples:    # "" and the next one
                        done.append(Text(i, i + 2, ()))
                        at = i + 2
                    elif not (mark == "'" and self.lang == "rust" and kept[at + 1:at + 2] != "'"):      # (a lifetime)
                        frames.append([mark, i, []])
            elif mark[0] in "\"'`":
                if shown and mark.startswith(top[0]):
                    at = i + len(top[0])
                    frames.pop()
                    done.append(Text(top[1], at, tuple((a, b) for a, b in top[2])))
                elif len(mark) == 3:
                    at = i + 1
            elif mark == "{" and (hole or shown and (kept[i - 1] in "$#" or kept[at:at + 1] == "$")):
                top[2].append([at, len(code)])
                frames.append([None, 0, top[2][-1]])
        return sorted(done)

    def _raw(self, i: int) -> Optional[Tuple[int, int, int]]:
        """The raw text whose quote stands at `i`: where it ends, and where its inside begins and ends."""
        kept, before = self.kept, _RAW_BEGINS_RE[self.lang].search(self.kept, max(0, i - 260), i)
        first = _CPP_MARK_RE.match(kept, i + 1) if self.lang == "cpp" else None
        if before is None or self.lang == "cpp" and first is None:
            return None
        begin, close = (first.end(), ")" + first.group()[:-1] + '"') if first is not None else (i + 1, '"' + before.group(1))
        end = kept.find(close, begin)
        return (len(kept), begin, len(kept)) if end < 0 else (end + len(close), begin, end)

    def _shows(self, at: int) -> bool:
        """Is there code right behind the brace that ends at `at`?"""
        while at < len(self.kept) and self.kept[at].isspace():
            at += 1
        return at < len(self.kept) and self.code[at] == self.kept[at]

    def _brackets(self) -> Dict[int, int]:
        pairs: Dict[int, int] = {}
        stack: List[int] = []
        raw = iter([*((a, b[0]) for a, b in self.raw.items()), (len(self.code), len(self.code))])
        begin, end = next(raw)
        for m in re.finditer(r"[()\[\]{}]", self.code):
            while m.start() >= end and begin < len(self.code):
                begin, end = next(raw)
            if begin <= m.start() < end:
                continue
            if m.group() in "([{":
                stack.append(m.start())
            elif stack:
                a = stack.pop()
                pairs[a], pairs[m.start()] = m.start(), a
        return pairs

    def text_at(self, at: int) -> Optional[Text]:
        """The innermost string that holds the text at `at` (not the code in one of its holes)."""
        i = bisect_right(self.starts, at)
        for t in reversed(self.texts[max(0, i - 200):i]):
            if t.start < at < t.end:
                return None if any(a <= at < b for a, b in t.holes) else t
        # a here-document has no quotes, and in the plain layout its text is a line of its own
        if self.lang in ("ruby", "php") and _BEGINS_RE.match(self.kept):
            self.here = self.here or Text(0, len(self.kept), tuple(m.span(1) for m in _HERE_HOLE_RE.finditer(self.kept)))
            return self.here
        return None

    # -- the expression around a string ---------------------------------------------------------------------------------

    def _skip(self, at: int, step: int = 1) -> int:
        while 0 <= at < len(self.code) and self.code[at].isspace():
            at += step
        return at

    def operand_after(self, at: int) -> int:
        """Where the operand ends that begins at `at`."""
        code, i = self.code, at
        while i < len(code):
            c = code[i]
            if c in "\"'`":
                k = bisect_right(self.starts, i) - 1
                if k < 0 or self.texts[k].start != i:
                    break
                i = self.texts[k].end
                continue
            if c in "([{":
                if i not in self.pairs:
                    return len(code)
                i = self.pairs[i] + 1
                continue
            two = code[i:i + 2]
            if two in ("?.", "::", "->"):
                i += 2
                continue
            if c in ")]};,+?:=<>|&%" or c == "." and self.lang == "php":
                break
            i += 1
        return i

    def operand_before(self, at: int) -> int:
        """Where the operand begins that ends at `at` (what is behind it stands at `at`)."""
        code, i = self.code, at
        while i > 0:
            c = code[i - 1]
            if c in "\"'`":
                t = self.by_end.get(i)
                if t is None:
                    break
                i = t.start
                continue
            if c in ")]}":
                if i - 1 not in self.pairs:
                    return 0
                i = self.pairs[i - 1]
                continue
            two = code[max(0, i - 2):i]
            if two in ("?.", "::", "->"):
                i -= 2
                continue
            if c in "([{;,+?:=<>|&%" or c == "." and self.lang == "php":
                break
            i -= 1
        return i

    def chain(self, text: Text) -> "Chain":
        """The expression `text` is a part of."""
        if text.start in self.chains:
            return self.chains[text.start]
        found = self._chain(text)
        for part in found.texts:                            # (every query in a long expression asks for the same one)
            self.chains[part.start] = found
        return found

    def _chain(self, text: Text) -> "Chain":
        code, kept = self.code, self.kept
        texts: List[Text] = [text]
        joined: List[Tuple[int, str]] = []
        filled: Dict[str, List[Tuple[str, str]]] = {}

        def take(a: int, b: int) -> None:
            part = kept[a:b].strip()
            part = part[_LEADING_RE.match(part).end():]     # type: ignore[union-attr]
            bare = self._skip(a)
            m = re.match(r"[A-Za-z@$]{0,3}#{0,255}(?=[\"'`])", code[bare:bare + 260])
            t = self._text_from(bare + m.end()) if m else None
            if t is not None and self._skip(t.end) >= b:
                texts.append(t)
            elif part:
                joined.append((bare, part))

        end = text.end
        while True:
            at = self._skip(end)
            c, two = code[at:at + 1], code[at:at + 2]
            if c == "+" and two not in ("++", "+=") or c == "." and self.lang == "php" and two not in ("..", ".="):
                a = self._skip(at + 1)
                b = self.operand_after(a)
                if b <= a:
                    break
                take(a, b)
                end = b
            elif c == "%" and self.lang == "python" and end == texts[-1].end:
                a = self._skip(at + 1)
                b = self.operand_after(a)
                filled.setdefault("%", []).extend(self.items(a, b))
                end = b
            elif c == "." and re.match(r"\.\s*\w+\s*\(", code[at:at + 60]):
                called = re.match(r"\.\s*(\w+)\s*\(", code[at:at + 60])
                opening = at + (called.end() if called else 0) - 1
                if opening not in self.pairs:
                    break
                if called and called.group(1) in ("format", "formatted"):
                    filled.setdefault("{", []).extend(self.items(opening, self.pairs[opening] + 1))
                end = self.pairs[opening] + 1
            elif self.lang in _ADJACENT and re.match(r"[A-Za-z]{0,2}[\"']", code[at:at + 3]):
                t = self._text_from(at + len(re.match(r"[A-Za-z]{0,2}", code[at:at + 3]).group()))       # type: ignore[union-attr]
                if t is None:
                    break
                texts.append(t)
                end = t.end
            else:
                break
        prefix = _PREFIX_RE.search(code, max(0, text.start - 4), text.start)
        begin = prefix.start() if prefix else text.start
        while True:
            at = self._skip(begin - 1, -1)
            if at < 0:
                break
            c = code[at]
            if c == "+" and code[max(0, at - 1):at] != "+" or c == "." and self.lang == "php":
                b = at
                a = self.operand_before(b)
                if a >= b or not kept[a:b].strip():
                    break
                take(a, b)
                begin = a + len(kept[a:b]) - len(kept[a:b].lstrip())
            elif self.lang in _ADJACENT and c in "\"'" and at + 1 in self.by_end:
                t = self.by_end[at + 1]
                texts.append(t)
                begin = t.start
            else:
                break
        return Chain(begin, end, sorted(texts), joined, filled)

    def _text_from(self, at: int) -> Optional[Text]:
        k = bisect_right(self.starts, at) - 1
        return self.texts[k] if k >= 0 and self.texts[k].start == at else None

    def items(self, a: int, b: int) -> List[Tuple[str, str]]:
        """What stands between the commas of the brackets kept[a:b], each with its name; that text as it is when it has none."""
        a = self._skip(a)
        if self.code[a:a + 1] not in ("(", "[", "{") or a not in self.pairs:
            return [("", self.kept[a:b].strip())]
        end, out, i = self.pairs[a], [], a + 1
        while i < end:
            j = i
            while j < end and self.code[j] != ",":
                k = self.operand_after(j)
                j = k if k > j else j + 1
            part = self.kept[i:j].strip()
            if part:
                named = _NAMED_RE.match(part)
                out.append((named.group(1) or named.group(2), part[named.end():]) if named else ("", part))
            i = j + 1
        return out

    def call_of(self, at: int) -> str:
        """The name of the call that has the text at `at` in its arguments, or ""."""
        code, i, least = self.code, at, max(0, at - 4000)
        while i > least:
            c = code[i - 1]
            if c in "\"'`" and i in self.by_end:
                i = self.by_end[i].start
            elif c in ")]}":
                if i - 1 not in self.pairs:
                    return ""
                i = self.pairs[i - 1]
            elif c == "(":
                m = _NAME_BEFORE_RE.search(code[max(0, i - 121):i - 1].rstrip())
                return m.group() if m else ""
            elif c in "[{;":
                return ""
            else:
                i -= 1
        return ""

    def argument(self, at: int) -> int:
        """Where the argument ends that begins at `at`."""
        i = at
        while i < len(self.code) and self.code[i] not in ",)]};":
            j = self.operand_after(i)
            i = j if j > i else i + 1
        return i


@functools.lru_cache(maxsize=16)
def statement(code: str, kept: str, lang: str) -> Statement:
    return Statement(code, kept, lang)


def dynamic(code: str, kept: str, lang: str, start: int, end: int, fixed: Callable[[str], bool]) -> bool:
    """Is a query's text put together from a value in what matched at kept[start:end]? `fixed`: is this expression fixed text?
    (The same `fixed` for the same line: what it says is remembered.)"""
    if len(code) != len(kept):
        return False
    line = statement(code, kept, lang)
    called = _CALL_RE.match(kept, start)
    if called:                                              # query("..." + x): what is put together is its first argument
        if code[start:called.end()] != kept[start:called.end()] or _FUNCTION_BEFORE_RE.search(kept[max(0, start - 60):start]):
            return False
        a = line._skip(called.end())
        stop = line.argument(a)
        i = bisect_right(line.starts, a - 1)
        text = line.texts[i] if i < len(line.texts) and line.starts[i] < stop else None
        if text is None:
            return False                                    # query(sql + where): judged as it is written. An expression binds its values
    else:
        text = line.text_at(start)
        if text is None:
            return False                                    # the words are code
    chain = line.chain(text)
    key = (chain.start, called is not None)
    if key not in line.known or line.known[key][0] is not fixed:            # (one text may hold a thousand queries)
        line.known[key] = (fixed, _takes_values(line, chain, called is not None, fixed))
    return line.known[key][1]


def _takes_values(line: Statement, chain: "Chain", called: bool, fixed: Callable[[str], bool]) -> bool:
    kept = line.kept
    if called:
        if _WORDS_RE.search(kept, chain.start, chain.end):
            return False                                    # its words match by themselves: one query, one finding
    else:
        first = chain.texts[0]
        if not _BEGINS_RE.match(kept[first.start:first.end].lstrip("\"'`")) and not (chain.joined and chain.start < first.start):
            return False                                    # a sentence with these words in it
        if _MESSAGE_RE.search(re.split(r"[.:>]", line.call_of(chain.start))[-1]):
            return False
    if any(_bound(line, t) for t in chain.texts):
        return False
    # the query, and each text inside a value put into it: `WHERE a = 1 ${b ? `AND c = '${d}'` : ""}`
    inner = [t for whole in chain.texts for a, b in whole.holes
             for t in line.texts[bisect_right(line.starts, a - 1):bisect_right(line.starts, b)] if t.holes]
    whole = _with_marks(line, chain)
    if not _WORDS_RE.search(whole[0]):
        return False                                        # what sets, names or changes a table takes no parameter
    for query, places in [whole] + [_with_marks(line, Chain(t.start, t.end, [t], [], {})) for t in inner[:200]]:
        for at, value in places:
            if value and not _NUMBER_RE.match(value) and _takes_a_value(query, at, value) and not fixed(value):
                return True
    return False


def _with_marks(line: Statement, chain: Chain) -> Tuple[str, List[Tuple[int, str]]]:
    """The text of the query with a mark for each value put into it, and where each value went."""
    out: List[str] = []
    places: List[Tuple[int, str]] = []
    size = 0

    def add(text: str) -> None:
        nonlocal size
        out.append(text)
        size += len(text)

    def value(text: str) -> None:
        places.append((size, text))
        add("\0")

    given = {mark: _Given(items, mark, line, chain.texts) for mark, items in chain.filled.items()}
    parts: List[Tuple[int, Optional[Text], str]] = [(t.start, t, "") for t in chain.texts]
    for at, text, joined in sorted(parts + [(at, None, v) for at, v in chain.joined], key=lambda part: part[0]):
        if text is None:
            value(joined)
            continue
        kept, (i, end) = line.kept, _inside(line, text)
        for a, b in text.holes:
            add(kept[i:a - (2 if kept[a - 2:a - 1] in ("$", "#") else 1)])
            value(_plain_hole(kept[a:b], line.lang))
            i = b + 1
        for m in _FILLED_RE.finditer(kept, i, end) if given else ():
            if m.group()[0] in given:
                add(kept[i:m.start()])
                if m.group() in _DOUBLED:
                    add(m.group()[0])
                else:
                    value(given[m.group()[0]].next(m))
                i = m.end()
        add(kept[i:end])
    return "".join(out), places


def _inside(line: Statement, text: Text) -> Tuple[int, int]:
    """Where the text between the quotes of `text` begins and ends."""
    kept, i, end = line.kept, text.start, text.end
    if i in line.raw:
        return line.raw[i][1:]
    wide = line.lang in _TRIPLES and end - i > 5 and kept[i:i + 3] in ("\"\"\"", "'''")
    size = 3 if wide else 1 if kept[i:i + 1] in ("\"", "'", "`") else 0
    return i + size, end - size


class _Given:
    """What is put into the %s or the {} of a text: each its own where that can be told, else all of it."""

    def __init__(self, items: List[Tuple[str, str]], mark: str, line: Statement, texts: List[Text]) -> None:
        self.all = " , ".join(value for _, value in items)
        self.named = {name: value for name, value in items if name}
        self.listed = [value for name, value in items if not name]
        self.places = sum(m.group()[0] == mark and m.group() not in _DOUBLED and not (m.group(1) or m.group(2))
                          for t in texts for m in _FILLED_RE.finditer(line.kept, *_inside(line, t)))
        self.at = 0

    def next(self, m: "re.Match[str]") -> str:
        name = m.group(1) or m.group(2) or ""
        if name.isdecimal():
            return self.listed[int(name)] if len(name) < 6 and int(name) < len(self.listed) else self.all
        if name:
            return self.named.get(name, self.all)
        self.at += 1
        return self.listed[self.at - 1] if len(self.listed) == self.places else self.all


_DOUBLED = ("%%", "{{", "}}")
_FILLED_RE = re.compile(r"%%|\{\{|\}\}|%(?:\((\w+)\))?[sdrifqv]|\{(\w*)[\w.\[\]]*(?:![rsa])?(?::[^{}]{0,20})?\}")
# where a value belongs, and a parameter could stand: between quotes, behind an operator, or in the list of an INSERT or an
# IN. What is put in without quotes is as often the name of a column, a clause or a call that writes the quotes itself: it
# counts when a request or the command line hands it over. A function that is handed a text in quotes may take a table's name
_QUOTE_OPENS_RE = {q: re.compile(
    (r"(?i)(?:[=<>~]|\|\||\b(?:like|ilike|rlike|regexp" + more + r"))\s*[(]?\s*[EeNnBbXx]?\\?Q[^Q;]{0,100}\Z|"
     r"(?:\bvalues|\bin)\s*\((?:[^;()]|\([^;()]*\)){0,600}?(?<=[(,\s])[EeNnBbXx]?\\?Q[^Q;]{0,100}\Z").replace("Q", q))
    for q, more in (("'", "|between|and|then|else"), ('"', ""))}                        # AND "a" = 1 names a column
_QUOTE_CLOSES_RE = {q: re.compile(r"[^Q;]{0,100}Q(?=[\s),;:|\]]|\Z)".replace("Q", q)) for q in "'\""}
_OUTSIDE_RE = re.compile(r"\b(?:req|request|params|argv|args|searchParams|queryStringParameters|formData|getParameter|get_json)\b"
                         r"(?!\s*\??\.\s*(?:length|size|count|push|add|append|map|keys|entries|fill|forEach)\b)\s*\??\s*[.\[(]|"
                         r"\$_(?:GET|POST|REQUEST|COOKIE)\b|\b(?:input|gets)\s*\(")


def _takes_a_value(query: str, at: int, value: str) -> bool:
    before, after = query[max(0, at - 700):at], query[at + 1:at + 130]
    if any(q in before[-101:] and _QUOTE_CLOSES_RE[q].match(after) and _QUOTE_OPENS_RE[q].search(before) for q in "'\""):
        return True
    return before[-1:] not in ("$", ":", "@", "?") and _OUTSIDE_RE.search(value) is not None     # $1, :name: the name of a placeholder


def _bound(line: Statement, text: Text) -> bool:
    """sql`... ${x}`: a tag is handed the values apart from the text."""
    before = line.code[max(0, text.start - 260):text.start]
    if line.lang == "scala":
        m = re.search(r"(?<!\w)([a-z]\w*)\Z", before)
        return m is not None and m.group(1) not in ("s", "f", "raw")
    if line.lang not in _TEMPLATES or line.code[text.start] != "`":
        return False
    tag = _tag(line.code, text.start)
    return tag is not None and tag not in _NO_TAG and tag.split(".")[-1].lower() not in _SHAPES


def _tag(code: str, at: int) -> Optional[str]:
    """The name of the tag in front of the template at `at`; "" when it is what a call returns: db()<Row[]>`...`. None without one."""
    before = code[max(0, at - 260):at].rstrip()
    if before.endswith("=>"):
        return None
    if before.endswith(">"):
        at = _type_arguments(code, at)
        before = code[max(0, at - 260):at].rstrip()
    if before.endswith((")", "]")):
        return ""
    m = _LAST_NAME_RE.search(before)
    return m.group() if m else None


def _type_arguments(code: str, end: int) -> int:
    """Where the type arguments begin that end at `end`: sql<{ id: number }>`...`. `end` when these are none: a < b && c > `...`."""
    i, depth, least = end, 0, max(0, end - 4000)
    while i > least:
        i -= 1
        c = code[i]
        if c == ">" and code[i - 1:i] != "=":
            depth += 1
        elif c == "<":
            depth -= 1
            if not depth:
                return i
        elif not depth and not c.isspace() or c in "&|" and code[i - 1:i] == c:
            break
    return end


def _plain_hole(text: str, lang: str) -> str:
    text = text.strip()
    if lang == "python":
        text = re.sub(r"(?:![rsa])?(?::[^\"'\[\]()]{0,40})?=?\Z", "", text)
    elif lang == "csharp":
        text = re.sub(r"(?:,\s*-?\d+)?(?::[^\"'()?]{0,40})?\Z", "", text)
    return text.strip()


# -- JH112: what a random number is for ------------------------------------------------------------------------------------

_SECRET_WORDS = frozenset(("password", "passwd", "passwords", "passphrase", "pwd", "secret", "secrets", "salt", "otp", "token", "nonce",
                           "apikey", "sessionid", "pin"))
_SECRET_PAIRS = frozenset((("api", "key"), ("private", "key"), ("secret", "key"), ("encryption", "key"), ("signing", "key"),
                           ("session", "id"), ("session", "key")))
_LOOSE = frozenset(("token", "nonce", "id", "sessionid"))                       # words that also name a label
_FOR_ACCESS = frozenset(("reset", "access", "refresh", "auth", "csrf", "xsrf", "bearer", "jwt", "login", "signin", "verification", "verify",
                         "invite", "api", "magic", "remember", "password", "secret"))
_WORD_RE = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|\d+")
_TYPED_RE = re.compile(r"([\w$]+)\??\s*:\s*[\w$.<>\[\]|& ]{1,60}\Z")


def draws_a_secret(code: str, kept: str, lang: str, at: int) -> bool:
    """Is the random value drawn at code[at] given to something named as a secret? (A label with a random end is not one:
    `run-${Date.now()}-${Math.random()}`.)"""
    if len(code) != len(kept):
        return False
    line = statement(code, kept, lang)
    around = [t for t in line.texts if t.start < at < t.end]
    words = [w.lower() for w in _WORD_RE.findall(_given_to(line, min(around).start if around else at))]
    if not words or words[-1] not in _SECRET_WORDS and tuple(words[-2:]) not in _SECRET_PAIRS:
        return False
    if words[-1] not in _LOOSE or _FOR_ACCESS & set(words[:-1]):
        return True
    for t in around:
        text, last = "", t.start
        for a, b in t.holes:
            text, last = text + kept[last:a], b
        if re.search(r"[A-Za-z]", text + kept[last:t.end]):
            return False
    return True


def _given_to(line: Statement, at: int) -> str:
    """The name nearest to the value at `at`: what it is assigned to, the key it stands under, or the function it is made in."""
    code, i, least, beside = line.code, at, max(0, at - 1200), False
    while i > least:
        c = code[i - 1]
        if c in "\"'`" and i in line.by_end:
            i = line.by_end[i].start
            continue
        if c in ")]}":
            if i - 1 not in line.pairs:
                return ""
            i = line.pairs[i - 1]
            continue
        if c in "([{":
            beside = False
        elif c == ";":
            return ""
        elif beside:
            pass
        elif c == ",":
            beside = True                                   # what stands before it is another value
        elif c == "=" and code[i - 2:i - 1] not in ("=", "!", "<", ">") and code[i:i + 1] not in ("=", ">") or \
                c == ":" and code[i - 2:i - 1] != ":" and code[i:i + 1] != ":" and \
                not re.search(r"\?(?![.?:])[^,;{}]*\Z", code[max(0, i - 200):i - 1]):      # (not a ? b : c)
            name = _name_at(line, i - 1)
            if name:                                        # (none: the type of what a function returns)
                return name
        i -= 1
    m = re.search(r"\bfunction\s+([\w$]+)", code[least:at])
    return m.group(1) if m else ""


def _name_at(line: Statement, end: int) -> str:
    """The name that ends before `end`, behind it perhaps its type: token, this.token, "token", x["token"], token: string."""
    before = line.code[:end].rstrip()
    if before.endswith("]") and len(before) - 1 in line.pairs:
        inner = line.kept[line.pairs[len(before) - 1] + 1:len(before) - 1].strip()
        if inner[:1] in "\"'`" and inner:
            return inner.strip("\"'`")
    if before[-1:] in ("\"", "'", "`") and len(before) in line.by_end:
        t = line.by_end[len(before)]
        return line.kept[t.start + 1:t.end - 1]
    m = _TYPED_RE.search(before) or re.search(r"([\w$]+)\Z", before)
    return m.group(1) if m else ""
