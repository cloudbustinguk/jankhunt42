"""The tokens of a Ruby file. In Ruby the same sign begins a regular expression, divides, or closes a text (a /b/, a / b), and one
wrong guess turns the rest of the file inside out: what follows would be read as a text, and what it calls would be seen by nobody.
So this follows Ruby's own rules: whether a value can begin here, which names are variables in this scope, brackets in %(...), code
in #{...}, and here-documents in the order in which they were begun. It runs nothing, and it never fails."""
import bisect
import re
from typing import Any, Dict, List, Optional, Set, Tuple


class Tok:
    __slots__ = ("start", "end", "text", "nl", "sp", "line", "col", "end_line", "places", "other")

    def __init__(self, start: int, end: int, text: str, nl: bool, sp: bool) -> None:
        self.start, self.end, self.text = start, end, text
        self.nl, self.sp = nl, sp                                   # does a new line, or a space, stand in front of it?
        self.line = self.col = self.end_line = 0
        self.other: Optional[Tok] = None                            # what it says to another version of Ruby
        self.places: Optional[Places] = None                        # where its text stands, if it is not just what stands from `start` on


class Places:
    """Where a text stands in the file when it is not written there in one piece, or not at the same distance"""

    def __init__(self, rows: List[Tuple[int, int]]) -> None:
        self.begins = [at for at, _ in rows]                        # (from here on in the text, it stands there)
        self.there = [there for _, there in rows]

    def of(self, at: int) -> int:
        i = max(0, bisect.bisect_right(self.begins, at) - 1)
        return self.there[i] + at - self.begins[i]

    def part(self, begin: int, end: int) -> "Places":
        """Those of text[begin:end]"""
        i, j = bisect.bisect_right(self.begins, begin), bisect.bisect_left(self.begins, end)
        return Places([(0, self.of(begin))] + [(a - begin, there) for a, there in zip(self.begins[i:j], self.there[i:j])])

    def behind(self, inner: "Places", size: int) -> "Places":
        """This is where `inner` says that its text stands: where is that in the file?"""
        rows = []
        for i, (at, there) in enumerate(zip(inner.begins, inner.there)):
            end = there + (inner.begins[i + 1] if i + 1 < len(inner.begins) else max(size, at + 1)) - at
            part = self.part(there, end)
            rows += [(at + a, b) for a, b in zip(part.begins, part.there)]
        return Places(rows)


# VALUE: a value begins here. MIDDLE: behind return, where `if` belongs to the statement in front of it. NAME: behind a name that can
# be given something without brackets. DONE: behind a value. CALLED: behind a dot or def, where every word is a name.
_VALUE, _MIDDLE, _NAME, _DONE, _CALLED = range(5)
_AFTER = {**dict.fromkeys(("if", "unless", "while", "until", "and", "or", "not", "then", "else", "elsif", "case", "when", "in", "do", "rescue", "ensure", "begin",
                           "class", "module", "for", "BEGIN", "END"), _VALUE),
          **dict.fromkeys(("return", "break", "next"), _MIDDLE), **dict.fromkeys(("yield", "super", "defined?"), _NAME),
          **dict.fromkeys(("end", "self", "nil", "true", "false", "redo", "retry", "__FILE__", "__LINE__", "__ENCODING__"), _DONE),
          **dict.fromkeys(("def", "alias", "undef"), _CALLED)}
_W = r"[A-Za-z_\x80-\U0010ffff][\w\x80-\U0010ffff]*"
_GAP_RE = re.compile(r"(?:[ \t\r\f\v\0]|\\\r?\n)+")
_WORD_RE = re.compile(_W + r"(?:[?!](?!=(?![=~>])))?")
_NUMBER_RE = re.compile(r"(0[xX][0-9a-fA-F_]+|0[bB][01_]+|0[oO][0-7_]+|0[dD][0-9_]+|[0-9][0-9_]*(?:\.[0-9][0-9_]*)?(?:[eE][+-]?[0-9][0-9_]*)?)(?:r?i?(?!\w))")
_FIGURES_RE = re.compile(r"[0-9]*")
_SIGN_RE = re.compile(r"->|&\.|::|\.\.\.?|=>|<=>|===|=~|!~|[=!<>]=|&&=?|\|\|=?|\*\*=?|<<=|>>=|<<|>>|[-+*/%^|&]=|.", re.S)
_SIGNS = r"(?:\[\]=?|\*\*|[-+!~]@|<=>|===?|=~|![=~]?|<<|>>|[<>]=|[-+*/%<>^&|~`])"
_OWN_RE = re.compile(_SIGNS)
_SYMBOL_RE = re.compile(r":(?:(?:@{0,2}|\$)" + _W + r"(?:[?!](?!=)|=(?![=~>]))?|" + _SIGNS + ")")
_ROOT_RE = re.compile(r"::[A-Z]\w*")
_BLOCK_RE = re.compile(r"&:" + _W + r"[?!]?")
_GLOBAL_RE = re.compile(r"\$(?:" + _W + r"|-\w|[0-9]+|[~*$?!@/\\;,.=:<>\"&`'+])")
_FIELD_RE = re.compile(r"@{1,2}" + _W)
_HERE_RE = re.compile(r"<<([~-]?)(?:(['\"`])([^\n]*?)\2|(" + _W + "))")
_LETTER_RE = re.compile(r"\?(\\(?:u\{[^}\n]*\}|u[0-9a-fA-F]{4}|x[0-9a-fA-F]{1,2}|[0-7]{1,3}|(?:(?:[CM]-|c)\\?)+.|.)|[^\s\\])", re.S)
_PERCENT_RE = re.compile(r"%([qQwWiIrsx]?)([^0-9A-Za-z\x80-\U0010ffff])")
_FLAGS_RE = re.compile(r"[imxounse]*")
_BELOW_RE = re.compile(r"\\(?:\r?\n|.)|#\{|\n", re.S)
_NEXT_RE = re.compile("\n")
_LINE_RE = re.compile(r"^([ \t]*)([^\n]*?)\r?$", re.M)
_BLANK_RE = re.compile(r"[ \t]*")
_BLANKS_RE = re.compile(r"( |\\(?:s|x20|0?40|u0020|u\{0*20\}))|\t|\\(?:t|x0?9(?![0-9a-fA-F])|0?11|u0009|u\{0*9\})")
_NOTE_RE = re.compile(r"\n=end(?![^\s])[^\n]*")
_PAIRS = {"(": ")", "[": "]", "{": "}", "<": ">"}
_SETS = frozenset(("=", "+=", "||=", "&&=", "<<=", "-=", "*=", "/=", "%=", "^=", "|=", "&=", ">>=", "**="))
_MOST_OPEN = 40                     # literals that nothing closes: a Ruby file that runs has none
_MOST_HOLES = 60                    # "#{"#{ ... }"}"
_MOST_SCOPES = 200


_IN_CHAIN = frozenset((",", "*", "(", ")", "[", "]", ".", "&.", "::"))
_BEFORE_NAMES = frozenset((",", "(", "|", "*", "**", "&", ";", "->", "for"))         # behind these stands the name of a parameter; not behind a = or a:


class _Opened:
    """A bracket, or a word that an `end` belongs to"""
    __slots__ = ("kind", "names", "hard", "waits", "asked", "taking", "chain")

    def __init__(self, kind: str, names: Optional[Set[str]] = None, hard: bool = False, waits: bool = False) -> None:
        self.kind, self.names, self.hard, self.waits = kind, names, hard, waits         # hard: no name of the outside is known in it
        self.asked, self.taking = 0, ""                             # how many a ? b : c around it wait for their colon; what the names around it are
        self.chain: Optional[List[str]] = []                        # the names before it that a = may follow: a, (b, c) =


def _behind(rows: List[List[int]], which: int, at: int) -> int:
    """How many of them have `at` or less there (they are in that order)"""
    low, high = 0, len(rows)
    while low < high:
        middle = (low + high) // 2
        if rows[middle][which] > at:
            high = middle
        else:
            low = middle + 1
    return low


def _margin(text: str, lines: List[Tuple[int, bool]], adds: bool, old: bool) -> List[Tuple[int, int]]:
    """What <<~A takes away at the beginning of each of its lines (and does the line in front go on in this one?). Ruby up to 3.3, `old`,
    adds what a line of blanks holds to the next one, unless the text is <<~'A'; what came after it does neither that, nor does it
    take anything away from a line that goes on"""
    rows, least, wide = [], None, 0
    for at, goes_on in lines:
        end = _BLANK_RE.match(text, at).end()                       # type: ignore[union-attr]
        for c in text[at:end]:
            wide = wide + 1 if c == " " else (wide // 8 + 1) * 8
        if text[end:end + 1] not in ("\n", "\r", ""):
            least = wide if least is None else min(least, wide)
            wide = 0
        elif not (old and adds):
            wide = 0
        if old or not goes_on:
            rows.append((at, end))
    if least is None:
        least = 1 << 30 if old else 0
    out = []
    for at, end in rows:
        a, wide = at, 0
        while True:
            m = _BLANKS_RE.match(text, a, end if a < end or not (old and adds) else len(text))       # (it takes away "\\s" too)
            if m is None:
                break
            wide = wide + 1 if m.group(1) else (wide // 8 + 1) * 8
            if wide > least:
                break
            a = m.end()
        if a > at:
            out.append((at, a))
    return out


class RubyLexer:
    def __init__(self, text: str) -> None:
        self.text = text
        self.opened: List[_Opened] = []
        self.top: Set[str] = set()
        self.here: List[Tuple[Optional[Tok], str, str, str, List[int]]] = []   # begun, and what they say stands below
        self.lost = False                                           # is there more in it than can be followed?
        self.held: List[List[int]] = []                             # each: where it was begun, the end of the code in a literal that began it, from, to
        self.texts: List[List[int]] = []                            # the same ones, in the order in which they stand there
        self.put_together: List[Tuple[Tok, str, int, int, str, List[Tuple[int, int]]]] = []
        self.ends: Optional[Dict[Tuple[str, str], List[int]]] = None
        self.holes = 0
        self.unclosed = 0
        self.closers: Dict[str, "re.Pattern[str]"] = {}
        self.said: List[Tuple[int, int]] = []                       # where a text says something: from and to
        self.notes: List[Tuple[int, int]] = []                      # and where a remark stands

    def tokens(self) -> List[Tok]:
        out: List[Tok] = []
        self.run(0, out, False)
        for tok, *rest in self.put_together:
            tok.text, tok.places = self.written(*rest)
        return out

    # -- the names ---------------------------------------------------------------------------------------------------------

    def known(self, name: str) -> bool:
        """Is this a variable here? Then  name /2  divides."""
        for one in self.opened[:-_MOST_SCOPES:-1]:
            if one.names is not None:
                if name in one.names:
                    return True
                if one.hard:
                    return name[0] == "_" and name[1:].isdigit()
        return name in self.top or name[0] == "_" and name[1:].isdigit()

    def scope(self) -> Set[str]:
        for one in self.opened[:-_MOST_SCOPES:-1]:
            if one.names is not None:
                return one.names
        return self.top

    def shut(self, kind: str, base: int) -> Optional[_Opened]:
        """What this bracket, or this `end`, belongs to"""
        for i in range(len(self.opened) - 1, max(base, len(self.opened) - _MOST_SCOPES) - 1, -1):
            if self.opened[i].kind == kind:
                found = self.opened[i]
                del self.opened[i:]
                return found
        return None

    # -- literals ------------------------------------------------------------------------------------------------------------

    def behind(self, at: int, opens: str, closes: str, holes: bool) -> int:
        """What stands behind the sign that closes this literal, or -1"""
        if self.unclosed >= _MOST_OPEN:
            self.lost = True
            return -1
        find = self.closers.get(opens + closes)
        if find is None:
            find = self.closers[opens + closes] = re.compile(r"\\.|#\{|\n|[" + re.escape(opens + closes) + "]", re.S)
        text, depth, begin, first = self.text, 1, at, at
        marks, parts = self.marks(), []
        while True:
            m = find.search(text, at)
            if m is None:
                self.unclosed += 1
                self.forget(marks)
                return -1
            sign, at = m.group(), m.end()
            if sign == closes:
                depth -= 1
                if not depth:
                    parts.append((begin, m.start()))
                    if closes != "/" or "\n" in text[first:at]:     # (a regular expression on one line is shown as it is)
                        self.said += parts
                    return at
            elif sign == opens:
                depth += 1
            elif sign[-1] == "\n":
                if self.here:                                       # a(<<A, "b   and the text of A stands before the next line of "b
                    parts.append((begin, at))
                    begin = at = self.below(at) + 1
            elif sign == "#{":
                if not holes:
                    at -= 1
                    continue
                parts.append((begin, at))
                at = self.hole(at)
                if at < 0:
                    self.forget(marks)
                    return -1
                begin = at - 1

    def marks(self) -> Any:
        return len(self.said), len(self.notes), len(self.texts), list(self.here), len(self.held)

    def forget(self, marks: Any) -> None:
        del self.said[marks[0]:], self.notes[marks[1]:], self.texts[marks[2]:], self.held[marks[4]:]
        self.here = marks[3]

    def hole(self, at: int) -> int:
        """Behind the bracket that closes #{"""
        if self.holes >= _MOST_HOLES:
            self.lost = True
            depth = 1
            for m in re.compile(r"[{}]").finditer(self.text, at):
                depth += 1 if m.group() == "{" else -1
                if not depth:
                    return m.end()
            self.unclosed += 1
            return -1
        self.holes += 1
        had = len(self.held)
        end = self.run(at, None, True)
        self.holes -= 1
        for one in self.held[had:]:
            if one[1] < 0:
                one[1] = end - 1
        return end

    def below(self, at: int) -> int:
        """The here-documents that were begun on the line above: what each says. Then the end of the last line of them"""
        begun, self.here = self.here, []
        for tok, indented, name, quote, held in begun:
            behind = self.one_below(at, tok, indented, name, quote, held)
            if behind >= 0:
                held[3], at = behind, behind
        return max(0, at - 1)

    def one_below(self, at: int, tok: Optional[Tok], indented: str, name: str, quote: str, held: List[int]) -> int:
        """Behind the last line of the here-document that begins at `at`, or -1"""
        text, first, begin, fresh, marks = self.text, at, at, True, self.marks()
        ends, lines, parts = self.lines(indented, name), [(at, False)], []
        held[2] = at
        self.texts.append(held)
        find = _NEXT_RE if quote == "'" else _BELOW_RE
        while True:
            if fresh:
                i = bisect.bisect_left(ends, at)
                if ends[i:i + 1] == [at]:
                    lines.pop()
                    break
            m = find.search(text, at)
            if m is None:
                self.unclosed += 1
                self.forget(marks)
                return -1
            at, fresh = m.end(), m.group() == "\n"
            if m.group() == "#{":                                   # the code in it
                behind = self.hole(at)
                if behind >= 0:
                    parts.append((begin, at))
                    begin, at = behind - 1, behind
            elif self.here and m.group()[-1] == "\n":               # (and that begins one of its own)
                parts.append((begin, at))
                begin = at = self.below(at) + 1
            if m.group()[-1] == "\n":
                lines.append((at, not fresh))
        self.said += parts + [(begin, at)]
        if tok is not None:
            drops = _margin(text, lines, quote != "'", True) if indented == "~" else []
            self.put_together.append((tok, "<<" + quote + "<", first, at, "", drops))
            newer = _margin(text, lines, quote != "'", False) if indented == "~" else []
            if newer != drops:
                tok.other = Tok(tok.start, tok.end, "", tok.nl, tok.sp)
                self.put_together.append((tok.other, "<<" + quote + "<", first, at, "", newer))
        end = text.find("\n", at)
        return (end if end >= 0 else len(text)) + 1

    def lines(self, indented: str, name: str) -> List[int]:
        """Where a line begins that says this, and nothing else"""
        if self.ends is None:
            self.ends = {}
            for m in _LINE_RE.finditer(self.text):
                self.ends.setdefault(("", m.group(1) + m.group(2)), []).append(m.start())
                self.ends.setdefault(("-", m.group(2)), []).append(m.start())
        return self.ends.get(("-" if indented else "", name), [])

    def literal(self, tok: Tok, before: str, start: int, end: int, behind: str) -> None:
        """`before`, what is written from `start` to `end`, and `behind`: that is what this token says"""
        if self.held and self.held[-1][0] >= start or self.texts and self.texts[-1][2] > start:
            self.put_together.append((tok, before, start, end, behind, []))
        else:
            tok.text, tok.places = before + self.text[start:end] + behind, Places([(len(before), start)])

    def written(self, before: str, start: int, end: int, behind: str, drops: List[Tuple[int, int]]) -> Tuple[str, Places]:
        """The same, without the here-documents that stand in the middle of it: what they say goes to the code that began them,
        "#{<<A} b" and the text below it is "#{<<A and the text }b" """
        moves: Dict[int, List[Tuple[int, int]]] = {}
        for _, closes, first, last in self.held[_behind(self.held, 0, start - 1):_behind(self.held, 0, end - 1)]:
            if 0 <= closes <= first < last:
                moves.setdefault(closes, []).append((first, last))
        cuts = [(first, last) for begun, closes, first, last in self.texts[_behind(self.texts, 2, start):_behind(self.texts, 2, end - 1)]
                if first < last and (begun < start or 0 <= closes <= first)]
        steps = [(a, 1, b) for a, b in cuts + drops] + [(at, 0, 0) for at in moves if start <= at < end]
        out, size, rows, at = [before], len(before), [(len(before), start)], start

        def add(a: int, b: int) -> None:
            nonlocal size
            if b > a:
                rows.append((size, a))
                out.append(self.text[a:b])
                size += b - a
        for a, what, b in sorted(steps):
            if a < at:
                continue
            add(at, a)
            at = a
            if what:
                at = b
                continue
            out.append("\n")
            rows.append((size, max(0, moves[a][0][0] - 1)))
            size += 1
            for first, last in moves[a]:
                add(first, last)
                if last > len(self.text):
                    out.append("\n")
                    size += 1
        add(at, end)
        return "".join(out) + behind, Places(rows)

    # -- the file ------------------------------------------------------------------------------------------------------------

    def run(self, at: int, out: Optional[List[Tok]], hole: bool) -> int:
        """The tokens from here on; in a #{...} up to the bracket that closes it, and what stands behind that, or -1."""
        text, size, base = self.text, len(self.text), len(self.opened)
        state, nl, sp, last = _VALUE, True, True, ""
        plain = False                                               # the last token is a name that could be a variable
        asked = 0                                                   # a ? b : c  that still waits for its colon
        taking = ""                                                 # the names here are variables: | -> def for line
        define = ""                                                 # what of a def was read: def name after ( params ) closed
        depth = 0                                                   # of the bracket around what a def takes
        renames, undoes = 0, False                                  # the names that alias a b, and undef a, b, still wait for
        begun = True                                                # a statement begins here:  a :b  and no label
        chain: Optional[List[str]] = []                             # a, b = ...    (None: here no = gives a value to more than one name)
        given: Set[str] = set()                                     # what -> (a, b) takes
        table = False                                               # is the { that was read last that of a table?
        arrows: List[Tuple[int, str, Set[str]]] = []                # each -> that waits for its body: how deep it stands, and what was so before it
        line_begins = at == 0 and not hole
        dull = 0                                                    # before this place no number begins: see below
        while at < size:
            c = text[at]
            whole: Optional[Tuple[str, int, int, str]] = None       # a literal: what is put in front, from, to, what is put behind
            if line_begins:
                line_begins = False
                if c == "=" and text.startswith("=begin", at) and text[at + 6:at + 7].strip() == "":
                    m = _NOTE_RE.search(text, at)
                    self.notes.append((at, m.end() if m else size))
                    at = self.notes[-1][1]
                    continue
                if c == "_" and not hole and re.compile(r"__END__\r?(?:\n|\Z)").match(text, at):
                    self.notes.append((at, size))
                    break
            if c == "\n":
                at += 1
                if self.here:
                    at = self.below(at)
                    if at < size and text[at] == "\n":
                        at += 1
                nl = sp = line_begins = True
                if state != _CALLED:
                    if last != ",":
                        chain = []
                        if state != _VALUE and self.opened and self.opened[-1].waits:
                            self.opened[-1].waits = False           # while a (and no do)
                        if define in ("after", "params", "closed"):
                            define = ""
                        if taking in ("line", "params", "rescue"):
                            taking = ""
                    if state != _VALUE:
                        asked, begun = 0, True
                    state, renames = _VALUE, 0
                continue
            if c in " \t\r\f\v\0\\":
                m = _GAP_RE.match(text, at)
                if m:
                    first = text.find("\n", at, m.end()) + 1 if self.here else 0
                    at, sp = self.below(first) + 1 if first else m.end(), True
                    line_begins = text[at - 1:at] in ("\n", "")
                    continue
            if c == "#":
                end = text.find("\n", at)
                self.notes.append((at, end if end >= 0 else size))
                at = self.notes[-1][1]
                continue
            start, word, then = at, "", _DONE
            if state == _NAME and plain and c in "/%?<:`" and self.known(last):
                state = _DONE
            begins = state in (_VALUE, _MIDDLE)
            tight = text[at + 1:at + 2]
            spare = state == _NAME and sp and bool(tight) and not tight.isspace()          # puts /a/   but not   a / b
            was_plain, plain = plain, False
            fresh = False
            # a word
            if c.isalpha() or c == "_" or c >= "\x80":
                m = _WORD_RE.match(text, at)
                if m is None:                                       # (no letter for Python, and one for Ruby)
                    at += 1
                    continue
                word, at = m.group(), m.end()
                if state != _CALLED and text[at:at + 1] == ":" and text[at + 1:at + 2] != ":" and (
                        last in ("(", "[", ",", "=>", "->") or last == "{" and table or taking and last in ("|", "in") or not asked and (state == _NAME or state == _DONE and was_plain)):
                    if taking:
                        (given if taking == "->" else self.scope()).add(word)
                    word, at, then = word + ":", at + 1, _VALUE
                elif state != _CALLED and word in _AFTER:
                    then = _AFTER[word]
                    fresh = then == _VALUE and word != "in"
                    if word in ("if", "unless", "while", "until") and state == _VALUE or word in ("begin", "case", "for"):
                        self.opened.append(_Opened("end", waits=word in ("while", "until", "for")))
                        self.opened[-1].asked, self.opened[-1].taking, asked, taking = asked, taking, 0, "for" if word == "for" else ""
                    elif word in ("class", "module", "def"):
                        self.opened.append(_Opened("end", set(), True))
                        self.opened[-1].asked, self.opened[-1].taking, asked, taking = asked, taking, 0, ""
                        if word == "def":
                            define = "def"
                    elif word == "do":
                        body = arrows and arrows[-1][0] == len(self.opened)                  # -> a do
                        if self.opened and self.opened[-1].waits and not body:
                            self.opened[-1].waits = False
                        else:
                            self.opened.append(_Opened("end", given if body else set()))
                            if body:
                                _, taking, given = arrows.pop()
                            self.opened[-1].asked, self.opened[-1].taking, asked = asked, taking, 0
                        taking = ""
                    elif word == "end":
                        shut = self.shut("end", base)
                        asked, taking, chain = (shut.asked, shut.taking, shut.chain) if shut is not None else (asked, taking, chain)
                    elif word == "in":
                        taking = "" if taking == "for" else "line"
                    elif word in ("if", "unless") and taking == "line":     # in [a, b] if c
                        taking = ""
                    elif word == "rescue":
                        taking = "rescue"
                    elif word == "then":
                        taking = ""
                    elif word in ("alias", "undef"):
                        renames, undoes = 3 if word == "alias" else 2, word == "undef"
                    if word not in ("self", "nil", "true", "false"):
                        chain = []
                else:
                    then = _NAME
                    if state != _CALLED:
                        plain = word[-1] not in "?!"
                        if taking == "line" or taking and last in (("=>",) if taking == "rescue" else _BEFORE_NAMES):
                            (given if taking == "->" else self.scope()).add(word)
                        if chain is not None:
                            if was_plain or len(chain) > 64:        # puts a, b = 1, 2
                                chain = None
                            else:
                                chain.append(word)
            elif c.isdigit():
                m = _NUMBER_RE.match(text, at) if at >= dull else None
                if m is None and at >= dull:                        # (123abc is no number. Nor is 23abc: the row and what follows it are the same for each figure
                    figures = _FIGURES_RE.match(text, at)           # but the last, where 0x1 can begin. Asked at each, a long row took four times as long for twice the figures)
                    dull = (figures.end() if figures else at) - 1
                word, at = (m.group(1), m.end()) if m else (c, at + 1)
            # what is written between two signs
            elif c in "'\"" or c == "`" and state != _CALLED:
                end = self.behind(at + 1, "", c, c != "'")
                word, whole, at = (text[at:end], ("", at, end, ""), end) if end > 0 else (c, None, at + 1)
            elif c == "/" and (begins or spare and tight != "="):
                end = self.behind(at + 1, "", "/", True)
                if end > 0:
                    m = _FLAGS_RE.match(text, end)
                    whole = ("/" if end - 1 > at + 1 else "/(?:)", at + 1, end - 1, "/" + (m.group() if m else ""))
                    word, at = "//", m.end() if m else end
            elif c == "%" and (begins or spare and tight != "=" or renames and tight == "s") and (m := _PERCENT_RE.match(text, at)):
                closes = _PAIRS.get(m.group(2), m.group(2))
                end = self.behind(m.end(), m.group(2) if closes != m.group(2) else "", closes, m.group(1) not in tuple("qwis"))
                if end > 0:
                    how, at, word = m.group(1), end, "%()"
                    if how == "r":
                        f = _FLAGS_RE.match(text, end)
                        at = f.end() if f else end
                        whole = ("/" if end - 1 > m.end() else "/(?:)", m.end(), end - 1, "/" + text[end:at])
                    else:
                        whole = ("`" if how == "x" else "%" + (how or "Q") + m.group(2), m.end(), end - 1, "`" if how == "x" else closes)
            elif c == "<" and (begins or spare) and last != "class" and text.startswith("<<", at) and (m := _HERE_RE.match(text, at)):
                name, line = m.group(3) or m.group(4) or "", text.find("\n", m.end()) + 1
                if line and self.unclosed < _MOST_OPEN:
                    ends = self.lines(m.group(1), name)
                    if ends and ends[-1] >= line:
                        word, at = "<<", m.end()
                        tok = Tok(start, at, "<<", nl, sp)
                        held = [start, -1, -1, -1]
                        self.here.append((tok if out is not None else None, m.group(1), name, m.group(2) or "", held))
                        if out is not None:
                            out.append(tok)
                        else:
                            self.held.append(held)
                        nl = sp = False
                        last, state, begun = word, _DONE, False
                        continue
                    self.unclosed += 1
            elif c == "?" and state != _DONE and state != _CALLED and (m := _LETTER_RE.match(text, at)) and not (
                    m.group(1)[0] != "\\" and (m.group(1).isalnum() or m.group(1) == "_") and re.compile(r"\w").match(text, m.end())):
                said, at = m.group(1), m.end()
                word = '"%s"' % said if said[0] == "\\" or said == "'" else "'%s'" % said
            elif c == ":" and tight != ":" and (state != _DONE and not (asked and state == _NAME) or renames):
                if tight in ("'", '"') and tight:
                    end = self.behind(at + 2, "", tight, tight == '"')
                    if end > 0:
                        word, whole, at = ":''", ("", at, end, ""), end
                elif m := _SYMBOL_RE.match(text, at):
                    word, at = m.group(), m.end()
            elif c == ":" and (begins or spare) and (m := _ROOT_RE.match(text, at)):
                word, at, then = m.group(), m.end(), _NAME
            elif c == "&" and (begins or spare) and (m := _BLOCK_RE.match(text, at)):
                word, at = m.group(), m.end()
            elif c == "$" and (m := _GLOBAL_RE.match(text, at)) or c == "@" and (m := _FIELD_RE.match(text, at)):
                word, at = m.group(), m.end()
            elif state == _CALLED and c != "(" and (m := _OWN_RE.match(text, at)):
                word, at, then = m.group(), m.end(), _NAME          # def []=(a, b), and a.+ /b/
            # a sign
            if not word:
                m = _SIGN_RE.match(text, at)
                word = m.group() if m else c
                at += len(word)
                then = _NAME if state == _CALLED else _VALUE
                if word in ("(", "["):
                    self.opened.append(_Opened(word))
                    self.opened[-1].asked, self.opened[-1].taking, asked = asked, taking, 0      # (a ? [b :c] : d: the first colon belongs to the c)
                    if taking != "line" and not (word == "(" and last in (",", "(", "|", "->", "for")):
                        taking = ""                                 # def a(b = (c :d))
                    if chain and was_plain and chain[-1] == last:
                        chain.pop()                                 # a[0], b = ...: only the b gets a value
                    self.opened[-1].chain = chain
                    if word == "[" or not begins:
                        chain = None
                    elif chain is None or chain and last not in (",", "("):
                        chain = []
                    then = _VALUE
                elif word == "{":
                    body = arrows and arrows[-1][0] == len(self.opened)
                    self.opened.append(_Opened("{", given if body else set()))
                    if body:
                        _, taking, given = arrows.pop()
                    self.opened[-1].asked, self.opened[-1].taking, self.opened[-1].chain, asked, then = asked, taking, chain, 0, _VALUE
                    taking = taking if taking == "line" and state == _VALUE else ""          # in {a: b}
                    table = begins and not body                     # {a: b}, and no block
                    chain = None if table else []
                elif word == "}":
                    shut = self.shut("{", base)
                    if shut is None and hole:
                        del self.opened[base:]
                        return at
                    asked, taking, chain = (shut.asked, shut.taking, shut.chain) if shut is not None else (asked, taking, chain)
                    then = _DONE
                elif word in (")", "]"):
                    shut = self.shut("(" if word == ")" else "[", base)
                    asked, taking, chain = (shut.asked, shut.taking, shut.chain) if shut is not None else (asked, taking, chain)
                    then = _DONE
                    if define == "(" and len(self.opened) <= depth:
                        define, taking, then = ")", "", _VALUE               # def a(b) /c/ end
                elif word in (".", "&.", "::"):
                    then = _CALLED
                    if chain and was_plain and chain[-1] == last:
                        chain.pop()
                elif word == "->":
                    arrows.append((len(self.opened), taking, given))
                    taking, given = "->", set()
                elif word == "|":
                    if taking == "|":
                        taking, chain = "", []
                    elif last in ("{", "do"):
                        taking = "|"
                elif word == ";":
                    chain, fresh = [], True
                    taking = "" if taking in ("line", "params", "rescue") else taking
                    define = "" if define in ("after", "params", "closed") else define
                elif word == "?":
                    asked += 1
                elif word == ":":
                    asked = max(0, asked - 1)
                elif word in _SETS and state != _CALLED:
                    if was_plain:
                        self.scope().add(last)
                    if chain and out is not None and "," in (tok.text for tok in out[-3 * len(chain) - 4:]):
                        self.scope().update(chain)
                    chain = None
            if chain and word not in _IN_CHAIN and not (word[0].isalpha() or word[0] in "_@$" or word[0] >= "\x80") or word[-1] == ":" and word != "::":
                chain = None                                        # a :b, c = 1: that is a call
            # what a def takes
            if define:
                if define in ("def", ")"):
                    define = "name" if define == "def" else "closed"
                elif define == "name":
                    define = "after"
                elif define == "after":
                    if word == ".":
                        define = "name"
                    elif word == "(":
                        define, taking, depth = "(", "def", len(self.opened) - 1
                    elif word == "=" and not (text[at:at + 1] == "(" and not sp):               # def a = 1
                        self.shut("end", base)
                        define = ""
                    elif word not in ("]", "="):
                        define, taking = "params", "params"
                        if plain:
                            self.scope().add(word)
                elif define == "closed":
                    if word == "=":
                        self.shut("end", base)
                    define = ""
            if out is not None:
                out.append(Tok(start, at, word, nl, sp))
                if whole is not None:
                    self.literal(out[-1], *whole)
            nl = sp = False
            if renames or undoes:
                renames = renames - 1 if word != "," else 1 if undoes else 0
                undoes = undoes and (renames > 0 or word != ";" and text[at:at + 40].lstrip(" \t")[:1] == ",")
                then = _CALLED if renames else then
            last, state, begun = word, then, fresh
        if hole:
            del self.opened[base:]
            self.unclosed += 1
            return -1
        return size


def views(text: str) -> Tuple[List[Tuple[int, int]], List[Tuple[int, int]]]:
    """Where the text is code, and where it is code or a text that is written in it: from and to, in their order"""
    lexer = RubyLexer(text)
    lexer.run(0, None, False)

    def without(spans: List[Tuple[int, int]]) -> List[Tuple[int, int]]:
        out, at = [], 0
        for a, b in sorted(spans):
            if a > at:
                out.append((at, a))
            at = max(at, b)
        return out + [(at, len(text))]
    return without(lexer.notes + lexer.said), without(lexer.notes)


_ESCAPES = {"n": "\n", "t": "\t", "r": "\r", "e": "\x1b", "a": "\a", "b": "\b", "f": "\f", "v": "\v", "s": " "}
_ESCAPE_RE = re.compile(r"((?:\\(?:x[0-9a-fA-F]{1,2}|[0-7]{1,3}))+)|\\(?:u\{([0-9a-fA-F\s]*)\}|u([0-9a-fA-F]{4})|((?:(?:c|C-|M-)\\?)+)(x[0-9a-fA-F]{1,2}|[0-7]{1,3}|.)|(\r?\n)|(.))", re.S)
_BYTE_RE = re.compile(r"x([0-9a-fA-F]+)|([0-7]+)")


def unescaped(text: str, words: bool = False) -> str:
    """What "a\\tb" says. `words`: in %W[ ], where a new line behind a backslash is one"""
    def one(m: "re.Match[str]") -> str:
        numbers, many, four, held, letter, line, sign = m.groups()
        if numbers:
            said = bytes(int(a, 16) if a else int(b, 8) & 255 for a, b in _BYTE_RE.findall(numbers))
            return said.decode("utf-8", "surrogateescape")          # (a byte that writes no letter is a sign of its own)
        if many is not None or four:
            return "".join(chr(min(int(part, 16), 0x10ffff)) for part in (many or four or "").split())
        if held:                                                    # \C-a, \M-a, \ca
            number = _BYTE_RE.fullmatch(letter)
            code = (int(number.group(1), 16) if number.group(1) else int(number.group(2), 8)) if number and (len(letter) > 1 or held[-1] == "\\") else \
                ord(_ESCAPES.get(letter, letter) if held[-1] == "\\" else letter)
            if "c" in held or "C" in held:
                code = 127 if code == 63 else code & 0x9f
            return chr(0xdc80 | code & 0x7f if "M" in held else code)
        if line:
            return line if words else ""
        return _ESCAPES.get(sign, sign)
    return _ESCAPE_RE.sub(one, text) if "\\" in text else text


def as_written(text: str, opens: str, closes: str, words: bool = False) -> str:
    """What 'a\\'b' says, where a backslash means itself unless it stands before a sign that needs it"""
    signs = opens + closes + "\\" + (" \t\n\r\f\v" if words else "")
    return re.sub(r"\\(.)", lambda m: m.group(1) if m.group(1) in signs else m.group(), text, flags=re.S) if "\\" in text else text
