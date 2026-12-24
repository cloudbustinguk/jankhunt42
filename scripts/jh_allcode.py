"""All the code of a file, wherever it is written.

The code view of jh_core reads line by line: what stands between two quotes is blank, and a string ends with its line but
for a few kinds. A call can be written where that view shows none: in the braces of a string that takes in code
(f"{eval(x)}", `${exec(x)}`), and behind the end of a string that began on an earlier line. This reader follows every
string to its own end, and the code inside it to its own. Every rule reads a file once as the line-by-line views show it,
and once more with the two joined (with_all_code), which only adds: a file this reader misjudges loses nothing.

A program can also stand in a file whose name does not say so (a script that begins "#!/usr/bin/env python3", a
Jenkinsfile): it is read as what it is (written_in). Code in a language no rule reads is named in the report (unread_code)."""
from __future__ import annotations

import re
from dataclasses import replace
from typing import Any, Dict, List, NamedTuple, Optional, Tuple

from jh_core import SourceFile, _regex_closers, _regex_literal_end, detect_kinds, line_ends, sanitize

_JS = ("js", "ts", "vue", "svelte")
_SLASHES = frozenset(_JS + ("csharp", "java", "kotlin", "groovy", "scala", "dart", "swift", "go", "rust", "c", "cpp", "php"))
_NESTING = frozenset(("rust", "swift", "kotlin", "scala", "dart"))      # /* a /* b */ still a comment */
_HASHES = frozenset(("python", "ruby", "shell", "php", "powershell"))
LANGUAGES = _SLASHES | _HASHES | {"lua"}
_LETTER = frozenset(("csharp", "java", "kotlin", "scala", "go", "rust", "c", "cpp"))      # '"' is one character there
_LETTER_RE = re.compile(r"'(?:[^'\\\n]|\\[^\n][^'\n]{0,9})'")
_TRIPLES = {"python": "'\"", "groovy": "'\"", "dart": "'\"", "java": '"', "kotlin": '"', "scala": '"', "swift": '"', "csharp": '"'}
_CPP_RAW_RE = re.compile(r'"([^\s()\\"]{0,16})\(')
_PHP_OPEN_RE = re.compile(r"<\?(?:php\b|=)?", re.I)
_PHP_DOC_RE = re.compile(r"<<<[ \t]{0,9}([\"']?)([A-Za-z_]\w{0,200})\1[ \t]{0,9}\r?\n")
_SHELL_DOC_RE = re.compile(r"<<(?!<)(-?)[ \t]{0,9}(?:([\"'])([^\n\"']{1,200})\2|\\?([A-Za-z_][\w.-]{0,200}))")
_RUBY_DOC_RE = re.compile(r"<<([~-]?)(?:([\"'`])([^\n\"'`]{1,200})\2|([A-Z_][A-Za-z0-9_]{0,200}))")
_RUBY_PERCENT_RE = re.compile(r"%([qQwWiIxr]?)([(\[{<|!/])")
_NAMED_RE = re.compile(r"\\N\{[^{}\n]{1,200}\}")
_PAIRS = {"(": ")", "[": "]", "{": "}", "<": ">"}
_COMMENT_MARK_RE = re.compile(r"/\*|\*/")
_JSX_RE = re.compile("</|/>")
# where this reader cannot tell what a slash does: read as dividing, but not after a name, a number, a "]" or a string; read
# as beginning an expression, but after a word (a keyword, or a property of that name), a `!` that follows one, or a new line
_UNSURE_DIVIDES_RE = re.compile(r"[^\w$\]\"'`\s]\s*\Z")
_UNSURE_BEGINS_RE = re.compile(r"(?:^|\n|[\w$]|[\w$)\]]!)\s*\Z")
_MARK_RE = re.compile("[\"'`]|/[/*]")
_BLOCK_RE = re.compile(r"<(script|style)\b[^<>]{0,1000}>", re.I)
_BLOCK_END_RE = {"script": re.compile("</script", re.I), "style": re.compile("</style", re.I)}
_BOUND_RE = re.compile(r"(?<=[\s\"'])(?:@|:|#|v-)[^\s\"'<>=]{0,200}[ \t]{0,9}=[ \t]{0,9}([\"'])")       # an attribute of a Vue tag that holds code
_LUA_LONG_RE = re.compile(r"\[(={0,200})\[")
_POWERSHELL_DOC_RE = re.compile(r"[\"'][ \t]{0,200}\r?(?=\n)")
_JAVA_ESCAPE_RE = re.compile(r"\\u+([0-9a-fA-F]{4})")
_RUBY_LETTER_BEFORE = "=([{,|&;<>!~+-*/%:\n"
# where a comment that runs to the end of its line ends (a string does not end there: it is an error, or it is allowed)
_EOL = {"csharp": re.compile("[\n\r\u0085\u2028\u2029]"), **{lang: re.compile("[\n\r\u2028\u2029]") for lang in _JS}}
_EOL_RE = re.compile("[\n\r]")


class _Text(NamedTuple):
    """A string being read."""
    end: str                                # what closes it
    holes: Tuple[Tuple[str, str], ...]      # what opens a piece of code in it, and what closes that
    escapes: bool                           # does a backslash (PowerShell: a backtick) take the next character's meaning away
    over: bool                              # does it run over lines
    doubled: bool = False                   # is its end, written twice, a character of it
    line: bool = False                      # does its end stand on a line of its own (a here-document)
    nests: str = ""                         # the bracket that opened it, when brackets inside it are paired


class _Code:
    """Code being read: a piece in a string (`closer` ends it) or, at the bottom, the file."""
    __slots__ = ("closer", "depth", "form")

    def __init__(self, closer: str, form: str = "") -> None:
        self.closer, self.depth, self.form = closer, 0, form        # (form: how the value is written may follow a ":")


def _before(text: str, i: int, marks: str = "") -> str:
    """The word that stands right before text[i] (64 characters at most), or the run of `marks`."""
    j = i
    while j and i - j < 64 and (text[j - 1] in marks if marks else text[j - 1].isalnum() or text[j - 1] == "_"):
        j -= 1
    return text[j:i]


def _opened(text: str, i: int, lang: str) -> Optional[Tuple[_Text, int]]:
    """The string that the quote at text[i] opens and where its content starts; None when the quote opens none."""
    c = text[i]
    if lang == "ruby" and text[i - 1:i] == "?":
        before = text[max(0, i - 20):i - 1].rstrip(" \t")
        if not before or before[-1] in _RUBY_LETTER_BEFORE:
            return None                                         # ?' is that character
    if c == "'" and lang in _LETTER:
        m = _LETTER_RE.match(text, i)
        return (_Text("'", (), True, False), i + 1) if m else None      # else a lifetime ('a), a symbol, 1'000'000
    before = _before(text, i)
    triple = c * 3 if c in _TRIPLES.get(lang, "") and text.startswith(c * 3, i) else ""
    end = triple or c
    at = i + len(end)
    if lang == "python":
        kind = before.lower() if len(before) <= 2 and set(before.lower()) <= set("rbuft") else ""
        return _Text(end, (("{", "}"),) if "f" in kind or "t" in kind else (), True, bool(triple)), at
    if lang in _JS:
        return _Text(c, (("${", "}"),) if c == "`" else (), True, c == "`"), at
    if lang == "csharp":
        marks = _before(text, i, "$@")
        if triple and "@" not in marks:                         # (@"""a"" b": a quote is the first character of that one)
            k = 3
            while text.startswith('"', i + k):
                k += 1
            many = marks.count("$")
            return _Text('"' * k, (("{" * many, "}" * many),) if many else (), False, True), i + k
        holes = (("{", "}"),) if "$" in marks else ()
        return _Text(c, holes, "@" not in marks, "@" in marks, "@" in marks), i + 1
    if lang == "swift":
        k = len(_before(text, i, "#"))
        return _Text(end + "#" * k, (("\\" + "#" * k + "(", ")"),), k == 0, bool(triple)), at
    if lang == "rust":
        k = len(_before(text, i, "#"))
        raw = _before(text, i - k) in ("r", "br", "cr")
        return _Text('"' + "#" * k, (), False, True) if raw else _Text('"', (), True, True), at
    if lang == "cpp" and before.endswith("R") and before in ("R", "LR", "uR", "UR", "u8R"):
        m = _CPP_RAW_RE.match(text, i)
        if m:
            return _Text(")" + m.group(1) + '"', (), False, True), m.end()
    if lang == "go" and c == "`":
        return _Text("`", (), False, True), at
    if lang == "shell":
        if c == "'":
            return _Text("'", (), i > 0 and text[i - 1] == "$", True), at
        return _Text(c, (("$(", ")"), ("`", "`")), True, True), at
    if lang == "php":
        return _Text(c, () if c == "'" else (("{$", "}"), ("${", "}")), True, True), at
    if lang == "powershell":
        holes = (("$(", ")"),) if c == '"' else ()
        m = _POWERSHELL_DOC_RE.match(text, i) if text[i - 1:i] == "@" else None
        if m:
            return _Text("\n" + c + "@", holes, c == '"', True), m.end()       # (ends on a line of its own)
        return _Text(c, holes, c == '"', True, doubled=True), at
    if lang == "ruby":
        return _Text(c, () if c == "'" else (("#{", "}"),), True, True), at
    if lang == "dart":
        return _Text(end, () if before == "r" else (("${", "}"),), before != "r", bool(triple)), at
    if lang == "kotlin":
        return _Text(end, (("${", "}"),), not triple, bool(triple)), at
    if lang == "scala":
        return _Text(end, (("${", "}"),) if before else (), not triple, bool(triple)), at
    if lang == "groovy":
        return _Text(end, (("${", "}"),) if c == '"' else (), True, bool(triple)), at
    return _Text(end, (), True, bool(triple)), at               # java, c, cpp, go


class _Ends:
    """The lines of a file on which a here-document may end: for each label the last of them, so that asking is quick."""

    def __init__(self, text: str, lang: str) -> None:
        self.text, self.lang = text, lang
        self.last: Optional[Dict[str, int]] = None

    def after(self, label: str, indented: bool, at: int) -> bool:
        if self.last is None:
            self.last = {}
            start = 0
            for line in self.text.split("\n"):
                m = _PHP_LABEL_RE.match(line) if self.lang == "php" else None
                words = (m.group(1),) if m else () if self.lang == "php" else {line.rstrip("\r"), line.strip(" \t\r")}
                for word in words:
                    self.last[word] = start
                start += len(line) + 1
        return self.last.get(label, -1) > at


_PHP_LABEL_RE = re.compile(r"[ \t]*([A-Za-z_]\w*)")


def _here_document(text: str, i: int, lang: str, ends: _Ends) -> Optional[Tuple[_Text, int]]:
    """The here-document that `<<` at text[i] announces (its body starts on the next line), and the end of the announcement;
    None when it announces none, or none that ends."""
    m = {"php": _PHP_DOC_RE, "shell": _SHELL_DOC_RE, "ruby": _RUBY_DOC_RE}[lang].match(text, i)
    if not m:
        return None
    if lang == "php":
        quoted, label, indented = m.group(1) == "'", m.group(2), True
    else:
        quoted = m.group(2) == "'" or lang == "shell" and (bool(m.group(2)) or "\\" in m.group(0))
        label, indented = m.group(3) or m.group(4), bool(m.group(1))
    if not ends.after(label, indented, m.end() - 1):
        return None
    holes = () if quoted else {"php": (("{$", "}"), ("${", "}")), "shell": (("$(", ")"), ("`", "`")), "ruby": (("#{", "}"),)}[lang]
    return _Text(label, holes, not quoted, True, line=True, nests="i" if indented else ""), m.end() - (lang == "php")


def _ends_here(text: str, i: int, doc: _Text, lang: str) -> int:
    """Where the here-document ends when the line after the newline at text[i] ends it, else 0."""
    j = i + 1
    while doc.nests and text[j:j + 1] in (" ", "\t"):
        j += 1
    if not text.startswith(doc.end, j):
        return 0
    j += len(doc.end)
    after = text[j:j + 1]
    if lang == "php":
        return 0 if after.isalnum() or after == "_" else j
    return j if after in ("", "\n") or text[j:j + 2] in ("\r\n", "\r") else 0


def all_code(text: str, lang: str) -> Optional[Tuple[str, str]]:
    """`text` with nothing but its code (strings blanked but for their quotes), and with nothing but its code and strings;
    each character in its place. None for a language this reader does not know."""
    if lang not in LANGUAGES:
        return None
    if lang in ("vue", "svelte"):
        return _component(text, lang)
    if lang == "java" and "\\u" in text:
        text = _JAVA_ESCAPE_RE.sub(_java_letter, text)
    unsure: List[int] = []
    views = _read(text, lang, None, unsure if lang in _JS else None)
    if lang in _JS and (unsure or _JSX_RE.search(text)):
        lexed = _lexed(text, lang)                              # `<p>Don't {eval(x)}</p>`: that quote opens nothing
        if lexed:
            views = _joined(lexed[0], views[0]), _joined(lexed[1], views[1])
    return views


def _java_letter(m: "re.Match[str]") -> str:
    """What a \\u escape stands for: Java reads it before anything else, so it may end a comment or a string."""
    c = chr(int(m.group(1), 16))
    return ("\r" if c == "\n" else c) + " " * (len(m.group(0)) - 1) if c in "\n\r\"'*/\\" else m.group(0)


def _lexed(text: str, lang: str) -> Optional[Tuple[str, str]]:
    """The two views from the lexer of JavaScript and TypeScript, which knows the text between two tags."""
    import jh_jsparse
    code: List[Tuple[int, int]] = []
    kept: List[Tuple[int, int]] = []
    for t in jh_jsparse.tokens(text, typescript=lang == "ts"):
        if t.kind == "invalid":
            return None
        if t.kind == "comment":
            continue
        kept.append((t.start, t.end))
        if t.kind == "string" or t.kind == "template_no_substitution":
            code += [(t.start, t.start + 1), (t.end - 1, t.end)]
        elif t.kind == "template_head":
            code.append((t.start, t.start + 1))
        elif t.kind == "template_tail":
            code.append((t.end - 1, t.end))
        elif t.kind not in ("jsx_text", "template_middle"):
            code.append((t.start, t.end))
    blank = _BLANK_RE.sub(" ", text)
    return _only(text, blank, code), _only(text, blank, kept)


def _component(text: str, lang: str) -> Tuple[str, str]:
    """A Vue or a Svelte file: its scripts are code; its markup is text, with code in braces and in bound attributes."""
    views: List[Tuple[str, str]] = []
    markup = _Text("", (("{{", "}}"),) if lang == "vue" else (("{", "}"),), False, True)
    at = 0
    while at < len(text):
        m = _BLOCK_RE.search(text, at)
        stop = m.end() if m else len(text)
        code, kept = _read(text[at:stop], lang, markup)
        if lang == "vue":
            pieces, end = [], 0
            for bound in _BOUND_RE.finditer(text, at, stop):
                a = bound.end()
                b = text.find(bound.group(1), a, stop)
                if a >= at + end and b >= 0:
                    pieces += [code[end:a - at], (all_code(text[a:b], "ts") or ("",))[0]]
                    end = b - at
            code = "".join(pieces) + code[end:]
        views.append((code, kept))
        if not m:
            break
        close = _BLOCK_END_RE[m.group(1).lower()].search(text, stop)
        at = close.start() if close else len(text)
        inner = text[stop:at]
        views.append((all_code(inner, "ts") or ("", "")) if m.group(1).lower() == "script" else (_BLANK_RE.sub(" ", inner), inner))
    return "".join([v[0] for v in views]), "".join([v[1] for v in views])


def _read(text: str, lang: str, bottom: Optional[_Text] = None, unsure: Optional[List[int]] = None) -> Tuple[str, str]:
    """The two views of all_code. `bottom`: what the text is when it does not begin as code. `unsure` takes the place of a
    slash (JavaScript) of which this reader cannot tell whether it divides."""
    n = len(text)
    code: List[Tuple[int, int]] = []                            # where the text is code, from and to
    kept: List[Tuple[int, int]] = []                            # where it is code or a string
    quotes = {"python": "'\"", "swift": '"', "rust": "'\"", "ruby": "'\"`", "php": "'\"`", "go": "'\"`"}.get(lang, "'\"`" if lang in _JS else "'\"")
    slashes, hashes, regexes = lang in _SLASHES, lang in _HASHES, lang in _JS or lang in ("ruby", "groovy")
    here = lang in ("php", "shell", "ruby")
    form = "{" if lang in ("python", "csharp") else ""          # where ":" ends the code of a piece, and a form follows
    escape = "`" if lang == "powershell" else "\\"
    seek = re.compile("[" + re.escape(quotes + "()[]{}\n" + ("/" if slashes or regexes else "") + ("#" if hashes else "") + (":!" if form else "")
                                      + {"ruby": "<%=_", "php": "<?", "shell": "<\\`", "powershell": "<`", "lua": "-"}.get(lang, "")) + "]")
    stack: List[Any] = [bottom or _Code("")]
    waiting: List[_Text] = []                                   # here-documents that start with the next line
    seeks: Dict[_Text, "re.Pattern[str]"] = {}
    ends = _Ends(text, lang)
    line_start, line, mark = -1, "", 0

    def show(a: int, b: int) -> None:
        code.append((a, b))
        kept.append((a, b))

    i = 0
    if lang in _JS and text.startswith("#!"):
        i = text.find("\n")
        i = i if i >= 0 else n
    if lang == "php":
        m = _PHP_OPEN_RE.search(text)
        i = m.end() if m else n
    while i < n:
        inside = stack[-1]
        if type(inside) is _Text:
            if inside not in seeks:
                first = {inside.end[:1] or "\n", "\n"} | {h[0][0] for h in inside.holes} | ({escape} if inside.escapes else set())
                first |= set(inside.nests) if not inside.line else set()
                seeks[inside] = re.compile("[" + re.escape("".join(sorted(first))) + "]")
            m = seeks[inside].search(text, i)
            j = m.start() if m else n
            kept.append((i, j))
            i = j
            if i >= n:
                break
            c = text[i]
            if inside.line and c == "\n":                       # does the here-document end with the next line
                j = _ends_here(text, i, inside, lang)
                if j:
                    stack.pop()
                    show(i, j)
                i = j or i + 1
                continue
            hole = next((h for h in inside.holes if text.startswith(h[0], i)), None)
            if hole and lang in ("python", "csharp") and hole[0][0] == "{":
                run = 1
                while text.startswith("{", i + run):
                    run += 1
                if len(hole[0]) == 1 and not (lang == "csharp" and not inside.escapes and not inside.doubled):
                    kept.append((i, i + run - run % 2))
                    i += run - run % 2                          # {{ is a brace
                    if run % 2 == 0:
                        continue
                else:                                           # $$"""{{x}}""": the innermost braces hold the value
                    kept.append((i, i + run - len(hole[0])))
                    i += run - len(hole[0])
            if hole:
                kept.append((i, i + len(hole[0])))
                stack.append(_Code(hole[1], form))
                i += 1 if hole[0] == "{$" else len(hole[0])
                if lang == "svelte" and text[i:i + 1] in ("#", "/", ":", "@"):
                    i += 1                                      # {#if x}, {/if}, {:else}, {@html x}
            elif c == inside.nests and not inside.line:
                stack.append(inside)                            # %w[a [b] c]
                kept.append((i, i + 1))
                i += 1
            elif not inside.line and inside.end and text.startswith(inside.end, i):
                if inside.doubled and text.startswith(inside.end, i + len(inside.end)):
                    kept.append((i, i + 2))
                    i += 2
                    continue
                stack.pop()
                j = i + len(inside.end)
                while len(inside.end) == 3 and lang in ("kotlin", "scala") and text.startswith(inside.end[0], j):
                    j += 1                                      # """a"""": the first of the four is text
                if inside.end == "}" or stack and stack[-1] is inside:
                    kept.append((i, j))
                else:
                    show(i, j)
                i = j
            elif c == escape and inside.escapes:
                m = _NAMED_RE.match(text, i) if lang == "python" and inside.holes else None
                j = m.end() if m else i + 1 if lang == "python" and text.startswith("{", i + 1) else min(n, i + 2 + text.startswith("\r\n", i + 1))
                kept.append((i, j))
                i = j
            elif c == "\n" and not inside.over:
                stack.pop()                                     # (a string nobody closed ends with its line)
            else:
                kept.append((i, i + 1))
                i += 1
            continue
        m = seek.search(text, i)
        j = m.start() if m else n
        show(i, j)
        i = j
        if i >= n:
            break
        c = text[i]
        if c == "\n":
            show(i, i + 1)
            i += 1
            while waiting:
                stack.append(waiting.pop())
                i -= 1                                          # (its first line may be its end)
                break
            continue
        if c == "`" and lang == "shell" and inside.closer != "`":
            show(i, i + 1)                                      # `...` in code: what it holds is code as well
            i += 1
            continue
        if inside.closer and inside.depth <= 0 and text.startswith(inside.closer, i):
            kept.append((i, i + len(inside.closer)))
            stack.pop()
            i += len(inside.closer)
            continue
        if c in quotes:
            opened = None if lang == "ruby" and text[i - 1:i] == "$" else _opened(text, i, lang)       # ($' is a variable)
            if opened is None:
                show(i, i + 1)
                i += 1
                continue
            show(i, opened[1])
            stack.append(opened[0])
            i = opened[1]
            continue
        if c == "#" and hashes and (i == 0 or text[i - 1] in " \t\n;&|(`){}" if lang in ("shell", "powershell") else lang != "php" or not text.startswith("#[", i)) \
                or c == "/" and slashes and text.startswith("//", i):
            m = _EOL.get(lang, _EOL_RE).search(text, i)
            j = m.start() if m else n
            if lang == "php" and "?>" in text[i:j]:
                j = text.index("?>", i)
            i = j
            continue
        if c == "/" and slashes and text.startswith("/*", i):
            if lang in _NESTING:
                deep, i = 1, i + 2
                while deep:
                    m = _COMMENT_MARK_RE.search(text, i)
                    if m is None:
                        i = n
                        break
                    deep += 1 if m.group(0) == "/*" else -1
                    i = m.end()
                continue
            j = text.find("*/", i + 2)
            i = j + 2 if j >= 0 else n
            continue
        if c == "/" and regexes:
            if not line_start <= i < line_start + len(line):
                line_start = text.rfind("\n", 0, i) + 1
                j = text.find("\n", i)
                line = text[line_start:j if j >= 0 else n]
            past = _regex_literal_end(line, i - line_start)
            if unsure is not None and not unsure and (_UNSURE_DIVIDES_RE if past is None else _UNSURE_BEGINS_RE).search(text, max(0, i - 200), i):
                # does this divide, or does an expression begin here? `if (a) /'/.test(b)`; `a! / 2`; `a.of / 2`; a slash that
                # begins its line. That takes a reading of all that stands before. It matters when there is another slash on
                # the line, and behind this one a quote or a comment (in a string's braces: the brace that ends them)
                if _regex_closers(line)[i - line_start + 1] >= 0:
                    if mark <= i:
                        m = _MARK_RE.search(text, i + 1)
                        mark = m.start() if m else n
                    if inside.closer or mark < line_start + len(line):
                        unsure.append(i)
            j = line_start + past if past else i + 1
            show(i, j)
            i = j
            continue
        if c == "?" and lang == "php" and text.startswith("?>", i) and not inside.closer:
            m = _PHP_OPEN_RE.search(text, i)
            i = m.end() if m else n
            continue
        if lang == "lua" and c in "-[":
            m = _LUA_LONG_RE.match(text, i + 2 if text.startswith("--", i) else i)
            if m and c == "[":
                show(i, m.end())
                stack.append(_Text("]" + m.group(1) + "]", (), False, True))
                i = m.end()
                continue
            if text.startswith("--", i):                        # --[[ over lines ]], or to the end of this one
                j = text.find("]" + m.group(1) + "]", m.end()) if m else text.find("\n", i)
                i = n if j < 0 else j + 2 + len(m.group(1)) if m else j
                continue
        if c == "<" and lang == "powershell" and text.startswith("<#", i):
            j = text.find("#>", i + 2)
            i = j + 2 if j >= 0 else n
            continue
        if c == escape and lang in ("shell", "powershell"):
            show(i, min(n, i + 2))
            i = min(n, i + 2)
            continue
        if c == "<" and here and text.startswith("<<", i):
            found = _here_document(text, i, lang, ends)
            if found:
                show(i, found[1])
                i = found[1]
                waiting.insert(0, found[0])
                continue
        if lang == "ruby" and (i == 0 or text[i - 1] == "\n") and c in "=_":
            if c == "=" and text.startswith("=begin", i):
                j = text.find("\n=end", i)
                i = j + 5 if j >= 0 else n
                continue
            if c == "_" and re.compile(r"__END__\r?(?:\n|\Z)").match(text, i):
                break
        if c == "%" and lang == "ruby":
            m = _RUBY_PERCENT_RE.match(text, i)
            before = text[max(0, i - 80):i].rstrip(" \t")[-1:]          # x = %(a): a string; x % (a): a remainder
            if m and not text[i - 1:i].isalnum() and (m.group(1) or before not in tuple(")]}\"'`") and not before.isalnum() and before not in ("_", "?", "!")):
                mark = m.group(2)
                stack.append(_Text(_PAIRS.get(mark, mark), (("#{", "}"),) if m.group(1) not in ("q", "w", "i") else (), True, True, nests=mark if mark in _PAIRS else ""))
                show(i, m.end())
                i = m.end()
                continue
        if inside.form and inside.depth == 0 and (c == ":" and not (lang == "csharp" and (text.startswith("::", i) or text[i - 1] == ":"))
                                                  or c == "!" and lang == "python" and text[i + 1:i + 2] in ("r", "s", "a") and text[i + 2:i + 3] in (":", "}")):
            # how the value is written: text up to the closing brace, which may take in code of its own
            stack[-1] = _Text(inside.closer, (("{", "}"),) if lang == "python" else (), False, True)
            kept.append((i, i + 1))
            i += 1
            continue
        if c in "([{":
            inside.depth += 1
        elif c in ")]}":
            inside.depth -= 1
        show(i, i + 1)
        i += 1
    blank = _BLANK_RE.sub(" ", text)
    return _only(text, blank, code), _only(text, blank, kept)


_BLANK_RE = re.compile(r"[^\n]")


def _only(text: str, blank: str, shown: List[Tuple[int, int]]) -> str:
    """The parts of `text` named in `shown` (in their order), and `blank` between them."""
    out, at = [], 0
    for a, b in shown:
        if a < at:
            a = at
        if a < b:
            out += (blank[at:a], text[a:b])
            at = b
    out.append(blank[at:])
    return "".join(out)


# Files of a language that is read, by the other names and endings they have
_NAMES = {
    "ruby": ("rakefile", "gemfile", "vagrantfile", "podfile", "fastfile", "appfile", "guardfile", "capfile", "brewfile", "dangerfile",
             "berksfile", "*.rake", "*.gemspec", "*.ru", "*.podspec", "*.thor"),
    "groovy": ("jenkinsfile", "*.jenkinsfile", "*.gradle", "*.gvy", "*.gsh"),
    "shell": (".bashrc", ".bash_profile", ".bash_login", ".bash_logout", ".bash_aliases", ".profile", ".zshrc", ".zshenv",
              ".zprofile", ".zlogin", ".envrc", "*.bats", "*.command", "*.ash", "*.dash"),
    "php": ("*.phtml", "*.php3", "*.php4", "*.php5", "*.php7", "*.php8", "*.phps"),
    "python": ("sconstruct", "sconscript", "wscript", "*.py3", "*.pyx", "*.pxd", "*.pxi", "*.wsgi", "*.bzl"),
    "js": ("*.es6", "*.jsm", "*.es"),
    "cpp": ("*.c++", "*.h++", "*.inl", "*.ipp", "*.tpp", "*.tcc", "*.cu", "*.cuh", "*.ino"),
    "scala": ("*.sbt", "*.sc"), "csharp": ("*.csx", "*.cake"), "powershell": ("*.psd1",), "lua": ("*.rockspec",),
}
_NAMED = {name.lstrip("*"): lang for lang, names in _NAMES.items() for name in names}
_INTERPRETERS = {**dict.fromkeys(("sh", "bash", "zsh", "ksh", "dash", "ash", "mksh", "busybox", "fish", "bats"), "shell"),
                 **dict.fromkeys(("python", "pypy", "ipython", "jython", "uv", "pipx"), "python"),
                 **dict.fromkeys(("node", "nodejs", "electron", "zx"), "js"), **dict.fromkeys(("deno", "bun", "ts-node", "tsx"), "ts"),
                 **dict.fromkeys(("ruby", "jruby", "rake"), "ruby"), **dict.fromkeys(("lua", "luajit"), "lua"),
                 **dict.fromkeys(("pwsh", "powershell"), "powershell"), "perl": "perl", "php": "php", "groovy": "groovy",
                 "scala": "scala", "kotlin": "kotlin", "swift": "swift", "dart": "dart"}
_FIRST_LINE_RE = re.compile(r"#![ \t]*(\S{1,300})([^\r\n]{0,300})")
_VERSION_RE = re.compile(r"[-\d.]+\Z")
# Languages no rule about code reads: by the type a file has, or by its ending
_UNREAD_TYPES = {"asm": "Assembly", "clojure": "Clojure", "elixir": "Elixir", "erlang": "Erlang", "fsharp": "F#", "haskell": "Haskell",
                 "julia": "Julia", "nim": "Nim", "ocaml": "OCaml", "r": "R", "vb": "Visual Basic", "zig": "Zig"}
_UNREAD_ENDINGS = {
    ".ipynb": "Jupyter notebook", ".bat": "Batch", ".cmd": "Batch", ".vbs": "VBScript", ".coffee": "CoffeeScript", ".pas": "Pascal",
    ".f90": "Fortran", ".f95": "Fortran", ".for": "Fortran", ".cob": "COBOL", ".cbl": "COBOL", ".adb": "Ada", ".tcl": "Tcl",
    ".awk": "Awk", ".cr": "Crystal", ".d": "D", ".elm": "Elm", ".rkt": "Racket", ".scm": "Scheme", ".lisp": "Lisp", ".el": "Emacs Lisp",
    ".hx": "Haxe", ".abap": "ABAP", ".trigger": "Apex", ".vy": "Vyper", ".cairo": "Cairo", ".move": "Move", ".gd": "GDScript",
    ".applescript": "AppleScript", ".ahk": "AutoHotkey", ".jsp": "JSP", ".asp": "ASP", ".aspx": "ASP.NET page", ".cshtml": "Razor",
    ".razor": "Razor", ".erb": "ERB", ".ejs": "EJS", ".astro": "Astro", ".jl": "Julia",
}
_PAGE_SCRIPT_RE = re.compile(r"<script\b(?![^<>]{0,1000}\bsrc\s*=)(?![^<>]{0,1000}\btype\s*=\s*[\"']?(?:application/(?:ld\+)?json|text/template))"
                             r"[^<>]{0,1000}>\s*[^\s<]", re.I)


def written_in(rel: str, text: str) -> str:
    """The language of a program whose name does not give it one that is read: by the other names its files have, by its
    first line ("#!/usr/bin/env python3"), or by the tag PHP code opens with. "" when none of them says."""
    name = rel.rsplit("/", 1)[-1].lower()
    lang = _NAMED.get(name) or _NAMED.get("." + name.rsplit(".", 1)[-1] if "." in name else "") or \
        ("groovy" if name.startswith("jenkinsfile") else "")
    if lang:
        return lang
    m = _FIRST_LINE_RE.match(text)
    if m:
        words = [m.group(1).rsplit("/", 1)[-1]] + m.group(2).split()
        if words[0] == "env":                                   # the first word that is no option and sets no variable
            words = [w for w in words[1:] if not w.startswith("-") and "=" not in w][:1] or [""]
        return _INTERPRETERS.get(_VERSION_RE.sub("", words[0].rsplit("/", 1)[-1]).lower(), "")
    return "php" if name.endswith(".inc") and "<?php" in text[:20000] else ""


def unread_code(sf: SourceFile) -> str:
    """The name of the language a file's code is written in when no rule about code reads that language, else ""."""
    if sf.lang in _UNREAD_TYPES:
        return _UNREAD_TYPES[sf.lang]
    if sf.lang == "html":
        return "scripts in HTML pages" if _PAGE_SCRIPT_RE.search(sf.text) else ""
    if sf.lang != "text":
        return ""
    ending = "." + sf.rel.rsplit(".", 1)[-1].lower()
    if ending in _UNREAD_ENDINGS:
        return _UNREAD_ENDINGS[ending]
    return "other scripts" if _FIRST_LINE_RE.match(sf.text) and not written_in(sf.rel, sf.text) else ""


_TEXT_AS_CODE = frozenset(("java", "kotlin", "scala", "groovy", "swift", "dart", "csharp"))
_RAW_TEXT_RE = {"rust": re.compile(r"\b[bc]?r#+\""), "swift": re.compile(r"#\""), "cpp": re.compile(r"\b(?:L|u8|u|U)?R\"")}


def with_all_code(sf: SourceFile) -> SourceFile:
    """`sf` as this module reads it: as a file of the language it is written in when its name does not say it, and with this
    reader's views joined to its own. `sf` itself when that adds nothing."""
    if sf.lang == "text":
        lang = written_in(sf.fs_rel or sf.rel, sf.text)
        if not lang:
            return sf
        text = line_ends(sf.text, lang)
        code, nocomment, comments = sanitize(text, lang)
        sf = replace(sf, lang=lang, kinds=detect_kinds(sf.rel, text, lang), text=text, raw=text.split("\n"), code=code,
                     nocomment=nocomment, comments=comments)
    views = all_code(sf.text, sf.lang)
    if views is None:
        return sf
    opened, kept = views[0].split("\n"), views[1].split("\n")
    if len(opened) != len(sf.code):
        return sf
    if sf.lang == "shell":                  # "# ..." in the text of a here-document is a remark there too; a $( ) in it still runs
        kept = [_run_in(a, c) if raw.lstrip().startswith("#") and not b.strip() else c
                for raw, b, a, c in zip(sf.raw, sf.nocomment, opened, kept)]
    code, nocomment = [_joined(a, b) for a, b in zip(sf.code, opened)], [_joined(a, b) for a, b in zip(sf.nocomment, kept)]
    if sf.lang in _TEXT_AS_CODE and '"""' in sf.text:
        code = opened                       # there its own view shows the text between """ as code, and the marks in it as strings
    elif sf.lang in _RAW_TEXT_RE and _RAW_TEXT_RE[sf.lang].search(sf.text):
        code = opened                       # and here what stands between two quotes in a raw text
    if code == sf.code and nocomment == sf.nocomment:
        return sf
    return replace(sf, code=code, nocomment=nocomment)


_RUN_MARK_RE = re.compile(r"\$\(|[`)]")


def _run_in(opened: str, kept: str) -> str:
    """What runs in a line of a text (`opened`), with the marks around it: joined to the line before, `a\\` and `$(curl` are
    two words."""
    out = list(opened)
    for m in _RUN_MARK_RE.finditer(kept):
        if opened[m.end():m.end() + 1].strip() or opened[max(0, m.start() - 1):m.start()].strip():
            out[m.start():m.end()] = m.group()
    return "".join(out)


def _joined(a: str, b: str) -> str:
    if a == b or len(a) != len(b):
        return a
    return "".join([x if x != " " else y for x, y in zip(a, b)])
