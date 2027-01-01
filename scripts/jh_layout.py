"""One plain layout for a program, however it is written.

Most rules look for a call or a setting the way it usually stands: on one line, with its name in one piece. The same program
can be laid out in many other ways, by a formatter or by someone who does not want it found:

    crypto.createHash(                 a call over several lines
      "md5",
    );
    exec("ls"); exec(given);           a harmless call in front of it, on the same line
    eval          (given);             spaces, a comment or a line end between the name and its bracket
    \\u0065val(given);                  a letter of the name written as an escape
    curl https://host.example/i \\      a command that goes on on the next line
      | sh

plain() writes a program one statement to a line, each name in one piece and each comment behind the statement it stands in,
and knows for every character where it stands in the file. The rules read that as well (jh_rules._readings), and what they
find there is reported at its place in the file.

It also writes the names the rules ask for in full (`import os as o; o.system(x)`, `e = eval; e(x)`, `cp["exec"](x)`,
`(0, eval)(x)`, `getattr(os, "system")(x)`) and a value under a secret's name without what is wrapped around it. What a name,
a key or a command is put together from while the program runs ("ev" + "al", a list, a table, an argument, base64) is worked
out before that, once for the whole file, by jh_values: Python, JavaScript and TypeScript, the scripts of Vue and Svelte,
shell scripts wherever they stand, PHP and Ruby. In the other languages nothing is put together, not even two texts side by side.

What it does not undo: what is only known when the program runs (a reply, a file, a setting), and a bracket over several
lines that holds more than LIMIT characters."""

from __future__ import annotations

import ast
import bisect
import functools
import itertools
import keyword
import math
import re
import unicodedata
import warnings
from dataclasses import replace
from typing import AbstractSet, Any, Dict, FrozenSet, Iterator, List, Optional, Sequence, Set, Tuple

from jh_allcode import _joined as _either, with_all_code
from jh_core import SourceFile, _regex_literal_end, detect_kinds, sanitize
from jh_looks import A_DOLLAR, command_in, commands_in, documents_in, keys_in, looks, may_hold_commands, says_already, stands_in
from jh_plaintoml import plain_toml
from jh_plainyaml import Line, plain_yaml

LIMIT = 2000                                    # characters in a bracket, or in a line made of several, that are put on one line
_LONG = 200                                     # characters: a text of which a copy is not written out again, where there are too many of them
MOST_SAID = 1_000_000                           # characters of all the texts that are written out as what they come to, in one file
Edit = Tuple[int, int, str, str]                # from, to, and what takes its place: in the code view, in the other views

_JS = ("js", "ts", "vue", "svelte")
_HAVE_PATTERNS = frozenset(_JS + ("ruby", "groovy"))                  # languages that write one between slashes
_IN_PATTERN_RE = re.compile(r"[()\[\]{};]")
_BRACES = frozenset(_JS + ("csharp", "java", "c", "cpp", "php", "rust", "kotlin", "scala", "dart", "swift", "groovy", "go", "perl",
                           "solidity", "powershell", "ruby", "lua"))
_COMMANDS = frozenset(("shell", "docker", "yaml", "make"))
_DATA = frozenset(("json", "hcl", "toml"))                  # only the letters of their texts are put right
LANGS = _BRACES | _COMMANDS | _DATA | {"python"}

# ---------------------------------------------------------------------------
# Step one: each name in one piece, and the lines a backslash joins
# ---------------------------------------------------------------------------

# (a backslash that is written as two is passed over: what follows it is no escape)
_ESCAPE_RE = re.compile(r"\\\\|\\u+(?:([0-9a-fA-F]{4})|\{([0-9a-fA-F]{1,6})\})|\\U([0-9a-fA-F]{8})|\\x([0-9a-fA-F]{2})|"
                        r"\\x\{([0-9a-fA-F]{1,6})\}")
# an escape that is a blank or the end of a line: the letter it ends with stands before the next word, "\ncurl". (Or a line that goes on: "cu\\\nrl")
_BLANK_RE = {"\\": re.compile(r"\\\\(\\n|\\r\\n)?|\\([nrtfv]|[xu]\{0*(?:[9a-dA-D]|20)\}|(?:x|u00|U000000)(?:0[9a-dA-D]|20)|0?1[1-5]|0?40)"),
             "`": re.compile(r"``|`([nrtfv]|u\{0*(?:[9a-dA-D]|20)\})")}
_NAME_ESCAPES = frozenset(_JS + ("csharp", "java"))                 # languages where a letter of a name can be an escape
_JOINED_ANYWHERE = {"c": re.compile(r"\\[^\S\n]*\n"), "shell": re.compile(r"\\\r?\n"), "make": re.compile(r"\\\r?\n[^\S\n]*"),
                    "docker": re.compile(r"\\[^\S\n]*\n(?:[^\S\n]*\n)*"), **dict.fromkeys(("yaml", "toml"), re.compile(r"\\\r?\n[^\S\n]*")),
                    **dict.fromkeys(("python", "ruby") + _JS, re.compile(r"\\\r?\n")), "powershell": re.compile(r"`\r?\n")}
_HOLD_COMMANDS = frozenset(("python", "ruby", "perl", "lua", "powershell") + _JS)       # the programs in whose texts a rule looks for commands
_JOINED_ANYWHERE["cpp"] = _JOINED_ANYWHERE["c"]
_DOCKER_TICK_RE = re.compile(r"`[^\S\n]*\n(?:[^\S\n]*\n)*")         # in a Dockerfile that begins "# escape=`" (Windows)
_ESCAPE_IS_TICK_RE = re.compile(r"(?:\s*#[^\n]*\n)*?\s*#\s*escape\s*=\s*`", re.I)
_DATA_COMMENT_RE = re.compile(r"/\*(?:(?!/\*|\*/)[\s\S])*\*/")
_OTHER_LETTER_RE = re.compile("[^\x00-\x7f]")
# white space other than space, tab and line feed; a form feed at the start of a line takes the indentation with it
_ODD_SPACE_RE = re.compile("(?m)(^[ \t\f]*\f)|(?![\u2028\u2029])[^\\S\n\t ]|\ufeff")
_HERE_TEXT_RE = re.compile(r"<<[-~]?([\"'`]?)(\w+)\1")
_JOINED_RE, _LINE_ENDS_RE = re.compile(r"(?<!\\)\\+\r?\n"), re.compile(r"(?:(?<!\\)\\+)?\r?\n[ \t]*")
_OPENS_A_TEXT_RE = re.compile(r"(?:[\"'`]|<<[-~]?[\"'`]?\w+(?:[\"'`)\],.;][)\],.;\w]*)?|%[qQwW]?[(\[{<|]|\[=*\[)\Z")
_BEFORE_A_COMMAND = 1000                                            # so many letters before a command are asked whether a text begins with it
_JS_LINE_END_RE = re.compile("[\u2028\u2029]")
_PHP_CALL_RE = re.compile(r"(?<![\w$>:])([A-Za-z_]\w*)(?=\s*\()")
_QUOTED_NAME = {**dict.fromkeys(("kotlin", "scala", "swift", "groovy"), re.compile(r"`(?=\w+`)|(?<=\w)`")),
                "csharp": re.compile(r"(?<![\w\"$@])@(?=[A-Za-z_])"), "rust": re.compile(r"\br#(?=[A-Za-z_])")}
# cu""rl, \\curl and c\\url are curl, and so are c"ur"l and "curl" where a command begins. But not right behind the name in ${a"b"}: to dash and busybox the first quote there
# says what to do with it, and opens nothing
_BEHIND_NAME_RE = re.compile(r"\$\{(?:[!#]?\w*|[@*?$-]):?")
_SHELL_QUOTES_RE = re.compile(r"(?<=\w)(?:''|\"\")(?=\w)|(?<![\\\w])\\(?=[a-z])|(?<=[a-z])\\(?=[a-z])")
_SHELL_WORD_RE = re.compile(r"(?<=[A-Za-z])(['\"])([A-Za-z]+)\1|(['\"])([A-Za-z]+)\3(?=[A-Za-z])|"
                            r"(?:(?<=[|;&(\n])|(?<=[|;&(\n][^\S\n]))(['\"])([A-Za-z]+)\5(?=[\s;|&)])")
_TICK_RE = re.compile(r"(?<=\w)`(?=\w)")                            # PowerShell: i`e`x


def _in_one_line(kept: str) -> List[Tuple[int, int, str]]:
    """The commands in a text of the file, or in all of it: from, to, and the command, also where a shell joins several lines to it"""
    return commands_in(_JOINED_RE.sub(lambda m: " " * len(m.group()), kept) if "\\" in kept else kept)


def _over_lines(code: str, kept: str) -> List[Edit]:
    """A command over several lines of a text in a program stands in one, as the shell has it that gets the text, and what stands in the line before it is not
    a part of it (echo a, in that line, does not print it)"""
    edits: List[Edit] = []
    for x, y, _ in _in_one_line(kept) if "\n" in kept and may_hold_commands(kept) else []:
        if "\n" in kept[x:y]:
            edits += [(m.start(), m.end(), " ", " ") for m in _LINE_ENDS_RE.finditer(kept, x, y)]
            before, at = kept[max(0, x - _BEFORE_A_COMMAND):x].rstrip() or "."[:x // _BEFORE_A_COMMAND], kept.rfind("\n", 0, x)
            if at >= 0 and before and not _OPENS_A_TEXT_RE.search(before, before.rfind("\n") + 1):
                edits.append((at, at + 1, "   ", " ; "))
    return edits


def _spelled(text: "_Text", lang: str) -> List[Edit]:
    code, kept = text.code, text.kept
    edits: List[Edit] = []
    joined, mark = _JOINED_ANYWHERE.get(lang), "`" if lang == "powershell" else "\\"
    if lang == "docker" and "`" in kept and _ESCAPE_IS_TICK_RE.match(text.raw):
        joined, mark = _DOCKER_TICK_RE, "`"
    if joined is not None and mark in kept:
        held = documents_in(text.raw) if lang == "docker" else []   # (in a here-document of a Dockerfile the shell joins the lines, and not the builder)
        begins = [a for a, _, _ in held]
        found = joined.finditer(kept) if not held else itertools.chain(*(_JOINED_ANYWHERE["shell"].finditer(kept, a, b) for a, b, _ in held), (
            m for m in joined.finditer(kept) for n in [bisect.bisect_right(begins, m.start()) - 1] if n < 0 or m.start() >= held[n][1]))
        for m in found:
            a, b = m.span()
            before = a
            while before and kept[before - 1] == mark and lang not in ("c", "cpp"):
                before -= 1
            if (a - before) % 2:                                # (two of them are a letter, and the line ends behind it. C joins the lines first of all)
                continue
            # between two pieces of code it parts them; inside a string, and in the languages that join lines first, it is nothing
            parts = lang in ("python", "ruby", "powershell") and code[a] == kept[a]
            if lang not in _JS or code[a] != kept[a]:
                edits.append((a, b, " " if parts else "", " " if parts else ""))
    if "\\" in kept and lang not in _COMMANDS:
        for m in _ESCAPE_RE.finditer(kept):
            if m.lastindex is None:
                continue
            number = int(m.group(m.lastindex), 16)
            letter = chr(number) if 32 < number < 127 else ""
            if lang in _DATA:
                if letter and letter not in "\"\\":
                    edits.append((m.start(), m.end(), letter if code[m.start()] == "\\" else " ", letter))
            elif code[m.start()] == "\\":                       # outside a string: a letter of a name
                if lang in _NAME_ESCAPES and (letter.isalnum() or letter in ("_", "$") or lang == "java" and letter in ".()"):
                    edits.append((m.start(), m.end(), letter, letter))
            elif letter and letter not in "\"'`\\":
                edits.append((m.start(), m.end(), " ", letter))
    if lang in _HOLD_COMMANDS:
        edits += _over_lines(code, kept)
    if mark in kept and lang not in _COMMANDS | _DATA:          # "\ncurl ... | sh"
        for line in re.finditer(r"[^\n]+", kept):
            blanks = [m for m in _BLANK_RE[mark].finditer(line.group()) if m.lastindex] if mark in line.group() else []
            if blanks and commands_in(_BLANK_RE[mark].sub(lambda m: "  "[:2 * (m.group()[:2] != "\\\\")] if m.lastindex else m.group(), line.group())) and not commands_in(line.group()):
                edits += [(line.start() + m.start(), line.start() + m.end(), *(("", "") if m.group()[:2] == "\\\\" else (" ", " "))) for m in blanks if code[line.start() + m.start()] != mark]
    if lang in _DATA:                                           # a comment in the middle of an entry
        return edits + [(m.start(), m.end(), " ", " ") for m in _DATA_COMMENT_RE.finditer(code)]
    if lang not in _COMMANDS:
        edits += [(m.start(), m.end(), "" if m.group(1) else " ", "" if m.group(1) else " ") for m in _ODD_SPACE_RE.finditer(code)]
    if lang == "python" and not code.isascii():
        for m in _OTHER_LETTER_RE.finditer(code):
            letter = unicodedata.normalize("NFKC", m.group())
            if letter.isascii() and (letter.isalnum() or letter == "_"):
                edits.append((m.start(), m.end(), letter, letter))
    if lang in _JS:
        edits += [(m.start(), m.end(), "", "") for m in re.finditer(r"\?\.(?=\s*\()", code)]
        edits += [(m.start(), m.end(), "\n", "\n") for m in _JS_LINE_END_RE.finditer(code)]
    if lang == "php":
        edits += [(m.start(1), m.end(1), m.group(1).lower(), m.group(1).lower()) for m in _PHP_CALL_RE.finditer(code)
                  if not m.group(1).islower() and not code[max(0, m.start() - 12):m.start()].rstrip().endswith(("new", "function"))]
    if lang in _QUOTED_NAME:
        edits += [(m.start(), m.end(), "", "") for m in _QUOTED_NAME[lang].finditer(code)]
    if lang in ("shell", "docker"):
        named = {m.end() for m in _BEHIND_NAME_RE.finditer(kept)} if "${" in kept else set()
        edits += [(m.start(), m.end(), "", "") for m in _SHELL_QUOTES_RE.finditer(code) if m.start() not in named]
        for m in _SHELL_WORD_RE.finditer(kept):
            word = m.group(2) or m.group(4) or m.group(6)
            if code[m.start()] == kept[m.start()] and m.start() not in named:
                edits.append((m.start(), m.end(), word, word))
    if lang == "powershell" and "`" in code:
        edits += [(m.start(), m.end(), "", "") for m in _TICK_RE.finditer(code)]
    return edits


# ---------------------------------------------------------------------------
# Step two: one statement to a line
# ---------------------------------------------------------------------------

_MEMBER = {"php": r"\?->|->|::", "perl": "->|::", "c": r"\.|->", "cpp": r"\.|->|::", "ruby": r"&\.|\.|::", "lua": r"\.|:", "go": r"\.",
           "python": r"\.", "solidity": r"\.", "rust": r"\.|::", "powershell": r"::|\.", **dict.fromkeys(_JS, r"\?\.|\."),
           **dict.fromkeys(("java", "kotlin", "scala", "groovy", "dart", "swift", "csharp"), r"\?\.|!!\.|\.|::")}
# (each pattern that takes in white space begins at the first of it only: from every space of a long run it would take minutes)
_MEMBER_RE = {lang: re.compile(r"(?<=[\w$)\]}\"'`!?])(\s*)(?<!\.)(?:%s)(?!\.)(\s*)(?=[A-Za-z_$`@])" % marks)
              for lang, marks in _MEMBER.items()}
_CALL_RE = re.compile(r"(?<![\w$])([A-Za-z_$][\w$]*)(\s+)(?=\()")
_NO_CALL = frozenset("""if elif else for foreach while until unless switch case match catch except with return throw throws raise yield await
    async new delete typeof instanceof in is as not and or xor do try using lock fixed sizeof function func fn fun def defer go select
    when where guard assert import from print echo let var val const static void int public private protected returns""".split())
_MACRO_RE = re.compile(r"(?<=\w)(\s*)!(\s*)(?=[(\[{])")             # Rust: assert ! (true)
_JSON_ENTRY_RE = re.compile(r"(?<=\")\s*:\s*(?=\S)")
_MARK_RE = re.compile(r"[()\[\]{},;]")
_GAP_RE = re.compile(r"\s+")
_WIDE_RE = re.compile(r"(?<=\S)[^\S\n]{3,}(?=\S)")
_TOKEN_RE = re.compile(r"[()\[\]{};]|(?<=\S)[^\S\n]*\n\s*(?=\S)")
_PY_TOKEN_RE = re.compile(r"[()\[\]{};:]|(?<=\S)[^\S\n]*\n\s*(?=\S)")
# the quotes that open a text, and what closes it
_PY_QUOTES_RE = re.compile("\"{3}|'{3}|\"|'")
_PY_CLOSE_RE = {quotes: re.compile(r"\\.|" + quotes + ("" if len(quotes) == 3 else r"|\n"), re.DOTALL) for quotes in ('"' * 3, "'" * 3, '"', "'")}
_OPENS = {")": "(", "]": "[", "}": "{"}
_SPACE_RE = re.compile(r"\s+")
_PY_HEAD_RE = re.compile(r"[^\S\n]*(?:async\s+)?(?:if|elif|else|for|while|with|try|except|finally|def|class|match|case)\b")
_NEW_RE = re.compile(r"\b(?:new|with)\b[\w\s.<>,?()\[\]]*\Z")
_ACCESSORS_RE = re.compile(r"\{\s*(?:(?:private|protected|internal)\s+)*(?:get|set|init)\s*;[^{}()=]*\}")
# a function of one statement that is a value stays on one line: (s, c, h, e) => { return true; }
_SHORT_BODY_RE = re.compile(r"\{[^{};]{0,300};?\s*\}")
_CODE_LINE_END_RE = re.compile(r"(?<=\S)[^\S\n]*\n\s*(?=\S)")
_FUNCTION_RE = re.compile(r"(?:[=-]>|\b(?:delegate|function|func)(?:\s*\*)?(?:\s*\([^{};]{0,200})?|\|[^|{};]{0,100}\|)\s*\Z")
# the type a call is made for: Deserialize <T> (body)
_GENERIC_RE = re.compile(r"(?<=\w)(\s*)<(\s*)[\w.,?\[\]]+(?:\s+[\w.,?\[\]]+){0,20}(\s*)>(\s*)(?=\()")
_WITH_GENERICS = frozenset(("csharp", "java", "kotlin", "ts", "vue", "svelte", "cpp", "rust", "swift", "dart", "scala"))
_INDEXED_RE = re.compile(r"(?<![\w$])([A-Za-z_]\w*)([^\S\n]+)(?=\[)")          # Python: hosts [0], list [str]
_EMPTY_PAIR_RE = re.compile(r"(?<=\()\s+(?=\))")
_BEFORE_LITERAL = frozenset(("return", "import", "export", "const", "let", "var", "type", "yield", "default", "of", "in"))
_WITH_LITERALS = frozenset(_JS + ("csharp", "java", "c", "cpp", "perl", "ruby", "dart", "lua", "go", "solidity"))
_AFTER_BLOCK = frozenset(("else", "catch", "finally", "while", "until", "when", "as", "in", "of", "instanceof", "rescue", "ensure", "elsif",
                          "elseif", "from", "with", "satisfies"))
_LABEL_RE = re.compile(r"\s*(?:case\b.*|default|public|private|protected|internal|signals|slots)\s*:\Z", re.S)
_PAIRS = frozenset(("&&", "||", "??", "=>", "->", "<<", "?:", "==", "!=", "<=", ">=", "+=", ".."))
_OPEN_WORDS = frozenset(("new", "await", "and", "or", "not", "throw", "instanceof", "is", "as", "in"))
_NEXT_RE = re.compile(r"[^\S\n]*([^\s;{}][^;{}\n]{0,300})")
_SAYS_RE = re.compile(r"[(=:\"'`]")
_LAST_WORD_RE = re.compile(r"(?<![\w$.])[A-Za-z]+\Z")
_COMMAND_ENDS_RE = re.compile(r"(?<=[\w\"'`)\]}/.])[^\S\n]*(?:\|\|?|&&)([^\S\n]*\n\s*)(?=\S)|"
                              r"(?<!\s)([^\S\n]*\n\s*)(?=(?:\|\|?|&&)[ \t]*[A-Za-z/$\"'])")


_CASE_RE = re.compile(r"(?<![\w$.])case\b\s*[^\s:;{}][^;{}\n]*\Z|(?:[^\s,{]|\)\s*\{)\s*\bdefault\s*\Z")


def _is_literal(code: str, at: int, lang: str) -> bool:
    """Does the brace at `at` begin a value (an object, a hash, an initialiser) and not a block?"""
    if lang not in _WITH_LITERALS:
        return False
    if lang == "lua":
        return True
    i = at - 1
    while i >= 0 and i > at - 200 and code[i].isspace():
        i -= 1
    if i < 0:
        return False
    c = code[i]
    if c == ":" and _CASE_RE.search(code[max(0, i - 220):i]):
        return False                                            # case "a": { ... }, default: { ... }
    if c in "([,=:?{" or c in "&|" and code[i - 1:i] == c:
        return True
    if c.isalnum() or c in "_$)]>}":
        if lang in ("go", "solidity"):
            return i == at - 1 and c not in ")}"                # T{...}, call{value: 1}(...); a block has a space before it
        if lang == "csharp" and _NEW_RE.search(code[max(0, i - 200):i + 1]):
            return True
        if lang == "java":
            return c == "]"                                     # new int[] {...}; after new T() it is a class body
        if lang in _JS and c.isalpha():
            m = _LAST_WORD_RE.search(code[max(0, i - 20):i + 1])
            return bool(m) and m.group() in _BEFORE_LITERAL
    return False


def _worth_a_line(code: str, at: int) -> int:
    """Where the statement begins that follows on the same line, when it calls, sets or names something; else -1."""
    m = _NEXT_RE.match(code, at)
    return m.start(1) if m and _SAYS_RE.search(m.group(1)) else -1


def _short_body(code: str, at: int, lang: str) -> bool:
    """Does the brace at `at` open a body of one statement? (Where a line end can end a statement, two lines can be two.)"""
    m = _SHORT_BODY_RE.match(code, at)
    if m is None:
        return False
    inner = _CODE_LINE_END_RE.finditer(code, at + 1, m.end() - 1)
    return all(code[e.end()] in ";}" or code[e.start() - 1] == "{" or _goes_on(code, e.start(), e.end(), at + 1, lang) for e in inner)


def _goes_on(code: str, a: int, b: int, begin: int, lang: str) -> bool:
    """Does the statement that began at `begin` go on behind the line end code[a:b] (no bracket says so)?"""
    p, q, n = code[a - 1], code[a - 2:a - 1], code[b]
    two, next_two = q + p, code[b:b + 2]
    if p in "([," or two in _PAIRS or p == "=" or p == "+" and q != "+" or p == "." and q != ".":
        return True
    if p == "%" or p == "?" and q.isspace() or p == "|" and lang == "powershell":
        return True
    if p == ":":
        return lang not in ("ruby", "lua") and _LABEL_RE.match(code[max(begin, a - 300):a]) is None
    if n in ",)]" or next_two in _PAIRS and next_two != ".." or n in "?=%" or n == "+" and next_two != "++":
        return True
    if n == ".":
        return next_two != ".." and not (p == "}" and lang in ("vue", "svelte"))
    if n == ":":
        return True
    if n == "(" and (p.isalnum() or p in "_$"):
        return lang in _JS or lang in ("csharp", "java", "c", "cpp", "php", "rust", "dart", "perl", "solidity")
    if p in "\"'" and n in "\"'":
        return lang in ("c", "cpp")
    if n == "{" and _short_body(code, b, lang) and _FUNCTION_RE.search(code[max(begin, a - 220):a]):
        return True
    if lang in _WITH_GENERICS and (p == "<" or n == ">" and code[b + 1:b + 2] in ("(", "`", ">")):
        return True                                             # f<\n  A\n>(x)
    if n == "<" and lang in _WITH_GENERICS and (p.isalnum() or p == "_"):
        return _GENERIC_RE.match(code, a) is not None
    if n == "{" and lang == "csharp":
        return _NEW_RE.search(code[max(begin, a - 200):a]) is not None
    if p.isalpha():
        m = _LAST_WORD_RE.search(code[max(begin, a - 12):a])
        return m is not None and m.group() in _OPEN_WORDS
    return False


_TYPE_BEGINS_RE = re.compile(r"[\w$)\]]\s*<\s*\Z")                                    # sql<{ id: number; name: string }>


def _without_patterns(code: str) -> str:
    """The code with the inside of its regular expressions blank: a "{" or a ";" in /a{2};/ begins and ends nothing."""
    lines = code.split("\n")
    for n, line in enumerate(lines):
        at = line.find("/")
        if at < 0 or _IN_PATTERN_RE.search(line, at) is None:
            continue
        parts: List[str] = []
        done = 0
        while at >= 0:
            end = _regex_literal_end(line, at)
            if end:
                parts += [line[done:at + 1], "_" * (end - at - 1)]       # (a word: with a "." at its end the line would go on)
                done = end
            at = line.find("/", end or at + 1)
        lines[n] = "".join(parts) + line[done:]
    return "\n".join(lines)


def _long_texts(kept: str) -> List[Tuple[int, int]]:
    """The texts of a Python file that go over several lines: from, to"""
    out: List[Tuple[int, int]] = []
    open_ended: Set[str] = set()                # quotes that nothing closes: the file is broken, and they are not asked for again
    m = _PY_QUOTES_RE.search(kept)
    while m:
        quotes, last = m.group(), m.end()
        close = next((c for c in _PY_CLOSE_RE[quotes].finditer(kept, last) if c.group() in (quotes, "\n")), None) if quotes not in open_ended else None
        if close is not None:
            last = close.end()
            if close.group() == quotes and "\n" in kept[m.start():last]:
                out.append((m.start(), last))
        else:
            open_ended.add(quotes)
        m = _PY_QUOTES_RE.search(kept, last)
    return out


def _statements(code: str, kept: str, lang: str) -> List[Edit]:
    """The line ends inside a statement taken out, and one put between two statements on a line."""
    python = lang == "python"
    edits: List[Edit] = []
    ends: List[Tuple[int, int, bool]] = []      # every line end between two pieces of code; True: inside a call or a value
    # bracket, where it opens, does it hold statements, the line ends in it, is it the body of a short function
    stack: List[List] = []
    opened = {"(": 0, "[": 0, "{": 0}
    begin = head = 0                            # Python: where the statement begins, and the colon of its "if x:"
    for m in (_PY_TOKEN_RE if python else _TOKEN_RE).finditer(code):
        at = m.start()
        c = code[at]
        if c in "([{":
            block = c == "{" and not python and not _is_literal(code, at, lang)
            short = block and (_TYPE_BEGINS_RE.search(code, max(0, at - 40), at) is not None or _short_body(code, at, lang) and (
                bool(stack) and not stack[-1][2] or _FUNCTION_RE.search(code[max(0, at - 220):at]) is not None))
            block = block and not short
            stack.append([c, at, block, [], short])
            opened[c] += 1
            if block and not (lang == "csharp" and _ACCESSORS_RE.match(code, at)):
                after = _worth_a_line(code, at + 1)
                if after >= 0:
                    edits.append((at + 1, after, "\n", "\n"))
        elif c in ")]}":
            want = _OPENS[c]
            if not opened[want]:
                continue                        # nothing it could close
            while stack:
                level = stack.pop()
                opened[level[0]] -= 1
                whole = level[0] == want and not level[2] and at - level[1] <= LIMIT
                ends += [(a, b, whole) for a, b in level[3]]
                if level[0] == want:
                    break
            if level[2] and c == "}":
                after = _worth_a_line(code, at + 1)
                if after >= 0 and (code[after].isalpha() or code[after] in "_$@\"'"):
                    word = re.match(r"\w*", code[after:after + 20])
                    if word is None or word.group() not in _AFTER_BLOCK:
                        edits.append((at + 1, after, "\n", "\n"))
        elif c == ";":
            if stack and stack[-1][0] == "{" and not python and not stack[-1][4]:
                stack[-1][2] = True             # a value holds no statement: it is a block after all
            if stack and not stack[-1][2]:
                continue                        # for (a; b; c)
            after = _worth_a_line(code, at + 1)
            if after < 0:
                continue
            indent = ""
            if python:
                line = code[begin:at]
                indent = line[:len(line) - len(line.lstrip())]
                if _PY_HEAD_RE.match(line) and head:    # if x: a; b
                    indent += "    "
                    if head > 0:
                        first = head + len(code[head:at]) - len(code[head:at].lstrip())
                        edits.append((head, first, "\n" + indent, "\n" + indent))
                        head = -1
            edits.append((at + 1, after, "\n" + indent, "\n" + indent))
        elif c == ":" and python:
            if not stack and not head:
                head = at + 1
        elif c != ":":                          # a line end
            if stack:
                stack[-1][3].append(m.span())
            else:
                ends.append(m.span() + (False,))
                begin = code.rfind("\n", 0, m.end()) + 1
                head = 0
    for level in stack:
        ends += [(a, b, False) for a, b in level[3]]
    ends.sort()

    joined: Set[int] = set()
    begin = 0
    long_texts = _long_texts(kept) if python else []
    for a, b, inside in ends:
        text = kept[a:b]
        if python and not inside:               # a line end inside a text of several lines is no end of the statement, and one behind it is
            for m in _SPACE_RE.finditer(text):
                if "\n" not in m.group():
                    continue
                i = _nearest(long_texts, a + m.start())
                if i < 0:
                    if text[m.start() - 1:m.start()] != "\\":
                        begin = a + m.end()
                    continue
                first, last = long_texts[i]
                if last - first <= LIMIT and first - begin <= LIMIT and kept[begin:first].strip().lstrip("rRbBfFuUtT"):
                    edits.append((a + m.start(), a + m.end(), " ", " "))
        elif not text.isspace():                  # inside a string over several lines, unless the string is the statement
            if b - a <= LIMIT and (inside or a - begin <= LIMIT and code[begin:a].strip().lstrip("rRbBfFuU").strip("\"'`@$")):
                edits += [(a + s.start(), a + s.end(), " ", " ") for s in _SPACE_RE.finditer(text) if "\n" in s.group()]
            else:
                begin = b
        elif inside or not python and a - begin <= LIMIT and _goes_on(code, a, b, begin, lang):
            new = "" if code[a - 1] in "([" or code[b] in ")]" else " "
            edits.append((a, b, new, new))
            joined.add(a)
        else:
            begin = b

    for m in _MEMBER_RE[lang].finditer(code) if lang in _MEMBER_RE else ():
        for g in (1, 2):
            a, b = m.span(g)
            if a < b and kept[a:b].isspace() and ("\n" not in kept[a:b] or a in joined):
                edits.append((a, b, "", ""))
    for m in _CALL_RE.finditer(code):
        a, b = m.span(2)
        if m.group(1) not in _NO_CALL and kept[a:b].isspace() and ("\n" not in m.group(2) or a in joined):
            edits.append((a, b, "", ""))
    edits += [(m.start(), m.end(), "", "") for m in _EMPTY_PAIR_RE.finditer(code) if kept[m.start():m.end()].isspace()]
    if lang in _HERE_RE:
        edits += _here_documents(kept, lang)
    if lang in _WITH_GENERICS:
        edits += [(*m.span(g), "", "") for m in _GENERIC_RE.finditer(code) for g in (1, 2, 3, 4)
                  if m.group(g) and kept[m.start(g):m.end(g)].isspace() and ("\n" not in m.group(g) or m.start(g) in joined)]
    if python:
        edits += [(*m.span(2), "", "") for m in _INDEXED_RE.finditer(code)
                  if m.group(1) not in _NO_CALL and kept[m.start(2):m.end(2)].isspace()]
    if lang == "rust":
        edits += [(m.start(g), m.end(g), "", "") for m in _MACRO_RE.finditer(code) for g in (1, 2) if m.start(g) < m.end(g)]
    return edits


# the text of a here-document, <<~SQL ... SQL, on one line
_HERE_RE = {"ruby": re.compile(r"<<[~-]?([\"'`]?)([A-Za-z_]\w*)\1[^\n]*(?=\n)"), "php": re.compile(r"<<<[ \t]*([\"']?)([A-Za-z_]\w*)\1[ \t]*(?=\n)")}
_HERE_END_RE = re.compile(r"(?m)^[^\S\n]*([A-Za-z_]\w*)\b")


def _here_documents(kept: str, lang: str) -> List[Edit]:
    ends: Dict[str, List[int]] = {}
    last = kept.rfind("\n") + 1                                     # (one begins in a line that ends: in a last line without an end each << looked for it to the end of the file)
    names = {m.group(2) for m in _HERE_RE[lang].finditer(kept, 0, last)}
    for m in _HERE_END_RE.finditer(kept) if names else ():
        if m.group(1) in names:
            ends.setdefault(m.group(1), []).append(m.start())
    edits: List[Edit] = []
    for m in _HERE_RE[lang].finditer(kept, 0, last):
        a, after = m.end() + 1, ends.get(m.group(2), [])
        i = bisect.bisect_left(after, a)
        if i < len(after) and after[i] - a <= LIMIT:
            edits += [(s.start(), s.end(), " ", " ") for s in _SPACE_RE.finditer(kept, a, max(a, after[i] - 1)) if "\n" in s.group()]
    return edits


def _laid(text: "_Text", lang: str) -> List[Edit]:
    code, kept = text.code, text.kept
    if lang in _DATA:                           # an entry whose value stands on another line than its name
        return [(m.start(), m.end(), ": ", ": ") for m in _JSON_ENTRY_RE.finditer(code) if "\n" in m.group()] if lang == "json" else []
    if lang in _COMMANDS:
        edits = [(m.start(m.lastindex or 0), m.end(m.lastindex or 0), " ", " ") for m in _COMMAND_ENDS_RE.finditer(kept)]
    else:
        edits = _statements(_without_patterns(code) if lang in _HAVE_PATTERNS else code, kept, lang)
    # a run of spaces that is not inside a string
    return edits + [(m.start(), m.end(), " ", " ") for m in _WIDE_RE.finditer(kept) if code[m.start() - 1] == kept[m.start() - 1]]


# ---------------------------------------------------------------------------
# Step three: names in full, and a value without what is wrapped around it
# ---------------------------------------------------------------------------

_QUOTED_MEMBER_RE = re.compile(r"(?<=[\w$)\]])(?:\?\.)?\[\s*(['\"`])([A-Za-z_$][\w$]*)\1\s*\]")      # cp['exec'] is cp.exec
_QUOTED_KEY_RE = re.compile(r"(?<=[{,\s])\[\s*((['\"`])[\w$-]+\2)\s*\](?=\s*:)")                   # { ['password']: ... }
_KEY_RE = re.compile(r"(?<=[{,])\s*(['\"])([A-Za-z_$][\w$]*)\1(?=\s*:)")                             # { 'secure': false }
# "password": "Passwort": under a name in quotes, words are a label or a translation, as in a JSON file
_WORDED_RE = re.compile(r"(?i)(['\"])(?:api_?key|secret(?:_?key)?|token|passwd|password|access_?key)\1\s*:\s*(['\"])(?![^\s'\"]*\d[^\s'\"]*\2)")
_PLAIN_TEMPLATE_RE = re.compile(r"(?<![\w$)\]`])`([^`\\$'\"\n]*)(?=`)")
_HOLE_ENDS_RE = re.compile(r"[^{}]*\}")                                                               # `...${x ? "" : `...`} ...`
_REQUIRED_RE = re.compile(r"\brequire\(\s*(['\"`])(?:node:)?([A-Za-z_]\w*)\1\s*\)(?=\.)|"
                          r"\(\s*await\s+import\(\s*(['\"`])(?:node:)?([A-Za-z_]\w*)\3\s*\)\s*\)(?=\.)")
_CALL_OF_RE = re.compile(r"(?<=[\w$])\.(?:call|apply)(?=\()")                                        # eval.call(null, x)
_CALLEE_RE = re.compile(r"\((?:\s*\()?(?:\s*0\s*,)?\s*([A-Za-z_$][\w$.]*)\s*(?:\)\s*)?\)(?=\s*\()")     # (0, eval)(x), ((eval))(x)
_ASKS_RE = re.compile(r"\b(?:if|elif|while|for|foreach|switch|with|catch|until|unless|match|when|function|def)\s*\Z")
_LONE_TEXT_RE = re.compile(r"(?<=[(\[,=:])(\s*)\((\s*)(?=(['\"])(?:(?!\3)[^\\\n])*\3(\s*\)))")          # f(("MD5"))
_TRUTH_RE = re.compile(r"(?<=[=(,:])(\s*)\(\s*(true|false)\s*\)")                                    # secure: (false)
_SHORT_TRUTH_RE = re.compile(r"(?<=[=(,:])\s*!([01])(?![\w.])")                                      # secure: !1
_WITH_MEMBERS = frozenset(_JS + ("python", "php", "lua"))

_PY_IMPORT_RE = re.compile(r"(?m)^[ \t]*import[ \t]+([^\n;#]+)|^[ \t]*from[ \t]+([\w.]+)[ \t]+import[ \t]*(?:\(([^()]*)\)|([^\n;#(]+))")
_PY_ITEM_RE = re.compile(r"\s*([\w.]+|\*)(?:\s+as\s+(\w+))?\s*\Z")
_PY_GETATTR_RE = re.compile(r"\bgetattr\(\s*(?=(?:[\w.]+|__import__\([^()\n]*\)|importlib\.import_module\([^()\n]*\))"
                            r"(\s*,\s*(['\"])(\w+)\2\s*\)))")
_PY_MODULE_RE = re.compile(r"\b(?:__import__|(?:importlib\.)?import_module)\(\s*(['\"])((?:[^\W\d]\w*\.)*[^\W\d]\w*)\1\s*\)")
_PY_BUILTIN_RE = re.compile(r"(?<![\w.])(?:builtins|__builtins?__)\.(?=(?:eval|exec)\b)")
_PY_KEYWORD_RE = re.compile(r"\*\*\{\s*(['\"])(\w+)\1\s*:\s*(True|False)\s*(?:,\s*)?\}")                   # **{'shell': True}
_PY_TRUTH_RE = re.compile(r"(?<=[=(,])(\s*)\(\s*(True|False)\s*\)|\b(shell\s*=\s*1|verify\s*=\s*0)(?=\s*[,)])|"
                          r"(?<=[=(,])(\s*)not\s+(True|False)\b")
# the names whose module a rule asks for
_PY_NAMES = {
    "os": ("system", "popen", "chmod"), "commands": ("getoutput", "getstatusoutput"), "pickle": ("load", "loads"),
    "cPickle": ("load", "loads"), "_pickle": ("load", "loads"), "marshal": ("load", "loads"), "dill": ("load", "loads"),
    "yaml": ("load", "unsafe_load"), "hashlib": ("md5", "sha1"), "ssl": ("_create_unverified_context", "CERT_NONE"),
    "tempfile": ("mktemp",), "random": ("random", "randint", "randrange", "choice", "choices"), "jwt": ("decode",),
    "requests": ("get", "post", "put", "patch", "delete", "head", "request", "Session"), "builtins": ("eval", "exec"),
    "torch": ("load",), "subprocess": ("run", "Popen", "call", "check_call", "check_output", "getoutput", "getstatusoutput")}
_PY_FULL = {"cPickle": "pickle", "_pickle": "pickle"}
# run = os.system, a = b = eval, def f(x, run=subprocess.run), and self.run, self.clock = run, clock
_PY_HANDED_RE = re.compile(r"(?<![\w.])((?:(?:self|cls)\.)?\w+)[ \t]*(?::[^=\n(){}]{1,60}|:)?=[ \t]*((?:[\w.]+[ \t]*=[ \t]*){0,4})"
                           r"(?P<round>\([ \t]*)?(?P<value>(?:\w+\.)?\w+)(?(round)[ \t]*\))[ \t]*(?=[;,)\n]|\Z)")
_PY_PAIRED_RE = re.compile(r"(?m)^[ \t]*((?:[\w.]+[ \t]*,[ \t]*)+[\w.]+)[ \t]*=[ \t]*((?:[\w.]+[ \t]*,[ \t]*)+[\w.]+)[ \t]*$")
_SHELL_RE = re.compile(r"[^\n]{0,%d}?\bshell\b" % LIMIT)
_PY_CALLED_RE = re.compile(r"(?<![\w.])((?:(?:self|cls)\.)?\w+)(?=\()")
# JavaScript: child_process under the names a file gives it. A regular expression has an exec of its own, so the rule asks
# for the module: import cp, { exec } from ..., let cp; cp = require(...), { exec } = cp, this.cp = await import(...)
_JS_GOT = (r"(?:\s|\()*(?:await\s+)?(?:(?:[\w$]+\.)?promisify\(\s*)?(?:await\s+)?(?:[\w$]+\.){0,4}(?:require|import|getBuiltinModule)"
           r"\(\s*['\"`](?:node:)?child_process['\"`]\s*\)")
_JS_KEPT_IN = r"(?<![\w$])([\w$]+|\{[^{}]*\})\s*(?::[^=;,(){}]{1,80})?"
_JS_SHELL = r"(?:[\s)]*\.\s*(exec|execSync)\b)?"
_JS_HELD_RE = re.compile(_JS_KEPT_IN + "=" + _JS_GOT + _JS_SHELL)
_JS_PROPERTY_RE = re.compile(r"(?<![\w$])([\w$]+)\s*:" + _JS_GOT + r"(?![\s)]*\.)")
_JS_IMPORT_RE = re.compile(r"\bimport\b([^'\"`;()]{1,4000}?)\bfrom\s*['\"](?:node:)?child_process['\"]")
_JS_THEN_RE = re.compile(r"child_process['\"`]\s*\)\s*\.then\(\s*(?:async\b\s*)?(?:function\b\s*)?(?:\(\s*)?([\w$]+|\{[^{}]*\})")
_JS_HANDED_RE = re.compile(_JS_KEPT_IN + r"=\s*(?:(?:[\w$]+\.)?promisify\(\s*)?([\w$]+)(?:\.(exec|execSync)\b)?(?:\.bind\([^()]{0,80}\))?"
                           r"(?:\s*\))?(?=\s*(?:[;,)\n]|\Z))")
_JS_ITEM_RE = re.compile(r"\s*(exec|execSync|default)\b\s*(?:(?:as\b|:)\s*([\w$]+))?")
_JS_CALLED_RE = re.compile(r"(?<![\w$.])([\w$]+)(?=\s?\()|(?<![\w$])([\w$]+)(?=\.(?:exec|execSync)\s?\()")
_DEFINED_RE = re.compile(r"\b(?:function|class|new)\s*(?:\*\s*)?\Z")
_CHAIN_RE = re.compile(r"[\w$.]*\Z")
# (a blank behind the ) of a type is taken in one way only: with two, (a) (a) (a) had twice as many ways for each more)
_JS_GIVEN_RE = re.compile(r"(?<![\w$.])((?:this\.)?[\w$]+)\s*(?::(?:[^=;,(){}\n]|\([^()\n]{0,60}\)(?:\s*=>|\s*\n)?|\{[^{}\n]{0,60}\}){1,90})?=\s*"
                          r"(?P<round>\(\s*(?:0\s*,\s*)?)?(?:(?:window|globalThis|global|self|[\w$]*[Cc]rypto)\s*(?:\.\s*|\[\s*['\"`]))?"
                          r"(?P<called>eval|Function|createHash|Math\.random)(?:['\"`]\s*\])?(?(round)\s*\))(?:\.bind\([^()\n]{0,80}\))?\s*(?=[;,)}\n]|\Z)")
_JS_AGAIN_RE = re.compile(r"(?<![\w$.])((?:this\.)?[\w$]+)\s*=\s*((?:this\.)?[\w$]+)\s*(?=[=;,)}\n]|\Z)")
_JS_NAMED_CALL_RE = re.compile(r"(?<![\w$.])(?:this\.)?[\w$]+(?=\s?\()")
_JS_TAKEN_RE = re.compile(r"\{[^{}]{0,400}?\beval\s*:\s*([\w$]+)[^{}]{0,400}\}\s*=\s*(?:window|globalThis|global|self)\b")
_REFLECT_RE = re.compile(r"\bReflect\.apply\(\s*([A-Za-z_$][\w$.]*)\s*,")
_JS_HASH_RE = re.compile(r"\bcreateHash\s*(?:as\s+|:\s*)([\w$]+)\s*(?=[,}])")          # { createHash: h } = require("crypto")
# Java, Kotlin, Scala, Groovy: Runtime r = Runtime.getRuntime(); r.exec(x), and getInstance of a static import
_ON_JAVA = frozenset(("java", "kotlin", "scala", "groovy"))
_RUNTIME_RE = re.compile(r"\bRuntime\s+(\w+)\s*(?=[=;,)])|(?<![\w.])(\w+)\s*(?::\s*(?:java\.lang\.)?Runtime\b\s*(?=[,)=;\n])|"
                         r"=\s*(?:java\.lang\.)?Runtime\.getRuntime\(\)\s*(?![\s.]))")
_RUNTIME_CALL_RE = re.compile(r"(?<![\w.])(?:this\.)?(\w+)(?=\.exec\()|\(\s*(?:java\.lang\.)?Runtime\.getRuntime\(\)\s*\)(?=\.exec\()")
_STATIC_DIGEST_RE = re.compile(r"\bimport\s+static\s+java\.security\.MessageDigest\.(?:getInstance\b|\*)")
_BARE_INSTANCE_RE = re.compile(r"(?<![\w.])getInstance(?=\()")
_STATIC_RUNTIME_RE = re.compile(r"\bimport\s+static\s+java\.lang\.Runtime\.(?:getRuntime\b|\*)")
_BARE_RUNTIME_RE = re.compile(r"(?<![\w.])getRuntime(?=\(\))")
_STATIC_PROCESS_RE = re.compile(r"\busing\s+static\s+System\.Diagnostics\.Process\s*;")
_BARE_START_RE = re.compile(r"(?<![\w.])Start(?=\()")
# another name for a class, a module or a function: where it is given, and in it the name and the other one
_IMPORTS_AS_RE = re.compile(r"(?<!\w)(\w+)(?:\s+as\s+(\w+)|\s*=>\s*(\w+))")
_OTHER_NAMES = {
    "csharp": re.compile(r"\busing\s+(?P<other>\w+)\s*=\s*(?:global::)?(?:\w+\.)*(?P<full>\w+)\s*;"),
    "rust": re.compile(r"\buse\s(?:(?!\buse\s)[^;])*;"), "kotlin": re.compile(r"(?m)^[ \t]*import[ \t][^\n;]+"),
    "scala": re.compile(r"(?m)^[ \t]*import[ \t][^\n;{]*(?:\{[^{}]*\})?"), "groovy": re.compile(r"(?m)^[ \t]*import[ \t][^\n;]+")}
_WORD_RE = re.compile(r"(?<![\w$.])\w+")
_RUBY_SENT_RE = re.compile(r"(?<![\w.$:@])(?:(?:Object|Kernel|self|binding)\s*\.\s*)?(?:(?:__send__|public_send|send)\(\s*:eval\s*,|method\(\s*:eval\s*\)\s*\.\s*(?:call\s*)?\()")
_RUBY_KEPT_RE = re.compile(r"(?<![\w.$:@])([$@]?\w+)\s*=\s*(?:(?:Object|Kernel|self)\s*\.\s*)?method\(\s*:eval\s*\)\s*(?=[;\n]|\Z)")
_RUBY_CALLED_RE = re.compile(r"(?<![\w.$:@])([$@]?\w+)\s*\.\s*(?:call\s*)?\(")
_RUBY_ALIAS_RE = re.compile(r"\balias\s+:?(\w+)\s+:?eval\b|\balias_method\s*(?:\(\s*)?:(\w+)\s*,\s*:eval\b")
_RUBY_CALL_RE = re.compile(r"(?m)(?<![\w.$:@])(?:Kernel(?:\.|::))?(eval)([ \t]+)(?=[\w\"'@$:(\[])|(?<![\w.$:@])Kernel(?:\.|::)(?=eval\b)")

# a value under a name that says it is a secret, and what may stand between the two
_SECRET_RE = re.compile(
    r"(?i)(?<![\w$-])[$@:]?(?=[\w$-]{0,60}(?:passw|pwd|secret|token|key|credential))(?P<name>[\w$-]{2,100})(?P<named>[\"']?)"
    r"(?P<typed>[^\S\n]*(?::[^\S\n]*[&A-Za-z_][\w.<>&'|\[\]? ]{0,40}?(?=[^\S\n]{0,8}=)|\bstring\b(?=[^\S\n]{0,8}=)|\[[^\S\n]*\d*[^\S\n]*\]))?[^\S\n]*"
    r"(?P<sign>:=|=>|=(?![=>~])|:(?![:=]))[^\S\n]*"
    r"(?P<round>\([^\S\n]*(?:\([^\S\n]*)*)?(?P<prefix>[rubfl@$]{1,2}8?#{0,3})?(?P<quote>\"\"\"|\'\'\'|[\"'`])")
_MORE_TEXT_RE = re.compile(r"""[^\S\n]*([rubfRUBF]{1,2})(?=(["']))\2(?:(?!\2)[^\\\n]|\\.)*\2""")       # the next piece of the same text
_VALUE_ENDS_RE = re.compile(r"[^\S\n]*(?:$|[\n;,)\]}])")
_STRING_RE = re.compile(r"\bstring\??\s+\Z")


# A name that ends in a word for a credential says by itself that its value is one; many things are called a key or a token,
# so there the value has to look drawn, not written. Never text of several words, a template, a hash, a sealed value or a key
# meant to be public
_CREDENTIAL_NAME_RE = re.compile(r"(?i)(?:passw(?:or)?d|pwd|passphrase|secret|(?:api|access|secret|private|encrypt(?:ion)?|signing|master|"
                                 r"admin|hmac|licen[cs]e|auth|bearer|refresh)[_-]?(?:key|token))\d*\Z")
_DRAWN_RE = re.compile(r"(?=.{16})(?=(?:\D*\d){3}|(?=.*\d)(?=.*[a-z]).*[A-Z])")
_NO_SECRET_RE = re.compile(
    r"(?i)[^\n]*(?:\s|<%|\{[\"{]|\$[{(]|%[({])|ENC\[|\{(?:SHA|SSHA|bcrypt|noop)|\$(?:2[abxy]?|argon2\w*|pbkdf2[\w-]*|scrypt|[156y])\$|"
    r"(?:phc|pk|pub)_|(?:un)?(?:encrypted|protected|managed)\Z|(?:dis|en)abled?\Z|(?:not[_-]?)?required\Z|optional\Z|external\Z|"
    r"existing\Z|generated?\Z|[a-z_]+(?::[\w,]+)?(?:\|[a-z_]+(?::[^\s|]+)?)+\Z")


def _declared(m: "re.Match[str]", kept: str, end: int, value: str, lang: str) -> bool:
    """Is a secret the whole value of a declaration with a type, of ":=" or of "=>"? A match arm and a function that returns
    a text are written with "=>" as well."""
    name = m.group("name")
    if len(value) < 8 or _NO_SECRET_RE.match(value) or not _VALUE_ENDS_RE.match(kept, end + len(m.group("quote"))) or \
            not (_CREDENTIAL_NAME_RE.search(name) or _DRAWN_RE.match(value)):
        return False
    if m.group("sign") == ":=":
        return lang in ("go", "python")
    if m.group("sign") == "=>":
        return lang == "ruby" or lang == "csharp" and bool(_STRING_RE.search(kept[max(0, m.start() - 20):m.start()]))
    return m.group("sign") == "=" and lang != "rust"        # (there most were the made-up tokens of tests beside the code)


_RUBY_AFTER_RE = re.compile(r"[()\[\]{};\n]|(?<=\s)(?:if|unless|while|until|do|and|or|rescue|then|end)\b(?!:)")


def _ruby_call_ends(code: str, kept: str, at: int) -> int:
    """Where a call written without brackets ends: at the end of its line or statement, or at the word after it."""
    depth, end = 0, min(len(code), at + LIMIT)
    hole = kept.find("}", at, end)                              # "#{eval name} ...": the mark that ends the hole is no code
    if hole >= 0 and code[hole] == " " and not sum(code.count(quote, at, hole) for quote in "\"'`") % 2:
        end = hole
    for m in _RUBY_AFTER_RE.finditer(code, at, end):
        if m.group() in ("(", "[", "{"):
            depth += 1
        elif m.group() == "\n" or not depth:
            end = m.start()
            break
        elif m.group() in (")", "]", "}"):
            depth -= 1
    while end > at and code[end - 1].isspace():
        end -= 1
    return end


def _closing(code: str, at: int, wanted: int) -> Optional[List[int]]:
    """Where the `wanted` brackets close that are open at `at`, on this line; None when they do not, or hold several values."""
    depth, found = 0, []                                        # type: int, List[int]
    for i in range(at, min(len(code), at + LIMIT)):
        c = code[i]
        if c in "([{":
            depth += 1
        elif c in ")]}":
            if depth:
                depth -= 1
            elif c == ")":
                found.append(i)
                if len(found) == wanted:
                    return found
            else:
                return None
        elif c == "\n" or c == "," and not depth:
            return None
    return None


def _values(text: "_Text", lang: str) -> List[Edit]:
    code, kept = text.code, text.kept
    edits: List[Edit] = []
    for m in _SECRET_RE.finditer(kept):
        quote = m.group("quote")
        if any(code[at] != kept[at] for at in (m.start("sign"), m.end() - len(quote), max(m.start("prefix"), 0))):
            continue                                            # inside a string, or the mark that ends one: "...?token=b"
        end = kept.find(quote, m.end())
        value = kept[m.end():end] if end >= 0 else ""
        if not value or "\n" in value or m.group("prefix") and "{" in value or quote == "`" and "${" in value:
            continue
        declared = m.group("typed") or m.group("sign") in (":=", "=>")
        if not (_declared(m, kept, end, value, lang) if declared else m.group("round") or m.group("prefix") or len(quote) == 3 or quote == "`"):
            continue
        rounds = (m.group("round") or "").count("(")
        closing = _closing(code, end + len(quote), rounds) if rounds else []
        if closing is None:
            continue                                            # KEYS = ("name", "state"): several values, not one in brackets
        edits += [(at, at + 1, "", "") for at in closing]
        begin = m.end("named")
        long = len(quote) == 3 or quote == "`"
        plain = "'" if quote in ("`", "'''") else '"' if long else quote
        if long and plain in value:
            plain = "\"'"[plain == '"']
        lead = len(value) - len(value.lstrip()) if len(quote) == 3 else 0
        sign = ": " if m.group("sign") == ":" else " = "
        edits.append((begin, m.end() + lead, sign + plain, sign + plain))
        if long:
            tail = len(value) - len(value.rstrip()) if len(quote) == 3 else 0
            edits.append((end - tail, end + len(quote), plain, plain))
            edits += [(at, at + 1, " ", "_") for at in range(m.end() + lead, end - tail) if kept[at] == plain]      # both kinds in it
        if m.group("prefix"):                                   # b"..." b"...": a mark on one of them is a mark on all
            if "r" in m.group("prefix") and lang == "python":
                edits += [(at, at, " ", "\\") for at in range(m.end(), end) if kept[at] == "\\"]
            at = end + len(quote)
            more = _MORE_TEXT_RE.match(kept, at)
            while more:
                edits.append((more.start(1), more.end(1), "", ""))
                more = _MORE_TEXT_RE.match(kept, more.end())
    return edits


def _python_functions(code: str, modules: Dict[str, str], names: Dict[str, str]) -> List[Edit]:
    """The calls of a function under the name an assignment gives it: run = os.system; run(x)"""
    given: Dict[str, str] = {}
    fields: Set[str] = set()                                # assigned on a line of its own that is indented: maybe in a class

    def meant(name: str) -> str:
        module, _, called = name.rpartition(".")
        if module in ("", "self", "cls"):
            return given.get(name) or (given.get(called, "") if module and called in fields else "") or \
                (names.get(name) or name * (name in ("eval", "exec"))) * (not module)
        module = modules.get(module) or _PY_FULL.get(module, module)
        return (called if module == "builtins" else module + "." + called) if called in _PY_NAMES.get(module, ()) else ""

    paired: List[Tuple[int, int]] = []
    handed: List[Tuple[int, str, str]] = []
    for m in _PY_PAIRED_RE.finditer(code):
        targets, values = ([part.strip() for part in side.split(",")] for side in m.groups())
        paired.append(m.span())
        if len(targets) == len(values):
            handed += [(m.start(), target, value) for target, value in zip(targets, values)]
    ends = [end for _, end in paired]
    for m in _PY_HANDED_RE.finditer(code):
        i = bisect.bisect_left(ends, m.start())
        if i == len(paired) or m.start() < paired[i][0]:
            handed += [(m.start(1), target.strip(), m.group("value")) for target in (m.group(1) + "=" + m.group(2)).split("=") if target.strip()]
    for at, target, value in sorted(handed, key=lambda one: one[0]):
        full = meant(value)
        if full and full != target:
            given[target] = full
            if code[at - 1:at] in (" ", "\t") and not code[code.rfind("\n", 0, at) + 1:at].strip():
                fields.add(target)
    edits: List[Edit] = []
    for m in _PY_CALLED_RE.finditer(code) if given else ():
        name = m.group(1)
        full = meant(name) if name in given or name.rpartition(".")[2] in fields else ""
        # who keeps subprocess.run under a name mostly hands on what others ask of it: only the shell is asked for there
        if full and (not full.startswith("subprocess.") or _SHELL_RE.match(code, m.end())) and \
                not code[max(0, m.start() - 6):m.start()].rstrip(" ").endswith(("def", "class")):
            edits.append((m.start(), m.end(), full, full))
    return edits


def _python_names(code: str, kept: str) -> List[Edit]:
    modules: Dict[str, str] = {}
    names: Dict[str, str] = {}
    lines: List[Tuple[int, int]] = []
    for m in _PY_IMPORT_RE.finditer(code):
        lines.append(m.span())
        module = _PY_FULL.get(m.group(2) or "", m.group(2) or "")
        for item in (m.group(1) or m.group(3) or m.group(4) or "").split(","):
            part = _PY_ITEM_RE.match(item)
            if part is None:
                continue
            name, other = part.group(1), part.group(2)
            if m.group(1):
                if name in _PY_NAMES and (other or name in _PY_FULL):
                    modules[other or name] = _PY_FULL.get(name, name)
            elif m.group(2) in _PY_NAMES:
                for known in _PY_NAMES[m.group(2)] if name == "*" else (name,) if name in _PY_NAMES[m.group(2)] else ():
                    names[other or known] = known if module == "builtins" else module + "." + known
    edits: List[Edit] = []
    if modules:
        for m in re.finditer(r"(?<![\w.])(?:%s)(?=\.\w)" % "|".join(map(re.escape, modules)), code):
            full = modules[m.group()]
            edits.append((m.start(), m.end() + (full == "builtins"), "" if full == "builtins" else full, "" if full == "builtins" else full))
    if names:
        spans = iter(lines)
        begin, end = next(spans, (len(code), len(code)))
        for m in re.finditer(r"(?<![\w.])(?:%s)\b(?!\s*=[^=]|\s*:)" % "|".join(map(re.escape, names)), code):
            while m.start() >= end:
                begin, end = next(spans, (len(code), len(code) + 1))
            if m.start() < begin and not code[max(0, m.start() - 6):m.start()].rstrip(" ").endswith(("def", "class")):
                edits.append((m.start(), m.end(), names[m.group()], names[m.group()]))
    edits += _python_functions(code, modules, names)
    for m in _PY_GETATTR_RE.finditer(kept):
        if code[m.start()] == "g" and not keyword.iskeyword(m.group(3)):
            edits += [(m.start(), m.end(), "", ""), (*m.span(1), "." + m.group(3), "." + m.group(3))]
    edits += [(m.start(), m.end(), m.group(2), m.group(2)) for m in _PY_MODULE_RE.finditer(kept)
              if code[m.start()] == kept[m.start()] and not any(map(keyword.iskeyword, m.group(2).split(".")))]
    edits += [(m.start(), m.end(), "", "") for m in _PY_BUILTIN_RE.finditer(code)]
    edits += [(m.start(), m.end(), m.group(2) + "=" + m.group(3), m.group(2) + "=" + m.group(3))
              for m in _PY_KEYWORD_RE.finditer(kept) if code[m.start()] == "*" and not keyword.iskeyword(m.group(2))]
    for m in _PY_TRUTH_RE.finditer(code):
        if m.group(3):
            said = "shell=True" if m.group(3).startswith("shell") else "verify=False"
        else:
            said = m.group(2) or ("False" if m.group(5) == "True" else "True")
        edits.append((m.start(), m.end(), said, said))
    return edits


def _script_names(code: str, kept: str) -> List[Edit]:
    """The calls of child_process's exec and execSync with the module's name in front: cp.exec(x), run(x)."""
    if "child_process" not in kept:
        return []
    spaces: Set[str] = set()
    members: Set[str] = set()                               # this.cp, { cp: require(...) }
    names: Dict[str, str] = {}

    def keep(target: str, at: int, called: Optional[str]) -> None:
        if target[0] != "{":
            if called:
                names[target] = called
            else:
                (members if code[at - 1:at] == "." else spaces).add(target)
        elif not called:
            for item in target[1:-1].split(","):
                m = _JS_ITEM_RE.match(item)
                if m and m.group(1) == "default":
                    spaces.add(m.group(2) or "default")
                elif m:
                    names[m.group(2) or m.group(1)] = m.group(1)

    for m in _JS_IMPORT_RE.finditer(kept):
        if code[m.start()] != "i":
            continue                                        # said in a text
        listed = re.search(r"\{[^{}]*\}", m.group(1))
        if listed:
            keep(listed.group(), 0, None)
        for word in re.findall(r"[\w$]+", re.sub(r"\{[^{}]*\}|\*\s*as\b|\btype\b", " ", m.group(1))):
            spaces.add(word)
    for found in (_JS_HELD_RE, _JS_THEN_RE):
        for m in found.finditer(kept):
            if code[m.start(1)] == kept[m.start(1)]:
                keep(m.group(1), m.start(1), m.group(2) if found is _JS_HELD_RE else None)
    members.update(m.group(1) for m in _JS_PROPERTY_RE.finditer(kept) if code[m.start()] == kept[m.start()])
    if not (spaces or members or names):
        return []
    for m in _JS_HANDED_RE.finditer(code):
        source, called = m.group(2), m.group(3)
        if source in spaces:
            keep(m.group(1), m.start(1), called)
        elif source in names and not called:
            keep(m.group(1), m.start(1), names[source])
    edits: List[Edit] = []
    for m in _JS_CALLED_RE.finditer(code):
        name, space = m.group(1), m.group(2)
        if name:
            if name in names and _DEFINED_RE.search(code[max(0, m.start() - 12):m.start()]) is None:
                edits.append((m.start(), m.end(), *("child_process." + names[name],) * 2))
        elif space != "child_process" and space in (members if code[m.start() - 1:m.start()] == "." else spaces):
            chain = _CHAIN_RE.search(code, max(0, m.start() - 120), m.start())
            edits.append((chain.start() if chain else m.start(), m.end(), "child_process", "child_process"))
    return edits


def _script_functions(code: str, kept: str) -> List[Edit]:
    """const e = eval; e(x), and { createHash: h } = require("crypto")"""
    given = {m.group(1): "createHash" for m in _JS_HASH_RE.finditer(code)}
    given.update((m.group(1), m.group("called")) for m in _JS_GIVEN_RE.finditer(kept) if code[m.start()] == kept[m.start()])
    given.update((m.group(1), "eval") for m in _JS_TAKEN_RE.finditer(code))
    edits = [(m.start(), m.end(), m.group(1) + "(", m.group(1) + "(") for m in _REFLECT_RE.finditer(code)]
    if given:
        again = [m.groups() for m in _JS_AGAIN_RE.finditer(code)]
        for _ in range(3):                                          # b = a, and a = b = eval
            given.update((name, given[other]) for name, other in again if other in given and name not in given)
        edits += [(m.start(), m.end(), given[m.group()], given[m.group()]) for m in _JS_NAMED_CALL_RE.finditer(code)
                  if m.group() in given and _DEFINED_RE.search(code[max(0, m.start() - 12):m.start()].replace("new ", "")) is None]
    return edits


def _other_names(code: str, kept: str, lang: str) -> List[Edit]:
    """using P = System.Diagnostics.Process; P.Start(x)"""
    names: Dict[str, str] = {}
    lines: List[Tuple[int, int]] = []
    for m in _OTHER_NAMES[lang].finditer(kept):
        at = m.end() - len(m.group().lstrip())
        if code[at] != kept[at]:
            continue                                                # said in a text
        lines.append(m.span())
        if "full" in m.groupdict():
            names[m.group("other")] = m.group("full")
        else:
            for item in _IMPORTS_AS_RE.finditer(m.group()):
                names[item.group(2) or item.group(3)] = item.group(1)
    names = {other: full for other, full in names.items() if other not in (full, "_")}
    edits: List[Edit] = []
    at = 0
    for begin, end in lines + [(len(code), len(code))] if names else ():
        edits += [(m.start(), m.end(), names[m.group()], names[m.group()]) for m in _WORD_RE.finditer(code, at, begin) if m.group() in names]
        at = end
    return edits


def _java_names(code: str) -> List[Edit]:
    edits: List[Edit] = []
    if _STATIC_RUNTIME_RE.search(code):
        edits += [(m.start(), m.start(), "Runtime.", "Runtime.") for m in _BARE_RUNTIME_RE.finditer(code)]
    if "Runtime" in code:
        names = {m.group(1) or m.group(2) for m in _RUNTIME_RE.finditer(code)}
        full = "Runtime.getRuntime()"
        edits += [(m.start(), m.end(), full, full) for m in _RUNTIME_CALL_RE.finditer(code) if m.group(1) is None or m.group(1) in names]
    if _STATIC_DIGEST_RE.search(code):
        edits += [(m.start(), m.start(), "MessageDigest.", "MessageDigest.") for m in _BARE_INSTANCE_RE.finditer(code)]
    return edits


# a slash begins a pattern where a value must begin; $, and ?( and :[] are values, and 1 may be divided by 2 after them
_RUBY_VALUE_NEXT_RE = re.compile(r"(?<![$?:])(?<![$?:][^\w\s])(?<![$?:][^\w\s]{2})(?:[(,=\[|&;~{]|(?<!\w)!)\s*\Z")
_RUBY_DIVIDED_RE = re.compile(r"[\w)\]](?:/|\s+/(?=\s))")            # puts /a,/ gives a pattern to a call
_EVAL_RE = re.compile(r"\beval\b")
_RUBY_PERCENT_RE = re.compile(r"%[A-Za-z]?[^\w\s]")                 # %r{...} is a pattern too, and may go over lines


def _in_patterns(code: str) -> List[Tuple[int, int]]:
    """Ruby: where a pattern between slashes says "eval", and nothing in it is code. None when a pattern of the file may go
    over lines or is written in another way: what looks like the inside of one could then be code between two."""
    spans: List[Tuple[int, int]] = []
    lines = code.split("\n")
    if not any(line.find("/") >= 0 and _EVAL_RE.search(line, line.find("/"), line.rfind("/")) for line in lines) or _RUBY_PERCENT_RE.search(code):
        return spans
    begin = 0
    for text in lines:
        at = text.find("/")
        while at >= 0:
            end = _regex_literal_end(text, at) if _RUBY_VALUE_NEXT_RE.search(text, max(0, at - 40), at) else None
            if end is None and _RUBY_DIVIDED_RE.match(text, max(0, len(text[:at].rstrip()) - 1)) is None:
                return []
            if end and "#{" not in text[at:end]:
                spans.append((begin + at, begin + end))
            at = text.find("/", end or at + 1)
        begin += len(text) + 1
    return spans


def _named(text: "_Text", lang: str) -> List[Edit]:
    if lang in _COMMANDS or lang in ("json", "toml"):
        return []
    code, kept = text.code, text.kept
    edits = _values(text, lang)
    if lang in _JS:
        for m in _QUOTED_MEMBER_RE.finditer(kept):
            word = _LAST_WORD_RE.search(code[max(0, m.start() - 12):m.start()])
            if code[m.end() - 1] == "]" and (word is None or word.group() not in _OPEN_WORDS and word.group() not in _NO_CALL):
                edits.append((m.start(), m.end(), "." + m.group(2), "." + m.group(2)))
        for m in _QUOTED_KEY_RE.finditer(kept):
            if code[m.end() - 1] == "]":
                edits += [(m.start(), m.start(1), "", ""), (m.end(1), m.end(), "", "")]
        for m in _KEY_RE.finditer(kept):
            if code[m.start(1)] == m.group(1) and _WORDED_RE.match(kept, m.start(1)) is None:
                edits.append((m.start(1), m.end(), m.group(2), m.group(2)))
        for m in _SHORT_TRUTH_RE.finditer(code):
            edits.append((m.end() - 2, m.end(), *(("true", "false")[int(m.group(1))],) * 2))
        for m in _PLAIN_TEMPLATE_RE.finditer(kept):         # (what stands between two templates is no text: it shows as code)
            if code[m.start()] == "`" and m.group(1).strip() and not code[m.start(1):m.end(1)].strip() and \
                    _HOLE_ENDS_RE.match(m.group(1)) is None:
                edits += [(m.start(), m.start() + 1, "'", "'"), (m.end(), m.end() + 1, "'", "'")]
        edits += [(m.start(), m.end(), *(m.group(2) or m.group(4),) * 2) for m in _REQUIRED_RE.finditer(kept)
                  if code[m.start()] == kept[m.start()]]
        edits += [(m.start(), m.end(), "", "") for m in _CALL_OF_RE.finditer(code)]
        edits += _script_names(code, kept)
        edits += _script_functions(code, kept)
    if lang in _WITH_MEMBERS:
        for m in _CALLEE_RE.finditer(code):
            before = code[max(0, m.start() - 12):m.start()]
            if not before[-1:].isalnum() and before[-1:] not in ("_", "$", ")", "]") and _ASKS_RE.search(before) is None:
                edits.append((m.start(), m.end(), m.group(1), m.group(1)))
    for m in _LONE_TEXT_RE.finditer(kept):
        at = m.end(1)
        if code[at] == "(":
            edits += [(at, m.end(), "", ""), (m.start(4), m.end(4), "", "")]
    if lang == "python":
        edits += _python_names(code, kept)
    else:
        edits += [(m.end(1), m.end(), m.group(2), m.group(2)) for m in _TRUTH_RE.finditer(code)]
    if lang in _ON_JAVA:
        edits += _java_names(code)
    if lang in _OTHER_NAMES:
        edits += _other_names(code, kept, lang)
    if lang == "csharp" and _STATIC_PROCESS_RE.search(code):
        edits += [(m.start(), m.start(), "Process.", "Process.") for m in _BARE_START_RE.finditer(code)]
    if lang == "ruby":
        said = _in_patterns(code)
        for m in _RUBY_CALL_RE.finditer(code):
            if said and said[0][0] < m.start() < said[bisect.bisect_right(said, (m.start(), 0)) - 1][1]:
                continue                                    # a pattern that says "eval"
            edits.append((m.start(), m.end(), *("eval(" if m.group(1) else "",) * 2))
            if m.group(1):
                end = _ruby_call_ends(code, kept, m.end())
                edits.append((end, end, ")", ")"))
        edits += [(m.start(), m.end(), "eval(", "eval(") for m in _RUBY_SENT_RE.finditer(code)]
        held = {m.group(1) for m in _RUBY_KEPT_RE.finditer(code)}
        if held:
            edits += [(m.start(), m.end(), "eval(", "eval(") for m in _RUBY_CALLED_RE.finditer(code) if m.group(1) in held]
        given = {m.group(1) or m.group(2) for m in _RUBY_ALIAS_RE.finditer(code)}
        if given:
            edits += [(m.start(), m.end(), "eval(", "eval(") for m in re.finditer(r"(?<![\w.$:@])(\w+)\(", code) if m.group(1) in given]
    return edits


# ---------------------------------------------------------------------------
# The text with the edits made, and the way back
# ---------------------------------------------------------------------------

class _Text:
    """A file's views, each as one text, character for character beside each other; `back` leads to the file."""

    def __init__(self, sf: SourceFile) -> None:
        self.code, self.kept, self.raw = "\n".join(sf.code), "\n".join(sf.nocomment), "\n".join(sf.raw)
        lines = {i: line for i, line in sf.in_texts if len(line) == len(sf.nocomment[i])}
        self.whole = "\n".join([lines.get(i, line) for i, line in enumerate(sf.nocomment)]) if lines else self.kept               # (for the first step)
        self.steps: List[Tuple[List[int], List[int], List[int]]] = []
        self.cut = False                        # there was too much in it to follow all of it
        self.notes: Set[str] = set()            # "brief", "strange": what the report says of it (jh_values.Found)
        self.repeats: Dict[int, Set[int]] = {}  # lines whose command stands plainly in others, from 0 (jh_shell)
        self.name = sf.rel.replace("\\", "/").rpartition("/")[2]                                   # (a script knows its own name: $0)
        self.odd = sf.odd                       # (the bytes that are no letter)
        self.worked: List[int] = []             # where in the file a text was put that was worked out
        self.passing: Dict[int, bool] = {}      # where a command was put -> does it only come by there?
        self.keys: Dict[Tuple[int, int], Tuple[List[str], bool]] = {}      # from, to -> the keys that are put there, and do they only come by?
        self.elements = False if sf.rel.lower().endswith((".ts", ".mts", ".cts")) else None         # (<a>b</a> stands in a .tsx file only)

    def aligned(self) -> bool:
        return len(self.code) == len(self.kept) == len(self.raw)

    def make(self, edits: List[Edit]) -> None:
        # of two edits at one place the one that leaves less counts: `x  .y` loses its space, it does not keep one
        edits.sort(key=lambda e: (e[0], -(e[1] - e[0]), len(e[2])))
        code: List[str] = []
        kept: List[str] = []
        raw: List[str] = []
        now: List[int] = []
        was: List[int] = []
        ends: List[int] = []
        said: List[Tuple[int, int, str]] = []   # the comments inside the statement being written, each with its place
        size = at = 0

        def put(in_code: str, in_kept: str, in_raw: str) -> None:
            nonlocal size
            code.append(in_code)
            kept.append(in_kept)
            raw.append(in_raw)
            size += len(in_code)

        def copy(a: int, b: int) -> None:
            if a < b:
                now.append(size)
                was.append(a)
                ends.append(b)
                put(self.code[a:b], self.kept[a:b], self.raw[a:b])

        def say() -> None:
            for a, b, text in said:
                put("  ", "  ", "  ")
                now.append(size)
                was.append(a)
                ends.append(b)
                put(" " * len(text), " " * len(text), text)
            said.clear()

        for a, b, in_code, in_kept in edits:
            if a < at:
                continue                        # inside the piece before it
            if said:
                end = self.code.find("\n", at, a)
                if end >= 0:
                    copy(at, end)
                    say()
                    at = end
            copy(at, a)
            dropped = self.raw[a:b]
            if dropped != self.kept[a:b] and not dropped.isspace():
                begin = a
                for line in dropped.split("\n"):
                    if line.strip():
                        said.append((begin + len(line) - len(line.lstrip()), begin + len(line), " ".join(line.split())))
                    begin += len(line) + 1
            if said and "\n" in in_code:
                say()
            put(in_code, in_kept, in_kept)
            at = b
        if said:
            end = self.code.find("\n", at)
            end = end if end >= 0 else len(self.code)
            copy(at, end)
            say()
            at = end
        copy(at, len(self.code))
        self.code, self.kept, self.raw = "".join(code), "".join(kept), "".join(raw)
        self.steps.append((now, was, ends))

    def back(self, offset: int) -> int:
        """Where the character at `offset` stands in the file; one that was put in stands where what it replaces began."""
        for now, was, ends in reversed(self.steps):
            i = max(0, bisect.bisect_right(now, offset) - 1)
            offset = min(was[i] + max(0, offset - now[i]), ends[i]) if now else 0
        return offset


def _line_starts(text: str) -> List[int]:
    starts = [0]
    i = text.find("\n")
    while i >= 0:
        starts.append(i + 1)
        i = text.find("\n", i + 1)
    return starts


class _Levels:
    """The brackets, commas and semicolons of a line by how deep they stand, read once: where does what begins here end?"""

    def __init__(self, code: str) -> None:
        self._size, self._at, self._deep = len(code), [], [0]                       # type: int, List[int], List[int]
        self._closing: Dict[int, List[int]] = {}                # how deep it is behind the bracket -> where such brackets stand
        self._between: Dict[int, List[int]] = {}
        depth = 0
        for m in _MARK_RE.finditer(code):
            c, at = m.group(), m.start()
            if c in ",;":
                self._between.setdefault(depth, []).append(at)
                continue
            depth += 1 if c in "([{" else -1
            if c in ")]}":
                self._closing.setdefault(depth, []).append(at)
            self._at.append(at)
            self._deep.append(depth)

    def end(self, begin: int) -> int:
        """Behind the bracket that closes the first one opened from `begin` on, or before the mark that ends an argument."""
        depth = self._deep[bisect.bisect_left(self._at, begin)]
        return min(_from(self._closing.get(depth), begin, self._size - 1) + 1, _from(self._closing.get(depth - 1), begin, self._size),
                   _from(self._between.get(depth), begin, self._size))


def _from(places: Optional[List[int]], begin: int, other: int) -> int:
    i = bisect.bisect_left(places, begin) if places else 0
    return places[i] if places and i < len(places) else other


_PIECE_RE = re.compile(r"(['\"`])((?:(?!\1)[^\\\n]|\\.)+)\1")


def _with_dollars(text: str) -> str:
    """As it stands in the file: jh_shell.as_dash_reads puts a sign for a $ that is a letter"""
    return text.replace(A_DOLLAR, "$")


class Plain:
    """A program in the plain layout: `source` holds its views, `fresh` says which of its lines the file does not hold as
    they are, and place() and extent() lead back to the file. `lines` belong to a file that was written anew before `text`
    was made of it: where each line of `sf` stands in the file."""

    def __init__(self, first: SourceFile, sf: SourceFile, text: Optional[_Text], lines: Optional[List[Line]] = None,
                 cut: bool = False, notes: FrozenSet[str] = frozenset()) -> None:
        self._text, self._lines, self._first = text, lines, first
        self.cut, self.notes = cut, notes       # something was left out; what the report says of the file
        self.repeats: Dict[int, Set[int]] = {}  # lines whose command stands plainly in others (all lines of the file, from 1)
        self._levels: Dict[int, _Levels] = {}
        self._gaps: Dict[int, List[Tuple[int, int]]] = {}
        self._passing: List[Tuple[int, bool]] = []              # line of the file, and does a command only come by there?
        self._file = _line_starts("\n".join(sf.raw)) if text else []
        self._home = _line_starts(first.text) if lines is not None else []
        if text is None:
            self.source = replace(sf, plain=True, text=_with_dollars(sf.text), raw=[_with_dollars(line) for line in sf.raw])
            self._starts: List[int] = []
            origin = list(range(len(sf.code)))
        else:
            raw = _with_dollars(text.raw).split("\n")
            self.source = replace(sf, text="\n".join(raw), raw=raw, code=text.code.split("\n"), nocomment=text.kept.split("\n"),
                                  comments=[""] * len(raw), plain=True)
            self._starts = _line_starts(text.code)
            begins = [text.back(s) for s in self._starts]
            origin = [self._line_of(at) - 1 for at in begins]
            if text.worked:
                self.source.worked_out = frozenset(bisect.bisect_right(begins, at) - 1 for at in text.worked)
            self._passing = [(self._line_of(at) if lines is None else self._home_line(lines[self._line_of(at) - 1][1]), by) for at, by in text.passing.items()]
        if lines is not None:
            origin = [self._home_line(lines[o][1]) - 1 for o in origin]
        for line, others in (text.repeats if text is not None else {}).items():
            here, *there = (self._home_line(lines[o][1]) if lines is not None else o + 1 for o in (line, *others))
            self.repeats.setdefault(here, set()).update(there)
        same = first.lang == self.source.lang and first.kinds == self.source.kinds
        kept = self.source.nocomment
        if lines is None:
            self.fresh = [not (same and c == first.code[o] and k == first.nocomment[o])
                          for c, k, o in zip(self.source.code, kept, origin)]
        else:                                   # written anew: a line may stand further in, and that is no news
            self.fresh = [bool(k) and not (same and k.strip() == first.nocomment[o].strip()) for k, o in zip(kept, origin)]
        # a check that reads the file as a whole also sees how far in a line stands, and what a comment behind it hides
        self.news = any(self.fresh) or lines is not None and self.source.raw != [line.rstrip() for line in first.raw]
        comments = first.comments if lines is not None else sf.comments
        if comments and (text is not None or lines is not None):    # what a comment says stays with the statement it stands in
            self.source.comments[:] = [
                " ".join(c for c in comments[o:max(origin[line + 1] if line + 1 < len(origin) else len(comments), o + 1)] if c)
                for line, o in enumerate(origin)]

    def _line_of(self, offset: int) -> int:
        return bisect.bisect_right(self._file, offset)

    def _home_line(self, offset: int) -> int:
        return bisect.bisect_right(self._home, offset)

    def place(self, line: int, column: int = 1) -> Tuple[int, int]:
        """The line and column in the file of what stands at `line` and `column` here."""
        line, column = self._before(line, column)
        if self._lines is None or not 0 < line <= len(self._lines):
            return line, column
        begin = self._lines[line - 1][1]
        found = self._home_line(begin)
        return found, begin - self._home[found - 1] + 1

    def holds(self, first: int, last: int, said: str) -> bool:
        """Does the file say this itself, on these lines of it?"""
        return any(said in line for line in self._first.raw[first - 1:last]) or said in "\n".join(self._first.raw[first - 1:last])

    def says_once(self, first: int, last: int, said: str, line: str) -> bool:
        """Do these lines of the file say this in plain words, as often as `line` does, which was made of them?"""
        text = "\n".join(self._first.raw[first - 1:last])
        times = text.count(said)
        return times >= line.count(said) if times else command_in(said) != "" and says_already(command_in(said), text)

    def reach(self, line: int) -> Tuple[int, int]:
        """The first and the last line in the file of the statement on `line` here, with all of the text that it may end with"""
        first, last = self.extent(line)
        return first, max(last, self.place(line + 1)[0] - 1 if line < len(self.source.raw) else len(self._first.raw))

    def most_like(self, first: int, last: int, said: str, taken: AbstractSet[int]) -> Optional[int]:
        """Of the lines first to last of the file the one that holds most of what is said, put together out of them, but for those that are taken. (Every
        eight signs of it are looked for)"""
        pieces = {said[i:i + 8] for i in range(max(1, min(len(said), 400) - 7))}
        free = [n for n in range(first, min(last, first + 400) + 1) if n not in taken and self._first.nocomment[n - 1].strip()]
        return max(free, key=lambda n: (sum(piece in self._first.raw[n - 1] for piece in pieces), -n), default=None)

    def made_here(self, first: int, last: int) -> bool:
        """Is a command put together on these lines of the file? Not when it only comes by there, whole"""
        told = [comes_by for line, comes_by in self._passing if first <= line <= last]
        return not told or not all(told)

    def says_where(self, first: int, last: int, said: str) -> str:
        """For the report, of a value that is not written on these lines: where in the file it stands"""
        if not said or self.holds(first, last, said):
            return ""
        alone = re.compile(r"(?<![^\s\"'`=:>(,])%s(?![^\s\"'`;,)<])" % re.escape(said))         # (and not in the middle of another text)
        at = next((i for i, line in enumerate(self._first.raw, 1) if said in line and alone.search(line)), 0) or \
            next((i for i, line in enumerate(self._first.raw, 1) if said in line), 0)
        return f" The value itself stands on line {at}." if at else " The value is put together out of texts in this file."

    def span(self, line: int, start: int, end: int) -> Tuple[int, int]:
        """The first and the last line in the file of the text from `start` to `end` on `line` here."""
        if self._lines is not None:             # written anew: known to the entry, not to the character
            return self.extent(line)
        view = self.source.nocomment[line - 1] if 0 < line <= len(self.source.nocomment) else ""
        if end > start + 1 and view[end - 1:end].isspace():
            if line not in self._gaps:
                self._gaps[line] = [m.span() for m in _GAP_RE.finditer(view)]
            gaps = self._gaps[line]
            end = max(start + 1, gaps[bisect.bisect_right(gaps, (end - 1, len(view))) - 1][0])
        first = self.place(line, start + 1)[0]
        return first, max(first, self.place(line, end)[0])

    def call(self, line: int, column: int) -> Tuple[int, int]:
        """The first and the last line in the file of the call, or the argument, that begins at `column` of `line` here."""
        if line not in self._levels:
            self._levels[line] = _Levels(self.source.code[line - 1] if 0 < line <= len(self.source.code) else "")
        end = self._levels[line].end(column - 1)
        return self.span(line, column - 1, max(column, end))

    def _before(self, line: int, column: int = 1) -> Tuple[int, int]:
        """The line and column in the text that `text` was made of."""
        if self._text is None or not 0 < line <= len(self._starts):
            return line, column
        view, raw = self.source.nocomment[line - 1], self.source.raw[line - 1]
        at = min(max(0, column - 1), len(view))
        while at < len(view) and view[at].isspace() and raw[at:at + 1].isspace():      # (a comment has a place of its own)
            at += 1
        offset = self._text.back(self._starts[line - 1] + (at if at < len(view) else 0))
        found = self._line_of(offset)
        return found, offset - self._file[found - 1] + 1

    def extent(self, line: int) -> Tuple[int, int]:
        """The first and the last line in the file of the statement that stands on `line` here."""
        first = last = line
        if self._text is not None and 0 < line <= len(self._starts):
            first = self._before(line)[0]
            last = max(first, self._before(line, len(self.source.nocomment[line - 1].rstrip()))[0])
        if self._lines is None or not 0 < first <= last <= len(self._lines):
            return first, last
        begin = self._home_line(self._lines[first - 1][1])
        return begin, max(begin, self._home_line(self._lines[last - 1][2]))


def _written_anew(sf: SourceFile, lines: List[Line]) -> SourceFile:
    text = "\n".join(line for line, _, _ in lines)
    code, nocomment, comments = sanitize(text, sf.lang)
    kinds = tuple(sorted({*detect_kinds(sf.rel, text, sf.lang), *sf.kinds}))
    return _with_scripts(replace(sf, kinds=kinds, text=text, raw=text.split("\n"), code=code, nocomment=nocomment,
                                 comments=comments))


_YAML_KEY_RE = re.compile(r"[ -]*(?![ -])(?:\"(?:[^\"\\]|\\.)*\"|'(?:[^']|'')*'|[^\s\"'][^:]*(?::(?!\s)[^:]*)*):(?=\s|\Z)")
_YAML_DASHES_RE = re.compile(r"[ ]*(?:-[ ]+)*")
_YAML_TEXT_RE = re.compile(r"(?:\A|[:-])[ ]+(?:[&!]\S*[ ]+)*[|>][-+0-9]*[ ]*\Z|\A[|>][-+0-9]*[ ]*\Z")


_GOES_ON_RE = re.compile(r"(?<!\\)(?:\\\\)*\\\Z")                       # a line that ends in a backslash


def _scripts(lang: str, raw: List[str], code: List[str], nocomment: List[str], whole: bool = False) -> List[Tuple[int, int]]:
    """Where the texts of a YAML file (under | and >), the here-documents of a Dockerfile and the longer lines of a makefile's recipes stand: first line, and end.
    `whole`: and the instructions of a Dockerfile themselves, and every line of a recipe"""
    out: List[Tuple[int, int]] = []
    at = 0
    if lang == "docker":
        text = "\n".join(raw)
        starts = _line_starts(text)
        out += [(bisect.bisect_right(starts, a) - 1, bisect.bisect_right(starts, b) - 1) for a, b, _ in documents_in(text)]
        at = len(raw)
    while at < len(raw):
        line, at = nocomment[at], at + 1
        if lang == "make":
            first = at - 1
            while at < len(raw) and _GOES_ON_RE.search(raw[at - 1]):
                at += 1
            if at > first + 1 - whole and (raw[first][:1] == "\t" or ";" in line):
                out.append((first, at))
        elif _YAML_TEXT_RE.search(line):
            base = len(_YAML_DASHES_RE.match(line).group()) if _YAML_KEY_RE.match(line) else len(line) - len(line.lstrip(" "))
            first = at
            while at < len(raw) and (not raw[at].strip() or len(raw[at]) - len(raw[at].lstrip(" ")) > base):
                at += 1
            out.append((first, at))
    if whole and lang == "docker":
        inside = {i for a, b in out for i in range(a, b + 1)}
        at = 0
        while at < len(raw):
            first, at = at, at + 1
            if first not in inside and raw[first].strip() and raw[first].lstrip()[0] != "#":
                while at < len(raw) and at not in inside and (_GOES_ON_RE.search(raw[at - 1].rstrip()) or at > first + 1 and raw[at - 1].lstrip()[:1] in ("", "#")):
                    at += 1                                     # (a remark or an empty line in between ends nothing)
                out.append((first, at))
    return out


_ONE_SHELL_RE = re.compile(r"(?m)^[^\n#:=]*\.ONESHELL\b[^\n:=]*:")


def _in_one_shell(found: List[Tuple[int, int]], raw: List[str]) -> List[Tuple[int, int]]:
    """The lines of each recipe together, as one shell gets them where a makefile asks for that. (Between them there can be empty lines, and remarks of the makefile's own)"""
    out: List[Tuple[int, int]] = []
    for first, end in found:
        if out and raw[first][:1] == "\t" and all(line[:1] == "#" or not line.strip() for line in raw[out[-1][1]:first]):
            first = out.pop()[0]
        out.append((first, end))
    return out


def _blocks(sf: SourceFile) -> Iterator[Tuple[int, List[int], List[str]]]:
    """The scripts of a file: the line each begins on (from 0), how far each of its lines is set in, and the lines without that"""
    if sf.lang == "shell":
        yield 0, [0] * len(sf.raw), sf.raw
        return
    texts = set(_scripts(sf.lang, sf.raw, sf.code, sf.nocomment)) if sf.lang == "docker" else ()
    found = _scripts(sf.lang, sf.raw, sf.code, sf.nocomment, True)
    for first, end in _in_one_shell(found, sf.raw) if sf.lang == "make" and _ONE_SHELL_RE.search(sf.text) is not None else found:
        lead = min((len(line) - len(line.lstrip()) for line in sf.raw[first:end] if line.strip()), default=0)
        leads = [len(line[:1].strip(" ")) - len(line[:1].strip()) if sf.lang == "make" else lead for line in sf.raw[first:end]]    # (make takes one tab off)
        lines = [line[far:] for line, far in zip(sf.raw[first:end], leads)]
        if sf.lang == "docker" and (first, end) not in texts:       # (in an instruction, a line that begins with a # is none to the shell)
            lines = ["" if line.lstrip()[:1] == "#" else line for line in lines]
        elif sf.lang == "make" and end > first + 1:                 # (nor one of the makefile itself)
            lines = ["" if line[:1] == "#" and not far and n and not _GOES_ON_RE.search(sf.raw[first + n - 1]) else line for n, (line, far) in enumerate(zip(lines, leads))]
        yield first, leads, lines


class Quoted:
    """The quoted texts in the scripts of a file that do not end on the line they begin on, for a reader that is given a line alone: 'a<line end>echo ' ends in
    the middle of the second one, and no echo stands there"""

    def __init__(self, sf: SourceFile) -> None:
        # of a line, from 1, as each shell reads it: where each such text ends, on which line it begins, and where on that; and its remarks
        self._ends: List[Dict[int, List[Tuple[int, int, int]]]] = [{} for _ in range(4)]
        self._remarks: List[Dict[int, List[Tuple[int, int]]]] = [{} for _ in range(4)]
        self._rows: List[Set[int]] = []
        if sf.lang not in ("shell", "docker", "yaml", "make"):
            return
        from jh_shell import texts_in
        for first, leads, raw in _blocks(sf):
            text = "\n".join(raw)
            starts, held = _line_starts(text), []                   # type: List[int], List[Set[int]]
            for n, (nests, rows, remarks) in enumerate(texts_in(text)):
                for a, b in nests:
                    begins, ends = bisect.bisect_right(starts, a) - 1, bisect.bisect_right(starts, min(b, len(text)) - 1) - 1
                    if ends > begins or len(raw[ends]) > 2000:      # (of a very long line a reader is given pieces)
                        self._ends[n].setdefault(first + ends + 1, []).append((b - starts[ends] + leads[ends], first + begins + 1, a - starts[begins] + leads[begins]))
                for a, b in remarks:
                    line = bisect.bisect_right(starts, a) - 1
                    self._remarks[n].setdefault(first + line + 1, []).append((a - starts[line] + leads[line], b - starts[line] + leads[line]))
                lines = {k for a, b in rows for k in range(bisect.bisect_right(starts, a) - 1, bisect.bisect_left(starts, b))}
                for a, b in nests:                                  # (cat <<E, and on the next lines $(, a command, and the ) to it)
                    if text[a] == "`" or text.startswith("$(", a) and not text.startswith("$((", a):
                        lines.difference_update(range(bisect.bisect_right(starts, a), bisect.bisect_right(starts, min(b, len(text)) - 1)))
                held.append({first + k + 1 for k in lines})
            self._rows.append(set.intersection(*held))
        for one in self._ends:
            for some in one.values():
                some.sort()

    def rows(self) -> Set[int]:
        """The lines, from 1, that belong to a here-document, whatever shell reads them"""
        return set().union(*self._rows)

    def cut(self, idx: int, since: int, line: str, at: int) -> List[str]:
        """`line`, which begins at the place `since` of that line of the file: with other letters for what belongs to a text that begins before it and ends in it, in
        front of `at`. As each shell reads it; and not where it is a remark that stands there"""
        out = []
        for ends, remarks in zip(self._ends, self._remarks):
            some = ends.get(idx, [])
            for k in range(bisect.bisect_right(some, (since + at + 1,)) - 1, -1, -1):
                end, begins, a = some[k]
                if end <= since:
                    break
                if begins < idx or a < since:
                    if not any(end <= b < since + at < c for b, c in remarks.get(idx, ())):
                        out.append("x" * (end - since) + line[end - since:])
                    break
        return out


_DOUBLED = "\U0010ff06"                                          # stands for the first of the two $ that a makefile writes for one


def _with_toml_scripts(sf: SourceFile) -> SourceFile:
    """_with_scripts() of a TOML file: a # in a text over several lines begins no comment there, but it can for the shell that is given the text"""
    from jh_shell import toml_scripts
    text, starts, code, nocomment, in_texts = sf.text, _line_starts(sf.text), list(sf.code), list(sf.nocomment), []    # type: str, List[int], List[str], List[str], List[Tuple[int, str]]
    for script, places in toml_scripts(text):
        if "#" not in script:
            continue
        rows, seen, (a, b) = script.split("\n"), sanitize(script, "shell"), (places[0], places[-1])
        inner = with_all_code(replace(sf, rel="a.sh", fs_rel="a.sh", lang="shell", kinds=(), text=script, raw=rows, code=seen[0], nocomment=seen[1], comments=seen[2]))
        first = bisect.bisect_right(starts, a) - 1
        for view, shown in ((code, inner.code), (nocomment, inner.nocomment)):
            letters = [c if c == "\n" else " " for c in text[a:b]]
            for k, c in enumerate("\n".join(line.ljust(len(row)) for line, row in zip(shown, rows))):
                if c not in " \n":
                    letters[places[k] - a:places[k + 1] - a] = text[places[k]:places[k + 1]]
            for i, line in enumerate("".join(letters).split("\n"), first):
                lead = " " * (a - starts[first]) if i == first else ""
                view[i] = _either(view[i].ljust(len(sf.raw[i])), (lead + line).ljust(len(sf.raw[i])))
        begins = _line_starts(script)
        in_texts += [(i, sf.raw[i]) for i in sorted({bisect.bisect_right(starts, places[begins[n]]) - 1 for n, _ in inner.in_texts})]
    return replace(sf, code=code, nocomment=nocomment, in_texts=tuple(in_texts))


def _with_scripts(sf: SourceFile) -> SourceFile:
    """`sf` with its texts read as the shell reads a script: a # in the middle of a quoted text begins no comment."""
    if sf.lang not in ("yaml", "docker", "make", "toml") or "#" not in sf.text:
        return sf
    if sf.lang == "toml":
        return _with_toml_scripts(sf)
    code, nocomment, in_texts = list(sf.code), list(sf.nocomment), []              # type: List[str], List[str], List[Tuple[int, str]]
    for first, leads, raw in _blocks(sf):
        cut = [i for i in range(first, first + len(raw)) if sf.nocomment[i].rstrip() != sf.raw[i].rstrip()]
        if not cut:
            continue
        if sf.lang == "make":
            raw = [line.replace("$$", _DOUBLED + "$") for line in raw]
        views = sanitize("\n".join(raw), "shell")
        inner = with_all_code(replace(sf, rel="a.sh", fs_rel="a.sh", lang="shell", kinds=(), text="\n".join(raw), raw=raw,
                                      code=views[0], nocomment=views[1], comments=views[2]))
        for i in cut:
            pad, size = sf.raw[i][:leads[i - first]], len(sf.raw[i])
            code[i] = _either(code[i].ljust(size), (pad + inner.code[i - first].replace(_DOUBLED, "$")).ljust(size))
            nocomment[i] = _either(nocomment[i].ljust(size), (pad + inner.nocomment[i - first].replace(_DOUBLED, "$")).ljust(size))
        in_texts += [(first + n, sf.raw[first + n][:leads[n]] + line.replace(_DOUBLED, "$")) for n, line in inner.in_texts]
    if code == sf.code and nocomment == sf.nocomment and not in_texts:
        return sf
    return replace(sf, code=code, nocomment=nocomment, in_texts=tuple(in_texts))


def _entry_ends(raw: str) -> Set[int]:
    """The line ends of a YAML file that no command goes on over: behind them another entry begins, or a text."""
    lines = raw.split("\n")
    leads = [len(line) - len(line.lstrip(" ")) if line.strip() else -1 for line in lines]
    follows, after = [-1] * len(lines), -1                      # how far in the next line with something on it stands
    for i in range(len(lines) - 1, -1, -1):
        follows[i] = after
        after = leads[i] if leads[i] >= 0 else after
    ends: Set[int] = set()
    at, base, in_text = 0, -1, False                            # base: how far in the entry stands that the line belongs to
    for line, lead, follow in zip(lines, leads, follows):
        at += len(line) + 1
        if lead >= 0 and not (in_text and lead > base):
            base = len(_YAML_DASHES_RE.match(line).group()) if _YAML_KEY_RE.match(line) else lead
            in_text = _YAML_TEXT_RE.search(line) is not None
            if in_text:
                ends.add(at - 1)
        if follow <= base:
            ends.add(at - 1)
    return ends


def _here_ends(text: _Text) -> Set[int]:
    """The line ends in front of the line that ends a here-document of a Dockerfile: Docker joins nothing to that line."""
    raw = text.raw.split("\n")
    starts = _line_starts(text.raw)
    return {starts[end] - 1 for _, end in _scripts("docker", raw, text.code.split("\n"), text.kept.split("\n"))}


_ROUND_IT_RE = re.compile(r"\s*\)(?=\s*[()])")


# what nobody sees on a screen: it was written as \ufeff, and is no character hidden in the file
_FIRST_OF_SCRIPT_RE = re.compile(r"(?m)^[ \t]*(#![ \t]*/[^\n]*)")
_UNSEEN_RE = re.compile("[\x01-\x1f\x7f-\xa0\xad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b-\u180e\u2000-\u200f\u2028-\u202f\u205f-\u206f\u3000\u3164"
                        "\ud800-\udfff\ufe00-\ufe0f\ufeff\uffa0\ufff0-\ufffb\U0001d173-\U0001d17a\U000e0000-\U000e0fff]")


def _written(said: str) -> Tuple[str, str]:
    """A text as one string of its own, in the code view and in the others."""
    quote = "'" if '"' in said and "'" not in said else '"'
    in_a_line = said.replace("\n", "\\n") if "\n" in said else ""
    line_end = "\\n " if in_a_line and any(not stands_in(one, in_a_line) for _, _, one in commands_in(said)) else "\\n"        # (a\ncurl holds the word ncurl to a rule)
    for a, b in (("\\", "\\\\"), ("\n", line_end), ("\r", "\\r"), ("\0", "\\0"), (quote, "\\" + quote)):
        said = said.replace(a, b)
    said = _UNSEEN_RE.sub(lambda m: "\\u%04x" % ord(m.group()) if m.group() <= "\uffff" else "\\U%08x" % ord(m.group()), said)
    return quote + " " * len(said) + quote, quote + said + quote


_SQL_TEXT_RE = re.compile(r"\b(?:select\b.{0,1000}?\bfrom|insert\s+into|update\s+[\w.\"`]{1,200}\s+set|delete\s+from)\b", re.I | re.S)
_QUERIES_RE = re.compile(r"(?<!\w)(?:execute|executemany|query|raw)\s{0,9}\(\s{0,99}\Z", re.I)
_BEGINS_A_TEXT_RE = re.compile(r"(?:[fFrRbBuU]{1,2}(?=[\"']))?[\"'`]")
_PUT_IN_RE = re.compile(r"[$#]\{|\$\w|\{\w|%s|%\(")
_NAMES_IN_IT_RE = re.compile(r"(?<![\w\"'`])[^\W\d]\w*(?![\w\"'`])")


def _is_a_query(text: "_Text", a: int, b: int) -> bool:
    """SQL that something is put into: what JH104 tells of, whatever it is that is put in this time"""
    if not _SQL_TEXT_RE.search(text.kept, a, b) and not (_BEGINS_A_TEXT_RE.match(text.kept, a) and _QUERIES_RE.search(text.code, max(0, a - 120), a)):
        return False
    if text.kept[a:a + 1] == "`" and a and (text.code[a - 1].isalnum() or text.code[a - 1] in "_$)]>"):              # (sql`... ${x}`: a parameter)
        return False
    return _PUT_IN_RE.search(text.kept, a, b) is not None or _NAMES_IN_IT_RE.search(text.code, a, b) is not None    # (and not "a" + "b")


# in front of a text, or with one more word between: a rule asks what such a name gets
_FOR_A_SECRET_RE = re.compile(r"(?i:pass|pwd|secret|token|key|auth|credential|bearer|cookie|sig)[\w$.-]{0,60}\W{0,16}(?:[\w$]{1,40}\W{0,8})?\Z")
_GIVES_A_KEY_RE = re.compile(r"(?:pass(?:word|wd|phrase)?|pwd|secret|token|key|credentials?)[\"'`\\]{0,2}\s{0,9}(?:=>?|:|\bby\b)\s{0,9}[EN]?\\?[\"'][^\"'\s\\]{6}", re.I)
_FETCHES_RE = re.compile(r"\b(?:curl|wget)\b", re.I)


def _in_a_query(text: "_Text", a: int, b: int, lang: str) -> bool:
    """`... where id = '${this.id}'`, "... where id = '" + this.id + "'": is this what is put into SQL?"""
    before, behind, sign = text.kept[max(0, a - 40):a].rstrip()[-1:], text.kept[b:b + 40].lstrip()[:1], "." if lang == "php" else "+"
    if not (before == "{" and behind == "}" or sign in (before, behind)):
        return False
    begin, end = text.code.rfind(";", max(0, a - 4000), a) + 1 or max(0, a - 4000), text.code.find(";", b, b + 4000)
    around = text.kept[begin:end if end >= 0 else b + 4000]
    return _SQL_TEXT_RE.search(around) is not None and _FETCHES_RE.search(around) is None


def _scripts_kept(text: "_Text") -> str:
    """The text without its comments, but with the #!/bin/sh that a script in a YAML or TOML file begins with: that says that it is one"""
    kept, at, out = text.whole, 0, []                               # type: str, int, List[str]
    for m in _FIRST_OF_SCRIPT_RE.finditer(text.raw) if "#!" in text.raw and text.aligned() else ():
        if kept[m.start(1):m.end(1)].isspace():
            out += [kept[at:m.start(1)], m.group(1)]
            at = m.end(1)
    return "".join(out) + kept[at:]


@functools.lru_cache(maxsize=1)
def _hidden_in_python(text: str) -> Any:
    """What a Python file hides. (_still_python lays one out more than once.)"""
    from jh_values import in_python
    return in_python(text)


_FIRST_LINE_RE = re.compile(r"#![^\n]*")


def _stand_there(kept: str, a: int, b: int, said: str) -> bool:
    """Has a text over several lines of the file (from a to b, or below <<~A as far as the line A) all the commands of `said` as soon as those lines are one that
    a shell joins? Then that is done there (_over_lines), and each of them is told of in its own line"""
    here = _HERE_TEXT_RE.fullmatch(kept, a, b)
    begin = kept.find("\n", b) if here is not None else -1
    end = re.compile(r"(?m)^[ \t]*%s\b" % here.group(2)).search(kept, begin + 1) if here is not None and begin >= 0 else None
    there = kept[begin:end.start()] if end is not None else kept[a:b]
    asked, plain = ([" ".join(piece.split()) for _, _, piece in found] for found in (commands_in(said), _in_one_line(there) if "\n" in there else []))
    return bool(asked) and asked == plain and set(keys_in(said)) <= set(keys_in(there))


def _worked_out(text: "_Text", lang: str) -> List[Edit]:
    """Step nought: the calls and the texts that are put together while the program runs, as what they come to (jh_values).
    (A reader is loaded with the first file that needs it: a scan of a few files, or a hook, begins twice as fast.)"""
    if lang in _COMMANDS or lang in ("json", "toml"):
        from jh_shell import in_data, in_shell
        kept = _scripts_kept(text) if lang in ("yaml", "toml") else text.whole
        first = _FIRST_LINE_RE.match(text.raw) if lang == "shell" else None
        if first is not None:                                       # (#!/bin/sh is a remark, and says how the rest is read)
            kept = first.group() + kept[first.end():]
        some, whole = in_shell(kept, lang, None, text.name, text.notes, text.repeats) if lang in _COMMANDS else in_data(kept, lang, text.notes)
        most = max(MOST_SAID, 2 * len(kept))
        shown = [one for one, size in zip(some, itertools.accumulate(len(said) for _, _, said in some)) if size <= most]
        text.cut = text.cut or not whole or len(shown) < len(some)
        for i, (a, b, said) in enumerate(shown):                    # (what stands there plainly, over several lines too, is still to be seen)
            plain = commands_in(text.kept[a:b].replace("\\\n", "")) if a < b else []
            if plain and not commands_in(said):
                shown[i] = (a, b, " ; ".join([said, *(piece for _, _, piece in plain)]))
        return [(a, b, said, said) for a, b, said in shown]
    if lang == "python":
        found = _hidden_in_python(text.raw)
    elif lang in ("js", "ts"):
        from jh_values import in_script
        found = in_script(text.raw, lang == "ts", text.elements)
    elif lang in ("vue", "svelte"):
        from jh_values import in_page
        found = in_page(text.raw)
    elif lang in ("php", "ruby"):
        from jh_words import in_words
        found = in_words(text.raw, lang, text.odd if text.raw.count("\ufffd") == len(text.odd) else ())
    else:
        return []
    text.cut = text.cut or not found.whole
    text.notes.update(["brief"] * found.brief + ["strange"] * found.strange)
    handed_on = "(*_)" if lang == "python" else "(_)"
    edits: List[Edit] = []
    for a, b, name, handed in found.calls:
        while not handed and (around := _ROUND_IT_RE.match(text.code, b)) and text.code[:a].rstrip()[-1:] == "(":       # (eval if a else b)(x)
            a, b = len(text.code[:a].rstrip()) - 1, around.end()
        edits.append((a, b, *(name + handed_on * handed,) * 2))
    calls = sorted((a, b) for a, b, _, _ in edits)
    ends = list(itertools.accumulate((b for _, b in reversed(calls)), min))[::-1]                   # the first end of those from here on

    def around_a_call(a: int, b: int) -> bool:                      # (f { |n| eval(n) } is not written as what f gives)
        i = bisect.bisect_left(calls, (a, a))
        return i < len(calls) and ends[i] <= b
    queries = {(a, b) for a, b, _ in found.texts if a < b and _is_a_query(text, a, b)}
    either = {"python": " or ", "ruby": " || "}.get(lang, " ?? ")
    left, last = max(MOST_SAID, 2 * len(text.raw)), 0
    crowded = sum(len(said) for _, _, said in found.texts) > left
    written: Set[str] = set()                                       # the long ones that stand there already and of which no rule tells by itself
    exact = functools.lru_cache(maxsize=None)(lambda said: looks(said)[1])
    telling = sorted({(a, b) for a, b, said in found.texts if exact(said)})
    before = list(itertools.accumulate((b for _, b in reversed(telling)), min))[::-1]
    over = 0                                                        # so far reaches the last one that a rule tells of
    # (t += "s" + "h": "sh", and all that t is by then. The one that a rule tells of stands there; and a silent one never covers a telling one)
    for a, b, said in sorted(found.texts, key=lambda one: (one[0], -one[1], not exact(one[2]))):
        i = bisect.bisect_left(telling, (a, a))
        if a < b and exact(said) and _stand_there(text.kept, a, b, said):
            continue
        if a < b and (b <= over or i < len(telling) and before[i] <= b and not exact(said)):
            continue
        if said in written and a < b and (a, b) not in queries and _FOR_A_SECRET_RE.search(text.kept[max(0, a - 160):a]) is None and not _in_a_query(text, a, b, lang):
            continue                                                # (one long text at thousands of places: all that is in it stands at the first of them)
        left -= len(said)
        if left < 0:                                                # (the file is named)
            text.cut = True
            break
        code, kept = _written(said)
        if a == b:                                                  # a command with a part that nobody knows: the expression stays, and this stands behind it
            if last <= a:
                text.worked.append(text.back(a))
                text.passing[text.back(a)] = (a, b) in found.passing
                edits.append((a, a, either + code, either + kept))
            continue
        query = (a, b) in queries
        if (query or _in_a_query(text, a, b, lang)) and not looks(said)[1] and not _GIVES_A_KEY_RE.search(said):
            continue                                                # (SQL stays as it is written, where no rule tells of what is put in)
        if query:                                                   # (it stays, and what it comes to stands behind it)
            a, last = b, max(last, b)
            code, kept = either + code, either + kept
        elif b <= last or around_a_call(a, b):                      # (an outer one comes first)
            continue
        elif _in_a_query(text, a, b, lang):
            code, kept = "(" + text.code[a:b] + either + code + ")", "(" + text.kept[a:b] + either + kept + ")"
        text.worked.append(text.back(a))
        if exact(said):
            over = b
            text.passing[text.back(a)] = (a, b) in found.passing
            if not commands_in(said):
                text.keys[a, b] = keys_in(said), (a, b) in found.passing
        elif crowded and len(said) > _LONG:
            written.add(said)
        edits.append((a, b, code, kept))
    return edits


def _in_steps(text: _Text, sf: SourceFile, held: Sequence[Tuple[int, int]]) -> _Text:
    """The layout, step by step; what stands between the places of `held` stays as it is written."""
    for step in (_worked_out, _spelled, _laid, _named):
        edits = step(text, sf.lang)
        if sf.lang in ("yaml", "docker") and any("\n" in text.kept[e[0]:e[1]] for e in edits):
            ends = _entry_ends(text.raw) if sf.lang == "yaml" else _here_ends(text)
            edits = [e for e in edits if not any(text.kept[i] == "\n" and i in ends for i in range(e[0], e[1]))]
        if held:
            edits = [e for e in edits if _nearest(held, text.back(e[0])) < 0 and _nearest(held, text.back(max(e[0], e[1] - 1))) < 0]
        if step is _worked_out and text.keys:                       # (a key that only comes by at one place is told of where it is put together)
            made = {key for e in edits for key in text.keys.get(e[:2], ((), True))[0] if not text.keys[e[:2]][1]}
            edits = [e for e in edits if not text.keys.get(e[:2], ((), False))[1] or not all(any(one in key for one in made) for key in text.keys[e[:2]][0])]
        if edits:
            text.make(edits)
    return text


def _parsed(text: str) -> Tuple[Optional[ast.AST], int]:
    """The tree of a Python text, and the line where it stops being Python (0: this Python cannot say)."""
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            return ast.parse(text), 0
    except SyntaxError as exc:
        return None, exc.lineno or 0
    except (ValueError, RecursionError, MemoryError):
        return None, 0


# what stands around a statement, or the head of one, that is read by itself (what it holds goes on a line of its own: a remark may end the head)
_ALONE = ("%s", "%s\n pass", "if 1: pass\n%s", "if 1: pass\n%s\n pass", "try: pass\n%s", "try: pass\n%s\n pass", "match 0:\n %s", "match 0:\n %s\n  pass",
          "%s\ndef f(): pass")


def _python_places(tree: ast.AST, lines: Sequence[str]) -> Tuple[List[Tuple[int, int]], List[Tuple[int, int]]]:
    """Where a Python file has names that must stay plain names (of parameters, `as x`, `global x`), and where each of its
    statements stands, or the head of one that has a body."""
    starts = [0]
    for line in lines:
        starts.append(starts[-1] + len(line) + 1)
    names: List[Tuple[int, int]] = []
    spans: List[Tuple[int, int]] = []

    def place(line: int, column: int) -> int:                   # (a column counts the bytes of the line)
        return starts[line - 1] + len(lines[line - 1].encode("utf-8", "surrogatepass")[:column].decode("utf-8", "ignore"))

    def whole(first: int, last: int) -> None:
        spans.append((starts[first - 1], starts[min(last, len(lines))]))

    for node in ast.walk(tree):
        what, first = type(node).__name__, getattr(getattr(node, "pattern", node), "lineno", 0)
        if not 0 < first <= len(lines):
            continue
        if what == "arg":
            begin = place(first, node.col_offset)               # type: ignore[attr-defined]
            names.append((begin, begin + len(node.arg)))        # type: ignore[attr-defined]
        elif what in ("MatchAs", "MatchStar") and getattr(node, "name", None) and node.end_lineno <= len(lines):   # type: ignore[attr-defined]
            end = place(node.end_lineno, node.end_col_offset)   # type: ignore[attr-defined]
            names.append((end - len(node.name), end))           # type: ignore[attr-defined]
        elif what in ("ExceptHandler", "match_case") or isinstance(node, ast.stmt):
            body = getattr(node, "body", None)
            made = getattr(node, "decorator_list", ())
            last = max(first, min([body[0].lineno] + [d.lineno for d in getattr(body[0], "decorator_list", ())]) - 1) if body \
                else getattr(node, "end_lineno", None) or first
            whole(first, last)
            for d in made:
                whole(d.lineno, d.end_lineno or d.lineno)
            if what in ("Global", "Nonlocal"):
                names.append(spans[-1])
            elif what == "ExceptHandler" and node.name:         # type: ignore[attr-defined]
                m = re.compile(r"\bas\s+(%s)\b" % re.escape(node.name)).search("\n".join(lines[first - 1:last]))      # type: ignore[attr-defined]
                if m:
                    names.append((starts[first - 1] + m.start(1), starts[first - 1] + m.end(1)))
    return _joined(names), _joined(spans)


def _joined(spans: List[Tuple[int, int]]) -> List[Tuple[int, int]]:
    out: List[Tuple[int, int]] = []
    for a, b in sorted(spans):
        if out and a < out[-1][1]:
            out[-1] = (out[-1][0], max(b, out[-1][1]))
        else:
            out.append((a, b))
    return out


def _still_python(text: _Text, sf: SourceFile) -> _Text:
    """The checks that parse a file parse its layout as well. Where the layout is no Python although the file is, the names
    that must stay names do, and then the statements at fault are left as they are written, and only they: one odd line must
    not keep the rest of a file from being read."""
    line = _parsed(text.raw)[1]
    source = "\n".join(sf.raw)
    tree = _parsed(source)[0] if line else None
    if tree is None:
        return text
    names, statements = _python_places(tree, sf.raw)
    held = set(names)

    def again() -> int:
        nonlocal text
        text = _in_steps(_Text(sf), sf, _joined(list(held)))
        return _parsed(text.raw)[1]

    line = again()
    if not line:
        return text
    pieces: Dict[int, List[str]] = {}                           # what the layout makes of each statement
    at = 0
    for laid in text.raw.split("\n"):
        i = _nearest(statements, text.back(at + len(laid) - len(laid.lstrip())))
        if i >= 0:
            pieces.setdefault(i, []).append(laid)
        at += len(laid) + 1
    for i, laid_out in pieces.items():
        said = "\n".join(laid_out)
        if said.strip() == source[slice(*statements[i])].strip():
            continue
        deep = len(said) - len(said.lstrip(" \t"))
        said = "\n".join(part[deep:] if not part[:deep].strip() else part for part in laid_out)
        if all(_parsed(around.replace("%s", said))[0] is None for around in _ALONE):
            held.add(statements[i])
    for _ in range(6):                                          # and a fault that shows only together with other lines
        line = again()
        if not line:
            break
        at = len("\n".join(text.raw.split("\n")[:line - 1])) + (line > 1)
        i = _nearest(statements, text.back(at))
        if i < 0 or statements[i] in held:
            break
        held.add(statements[i])
    return text


def _nearest(spans: Sequence[Tuple[int, int]], at: int) -> int:
    """Which of the spans, in order, holds this place; -1 for none."""
    i = bisect.bisect_right(spans, (at, math.inf)) - 1
    return i if i >= 0 and at < spans[i][1] else -1


def plain(first: SourceFile, sf: SourceFile, by_sh: bool = False) -> Optional[Plain]:
    """`sf` in the plain layout, or None when that shows the rules nothing `first` does not. (`sf` is `first` with all of its
    code in view: jh_allcode.with_all_code.) `by_sh`: with its scripts as dash reads them, and None where that is no other way"""
    cut: List[bool] = []
    lines = plain_yaml(sf.text, cut) if sf.lang == "yaml" else plain_toml(sf.text) if sf.lang == "toml" else None
    lines = lines or None                                       # (a file of remarks only has no line)
    if by_sh:                                                   # (a script in quotes can be read as soon as it is written out)
        from jh_shell import as_dash_reads
        there = lines if lines is not None else [(line, at, at + len(line)) for line, at in zip(sf.text.split("\n"), _line_starts(sf.text))]
        text_there = "\n".join(line for line, _, _ in there)
        read = as_dash_reads(text_there, sf.lang, sf.rel)
        if read == text_there:
            return None
        lines = [(line, a, b) for line, (_, a, b) in zip(read.split("\n"), there)]
    if lines is not None:
        sf = _written_anew(sf, lines)
    elif sf.lang in ("docker", "make"):
        sf = _with_scripts(sf)
    text = _Text(sf) if sf.lang in LANGS else None
    notes: FrozenSet[str] = frozenset()
    if text is not None:
        if text.aligned():
            text = _in_steps(text, sf, ())
            cut += [True] * text.cut
            notes = frozenset(text.notes)
            if sf.lang == "python" and text.steps:
                text = _still_python(text, sf)
        if not text.steps:
            text = None
    if text is None and sf is first and not cut and not notes:
        return None
    return Plain(first, sf, text, lines, bool(cut), notes)
