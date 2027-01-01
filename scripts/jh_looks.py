"""What a text looks like that a program puts together: like a key, an address with a password, or a command that a rule asks for.
The readers of the values (jh_values, jh_words, jh_shell) ask that of every text they come to: such a one is written out plainly
where it is made, and the rules read it there. Whether it is one, the rules say; this only looks at its form."""
from __future__ import annotations

import functools
import hashlib
import math
import re
from bisect import bisect_left
from typing import Dict, List, Optional, Set, Tuple

from jh_core import REPORTED_TOKEN_SHAPES
from jh_needs import finds
from jh_texts import LONGEST

A_DOLLAR = "\U0010ff07"                                         # stands for a $ that is a letter (jh_shell.as_dash_reads)

SECRET_NAME_RE = re.compile(r"(?i)passw(?:or)?d|pwd|passphrase|secret|token|api_?key|(?:access|private|encrypt(?:ion)?|signing|master)_?key|credential")
# What the rules JH111 and JH702 ask for: a line that loads a script and hands it to a shell, and one that lets an agent act without asking. They stand here for
# the rules and for the readers alike: what the one reports, the others write out
SHELL = r"(?:/(?:[\w.-]{1,40}/){1,6})?(?:ba|z|k|da)?sh"
INTO = r"&?\s*(?:[({]\s*)?"                      # curl ... |& sh, | (sh)
RUN_BY = (r"(?:[A-Za-z_]\w{0,40}=\S{0,100}\s+){0,4}(?:(?:/(?:[\w.-]{1,40}/){1,6})?(?:sudo|doas|env|exec|command|nohup|time|nice)\s+"
          r"(?:-[ugnh]\s+[\w.-]{1,40}\s+|--?[A-Za-z][\w-]{0,30}(?:=\S{0,60})?\s+|[A-Za-z_]\w{0,40}=\S{0,100}\s+){0,6}){0,3}")
FEEDS_A_SHELL = (
    # curl ... | sh, sudo -E bash, env sh or /bin/sh
    r"\b(?:curl|wget)\b(?:(?!\b(?:curl|wget)\b)[^\n|])*\|(?!\|)" + INTO + RUN_BY + SHELL + r"\b",
    # through a filter or two: curl ... | tr -d "\r" | sh
    r"\b(?:curl|wget)\b(?:[^\n|;&]|&(?!&)){1,500}(?:\|(?!\|)(?:[^\n|;&]|&(?!&)){1,200}){1,3}\|(?!\|)" + INTO + RUN_BY + SHELL + r"\b",
    # bash <(curl ...), source <(curl ...), sh -c "$(curl ...)", eval "$(curl ...)"
    r"(?<![\w./-])(?:(?:" + SHELL + r"\s+(?:-\S{1,40}\s+){0,4}|(?:source|\.)\s+)<\(|"
    r"(?:" + SHELL + r"\s+(?:-\S{1,40}\s+){0,4}(?:-\w{0,8}c\s|<<<)|eval\s)\s*[\"']?(?:\$\(|`))\s*" + RUN_BY + r"(?:curl|wget)\b[^\n)`]{0,500}",
)
LETS_AN_AGENT = (
    r"--dangerously[-]skip[-]permissions\b",
    r"--permission[-]mode[= ]+['\"]?bypassPermissions\b",
    r"--dangerously[-]bypass[-]approvals[-]and[-]sandbox\b",
    # The tool must be the command word (not a package name such as
    # gemini-sdk), and the flag must belong to the same command.
    r"(?:^|[\s;&|(\"'`/${])codex(?:\.exe|\.cmd)?\}?(?:@[\w.\-]+)?\s(?:(?:(?!\scodex(?:\.exe|\.cmd)?\}?(?:@[\w.\-]+)?\s)[^\n;&|])*\s)?--yolo\b",
    r"(?:^|[\s;&|(\"'`/${])gemini(?:-cli)?(?:\.exe|\.cmd)?\}?(?:@[\w.\-]+)?\s(?:(?:(?!\sgemini(?:-cli)?(?:\.exe|\.cmd)?\}?(?:@[\w.\-]+)?\s)[^\n;&|])*\s)?(?:--yolo\b|-y\b|--approval[-]mode[= ]+['\"]?yolo\b)",
    r"--trust[-]all[-]tools\b",
    r"(?:^|[\s;&|(\"'`/${])copilot(?:\.exe|\.cmd)?\}?(?:@[\w.\-]+)?\s(?:(?:(?!\scopilot(?:\.exe|\.cmd)?\}?(?:@[\w.\-]+)?\s)[^\n;&|])*\s)?--allow[-]all[-]tools\b",
    r"(?:^|[\s;&|(\"'`/${])aider(?:\.exe|\.cmd)?\}?(?:@[\w.\-]+)?\s(?:(?:(?!\saider(?:\.exe|\.cmd)?\}?(?:@[\w.\-]+)?\s)[^\n;&|])*\s)?--yes[-]always\b",
    r"(?:^|[\s;&|(\"'`/${])cursor[-]agent(?:\.exe|\.cmd)?\}?(?:@[\w.\-]+)?\s(?:[^\n;&|]*\s)?(?:--force|-f)\b",
)
_FEEDS_RE, _LETS_RE = re.compile("|".join(FEEDS_A_SHELL)), re.compile("|".join(LETS_AN_AGENT))
_TELLING_RE = re.compile(r"\b(?:curl|wget)\b(?:(?!\b(?:curl|wget)\b)[^\n|])*\||--dangerously|--yolo|bypassPermissions|://[^/\s:@]{0,200}:[^/\s:@]{1,200}@|PRIVATE KEY")
_LOADS_RE, _SHELL_RE = re.compile(r"\b(?:curl|wget)\b"), re.compile(r"sh\b")
_RUN_RE = re.compile(r"[0-9A-Za-z+/]{12,}")
_KEY_RE = re.compile("|".join((*REPORTED_TOKEN_SHAPES, r"://[^/\s:@]{0,200}:[^/\s:@]{1,200}@", r"\b(?i:password|pwd)\s*=\s*[^;\"'\s${%<]{6}")))
_MAY_LET_RE = re.compile(r"--(?:dangerously|permission|trust)|codex|gemini|aider|copilot|cursor-agent")


# a pipe over several lines: a line of a shell that ends in | goes on in the next one (a row of a table does not: there the next one begins with | too)
# (three small patterns, and one pass: one pattern for all of it tried every pipe again over the same lines of remarks, and each such line in two ways)
_ENDS_IN_PIPE_RE = re.compile(r"(?<!\|)\|&?(?=[ \t]*(?:#|\r?\n))")                       # a pipe with nothing behind it in its line but a remark
_REMARKS_RE = re.compile(r"(?:[ \t]*(?:#[^\n]*\n|\r?\n))*[ \t]*")                        # the rest of that line, the empty lines and the remarks behind it
_GOES_ON_AT_RE = re.compile(r"[^\s|&;)#]")                                                 # what a command may begin with


def in_one(text: str) -> str:
    """The same text, and as long as before, with each pipe of it on one line"""
    if "|" not in text or "\n" not in text:
        return text
    last, out, done, at = text.rfind("\n"), [], 0, 0
    remarks: Optional[Set[int]] = None
    while True:
        pipe = _ENDS_IN_PIPE_RE.search(text, at)
        if pipe is None or pipe.start() > last:              # (behind the last end of a line nothing goes on)
            break
        rest = _REMARKS_RE.match(text, pipe.end())
        at = rest.end() if rest else len(text)               # (no pipe between the two can do better: it comes to the same place)
        if _GOES_ON_AT_RE.match(text, at):
            if text.find("#", pipe.end(), at) >= 0:          # ("${a|#}"; curl ...: no remark begins there)
                from jh_shell import texts_in
                remarks = remarks if remarks is not None else set.intersection(*({a for a, _ in found} for _, _, found in texts_in(text)))
                if text.find("#", pipe.end(), at) not in remarks:
                    continue
            out.append(text[done:pipe.end()] + " " * (at - pipe.end()))
            done = at
    return "".join(out) + text[done:] if out else text


def is_fed(text: str) -> bool:
    """Does a line of it load something and hand it to a shell?"""
    if "curl" not in text and "wget" not in text:
        return False
    at = 0
    while (m := _LOADS_RE.search(text, at)) is not None:
        at = text.find("\n", m.end()) if "\n" in text else len(text)
        at = len(text) if at < 0 else at
        there = text.find("://", m.end(), at)
        pipe = text.find("|", there, at) if there >= 0 else -1
        if pipe >= 0 and _SHELL_RE.search(text, pipe, at) is not None:
            return True
    return False


def inside_a_blob(line: str, start: int, end: int) -> bool:
    """The match is part of, and not the start of, a base64 run of 200+ characters: encoded binary data, where any
    four-letter prefix turns up by chance. A key on its own is never 200 characters long."""
    if not start or not (line[start - 1].isalnum() or line[start - 1] in "+/="):
        return False
    a, b = start, end
    while a > 0 and b - a < 200 and (line[a - 1].isalnum() or line[a - 1] in "+/="):
        a -= 1
    while b < len(line) and b - a < 200 and (line[b].isalnum() or line[b] in "+/="):
        b += 1
    return b - a >= 200


def _has_a_key(text: str) -> bool:
    """Is there one that the rule tells of? (a += "gh" in a loop: of the texts that come out, the longest has it behind hundreds of letters)"""
    return any(not inside_a_blob(text, m.start(), m.end()) for m in _KEY_RE.finditer(text))


def _looked_at(text: str) -> Tuple[bool, bool, bool]:
    text = in_one(text)
    known = _has_a_key(text) or command_in(text) != ""              # (what a rule tells of, and not only what is like it)
    return is_fed(text), known, known or finds(_TELLING_RE, text) or any(not run.isalpha() and not run.isdigit() for run in _RUN_RE.findall(text))


_looked = functools.lru_cache(maxsize=2048)(_looked_at)
_LOOKED: Dict[bytes, Tuple[bool, bool, bool]] = {}                  # what was found in the long ones, which are not kept for that


def looks(text: str) -> Tuple[bool, bool, bool]:
    """Is it like a command that feeds a shell? Does a rule tell of it? Does it look like anything that a rule asks for?"""
    if len(text) <= LONGEST:
        return _looked(text)
    key = hashlib.sha256(text.encode("utf-8", "surrogatepass")).digest()
    if key not in _LOOKED:
        if len(_LOOKED) >= 4096:
            _LOOKED.clear()
        _LOOKED[key] = _looked_at(text)
    return _LOOKED[key]


def telling(text: str) -> bool:
    """Does a text look like a key, an address with a password, or a command that a rule asks for?"""
    return looks(text)[2]


def keys_in(text: str) -> List[str]:
    """The keys in a text that a rule knows by their form, and the addresses with a password"""
    return [m.group() for m in _KEY_RE.finditer(text)] if len(text) < 400 else list(_keys_in(text))


@functools.lru_cache(maxsize=32)
def _keys_in(text: str) -> Tuple[str, ...]:
    """Of a long text, which is asked again for every word that it stands for"""
    return tuple(m.group() for m in _KEY_RE.finditer(text))


# ---------------------------------------------------------------------------------------------------------------------------
# an option of an agent: does an agent get it there?
# ---------------------------------------------------------------------------------------------------------------------------

AGENT_WORD = re.compile(r"(?:.*/)?(?:claude|codex|gemini(?:-cli)?|copilot|cursor-agent|aider|q)(?:\.exe|\.cmd)?(?:@[\w.-]+)?$")
OPTION_RE = re.compile(r"(?<![\w-])--?[a-z][\w-]*")
IS_SET_RE = re.compile(r"""(?:==?|!=)\s*['"]?$""")                 # A=--yolo, [ "$1" = --yolo ]
_SHELL_PIECE = r"""[^\s;&|'"\\]+|\\.|"(?:\\.|[^"\\])*"|'[^']*'"""
_SHELL_TOKEN_RE = re.compile(r"""(?:%s)+|[;&|]+|['"]""" % _SHELL_PIECE)


@functools.lru_cache(maxsize=8)
def _shell_tokens(command: str, begin: int) -> Tuple[List["re.Match[str]"], List[int], List[int]]:
    """The words and separators of a command from `begin` on, where each starts, and which separator came last by each."""
    tokens, last, seps = list(_SHELL_TOKEN_RE.finditer(command, begin)), -1, []
    for k, token in enumerate(tokens):
        last = k if token[0][0] in ";&|" else last
        seps.append(last)
    return tokens, [t.start() for t in tokens], seps


def _shell_words(command: str, pos: int) -> List[str]:
    """The words of the command that `pos` stands in, up to there: all, or the first and the last ones of a long command.
    A quote still open at `pos` is a word, and what stands in it is read as words too. The line is gone through once,
    however many places in it are asked for."""
    words: List[str] = []
    begin = 0
    while True:
        tokens, starts, seps = _shell_tokens(command, begin)
        k = bisect_left(starts, pos) - 1
        if k < 0:
            return words
        first = seps[k] + 1
        if first:
            words = []                            # a separator ends the command before it
        if first > k:
            return words
        words += [t[0] for t in (tokens[first:k] if k - first < 12 else tokens[first:first + 6] + tokens[k - 6:k])]
        token = tokens[k]
        if token.end() <= pos:
            return words + [token[0]]
        inner = next(p for p in re.compile(_SHELL_PIECE).finditer(command, token.start()) if p.end() > pos)
        cut = command[token.start():inner.start() if inner[0][0] in "\"'\\" else pos]
        words += [cut] if cut else []
        if inner[0][0] not in "\"'" or inner.start() >= pos:
            return words
        words.append(inner[0][0])
        begin = inner.start() + 1


@functools.lru_cache(maxsize=8)
def _first_substitution(command: str) -> float:
    """Where the first $(...) or `...` of a command has begun."""
    return min([at + len(mark) for mark in ("$(", "`") for at in (command.find(mark),) if at >= 0], default=math.inf)


def option_role(command: str, pos: int) -> str:
    """Inspect shell words up to this option. Quoted separators stay inside their word."""
    words = _shell_words(command, pos)
    if words and words[-1] in ("'", '"'):
        words.pop()  # opening quote around the flag
    if words and words[0] in ("echo", "printf") and _first_substitution(command) > pos:
        return "inert"
    if words and words[0] in ("exec", "then", "else", "npx"):
        words = words[1:]
    if words and AGENT_WORD.fullmatch(words[0].strip("\"'")):
        # A flag embedded in prose, or consumed as the value of a prompt option, is ambiguous.
        if words[-1] not in ("-p", "--prompt") and re.search(r"""(?:^|\s)['"]?$""", command[max(0, pos - 2):pos]):
            return "invocation"
    return "unresolved"


# a command that only shows what it is given
PRINTS_RE = re.compile(r"\s*(?:-\s+)?(?:(?:run|script)\s*:\s*)?(?:[@-]\s*)?"
                        r"(?:echo|printf|print|puts|console\.log|log|info|warn|say)\b(?!\s*=)")


def may_hold_commands(text: str) -> bool:
    return finds(_LOADS_RE, text) or finds(_MAY_LET_RE, text)


def commands_in(text: str) -> List[Tuple[int, int, str]]:
    """Every such command that stands plainly in a line of a text: from, to, and the command"""
    out, at = [], 0
    for line in in_one(text).split("\n"):
        begin = 0
        while len(line) - begin > 5:
            piece = command_in(line[begin:])
            if not piece:
                break
            i = line.find(piece, begin)
            out.append((at + i, at + i + len(piece), piece))
            begin = i + len(piece)
        at += len(line) + 1
    return out


def stands_in(piece: str, text: str) -> bool:
    """Does this command stand in the text in such a way that a rule sees it there? (a\\ncurl ...: it does not, that is the word ncurl to it. And neither
    does an option in A=--yolo or behind an echo)"""
    at = text.find(piece) if piece else -1
    while at >= 0:
        if command_in(text[max(at - 1, 0):at + len(piece) + 1]) and not is_inert(piece, text, at):
            return True
        at = text.find(piece, at + 1)
    return False


_QUOTED_WORD_RE = re.compile(r"""(['"])([^'"$`\\\n]*)\1""")
_BARE_WORD_RE = re.compile(r"[\w=./:@%+,-]+")


_QUOTES_IN_RE = re.compile(r"[\"'\\]")
_REFERENCE_IN_RE = re.compile(r"\$(?:\{[^{}`$]*\}|\w+|[@*#?$!-])")


def _is_filled(piece: str, one: str) -> bool:
    """Is it this command with values where names stand in it? curl a | A="/x/y" sh, curl a | A="$B/y" sh"""
    first, *others = _REFERENCE_IN_RE.split(_QUOTES_IN_RE.sub("", one))
    said, at = _QUOTES_IN_RE.sub("", piece), len(first)
    if not others or not said.startswith(first):
        return False
    for part in others[:-1]:
        at = said.find(part, at)
        if at < 0:
            return False
        at += len(part)
    return said.endswith(others[-1]) and at <= len(said) - len(others[-1])


def says_already(piece: str, text: str) -> bool:
    """Does it stand in the text, but for the way in which a word of it is quoted: curl --proto '=https' a | sh, curl --proto =https a | sh. Or for the
    value of a name in it: a rule tells of it there as it is written"""
    if not piece or stands_in(piece, text):
        return bool(piece)

    def alike(said: str) -> str:
        return _QUOTED_WORD_RE.sub(lambda m: m.group(2) if _BARE_WORD_RE.fullmatch(m.group(2)) is not None else '"%s"' % m.group(2), said)
    bare = alike(piece)
    return any((bare in alike(one) or _is_filled(piece, one)) and stands_in(one, text) for _, _, one in commands_in(text))


def is_inert(piece: str, text: str, at: int) -> bool:
    """An option of an agent that no agent gets there"""
    option = OPTION_RE.search(piece) if _LOADS_RE.search(piece) is None else None
    if option is None:
        return False
    begin, end, pos = text.rfind("\n", 0, at) + 1, text.find("\n", at), at + option.start()
    return IS_SET_RE.search(text[max(begin, pos - 200):pos]) is not None or option_role(text[begin:end if end >= 0 else len(text)], pos - begin) == "inert"


# an instruction of a Dockerfile with the lines it goes on in, the ones that can have a here-document, and a word of one
_BUILDER_LINE_RE = re.compile(r"(?:[^\\\n]|\\[ \t]*\r?\n(?:[ \t]*(?:#[^\n]*)?\r?\n)*|\\[^\n]|\\\Z)+")
_TAKES_TEXTS_RE = re.compile(r"(?i)\s*(?:ONBUILD\s+)?(?:RUN|COPY|ADD)\b")
_BUILDER_WORD_RE = re.compile(r"""(?:[^\s'"\\]|\\[\s\S]|'[^']*'|"(?:[^"\\]|\\[\s\S])*"|['"])+""")
_BUILDER_TEXT_RE = re.compile(r"\d*<<(-?)([^<]+)")
_BUILDER_QUOTES_RE = re.compile(r"\\(.)|['\"]")


def documents_in(text: str, tabs: Optional[List[Tuple[int, int]]] = None) -> List[Tuple[int, int, int]]:
    """The here-documents of a Dockerfile: where the lines of each begin, where the one that ends it does, and where that one ends. <<A is a word of its own there, and what ends the text is
    that word and nothing else, behind tabs where it was <<-A. `tabs`: gets those at the beginnings of the lines of a <<-A, which are taken off before a shell has them"""
    out, at = [], 0                                                 # type: List[Tuple[int, int, int]], int
    while text.find("<<", at) >= 0:
        line = _BUILDER_LINE_RE.search(text, at)
        if line is None:
            break
        a, at = line.span()
        if text.find("<<", a, at) < 0:
            continue
        if _TAKES_TEXTS_RE.match(text, a, at) is None:
            if text[a:at].lstrip()[:1] == "#":                      # (a remark goes on in no other line)
                at = text.find("\n", a) if text.find("\n", a) >= 0 else len(text)
            continue
        for word in _BUILDER_WORD_RE.finditer(text, a, at):
            told = _BUILDER_TEXT_RE.fullmatch(text, word.start(), word.end())
            if told is not None:
                begin = min(at + 1, len(text))
                name = re.escape(_BUILDER_QUOTES_RE.sub(lambda m: m.group(1) or "", told.group(2)))
                end = re.compile("^%s%s\r*$" % ("\t*" if told.group(1) else "", name), re.M).search(text, begin)
                out.append((begin, end.start() if end is not None else len(text), end.end() if end is not None else len(text)))
                at = out[-1][2]
                if tabs is not None and told.group(1):
                    tabs += [m.span() for m in _TABS_IN_FRONT_RE.finditer(text, begin, out[-1][1])]
    return out


_TABS_IN_FRONT_RE = re.compile(r"^\t+", re.M)

_SAID_OF: Dict[str, str] = {}                                       # what command_in() said of a text: the same few values of a variable are asked
_SAID_SIGNS = [0]                                                   # about at each word they stand in, a hundred thousand times in a file. (So many signs of them.)


def kinds_in(line: str) -> int:
    """What a text holds by itself of what the rules ask for: 1 a download that feeds a shell, 2 an agent that may do as it likes, 4 a key"""
    return (1 if finds(_LOADS_RE, line) and _FEEDS_RE.search(line) is not None else 0) | \
        (2 if finds(_MAY_LET_RE, line) and _LETS_RE.search(line) is not None else 0) | (4 if _KEY_RE.search(line) is not None else 0)


def command_in(line: str) -> str:
    """The part of a text for which one of the two rules asks: curl ... | sh, or an agent and the option that lets it do as it likes; or nothing"""
    if not 64 <= len(line) <= 65536:
        return _command_in(line)
    said = _SAID_OF.get(line)
    if said is None:
        if _SAID_SIGNS[0] > 4_000_000:                              # (no more than that is kept)
            _SAID_OF.clear()
            _SAID_SIGNS[0] = 0
        said = _SAID_OF[line] = _command_in(line)
        _SAID_SIGNS[0] += len(line)
    return said


def _command_in(line: str) -> str:
    m = _FEEDS_RE.search(line) if finds(_LOADS_RE, line) else None
    m = _LETS_RE.search(line) if m is None and finds(_MAY_LET_RE, line) else m
    return m.group().strip().lstrip(";&|(\"'`/${") if m is not None else ""


_NAME_THERE_RE = re.compile(r"[A-Za-z_]\w*|[0-9]+", re.A)
# "${a:-it's}": to a bash that keeps to the standard that is a letter, but not behind a name with one of these: "${a#'b'}"
TAKES_PATTERN_RE = re.compile(r"\{(?:!?(?:\w+|[@*])(?:\[[^\]]*\])?|[$!])[#%/,^]")


def behind_sign(text: str, i: int, b: int, kind: str, quoted: bool) -> Tuple[int, bool, bool]:
    """${a"}, whose bracket stands at i, to dash and busybox ("ash"): where the text goes on that belongs to it, or where it closes; is a ' a sign like others in
    there; and does it close right there? One sign behind the name is gone with it, whatever it is; behind a : one more, and with ${#a} none. `quoted`: it stands where
    a ' is one, between double quotes"""
    m = _NAME_THERE_RE.match(text, i + 1, b)
    n, x = i + 1, text[i + 2:min(i + 3, b)]
    if m is not None:
        n = m.end()
    elif text[n:n + 1] == "#" and _NAME_THERE_RE.match(x):          # ${#a: what comes then is read like any other text
        m = _NAME_THERE_RE.match(text, n + 1, b)
        n = m.end() if m is not None else n + 1
        return n, quoted, text[n:n + 1] == "}"
    elif text[n:n + 1] == "#" and x not in ("", "}") and text[n + 2:n + 3] == "}":                  # ${#?}, ${#"}
        return n + 2, quoted, True
    elif text[n:n + 1] == "}" or n >= b:
        return n, quoted, True
    elif text[n] in "@*#?$!-":
        n += 1
    else:                                                           # ${"}: no name at all
        return n + 1, quoted, False
    c, x = text[n:min(n + 1, b)], text[n + 1:min(n + 2, b)]
    if c in ("", "}"):
        return n, quoted, True
    if c == ":":
        return n + 1 + (x != "" and (kind == "dash" or x in "}-+?=")), quoted, False
    if c in "%#":
        return n + 1 + (x == c), False, False
    if c == "/" and kind == "ash":
        return n + 1 + (x == c), False, False
    return n + 1, quoted, False
