"""What a file format puts into a command before any shell reads it: ${{ 'cu' }} in a workflow, $(subst x,k,sxip) in a makefile.

Each class works out what such a reference comes to, from what stands in the file: every text it can be (a few at most), with HOLE in the
place of what nobody can know. Nothing is run: $(shell echo a) is given to the reader of shell commands, which only knows harmless
programs and works out what they print."""
from __future__ import annotations

import json
import os
import re
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from jh_filters import BROUGHT, HIDDEN, HOLE, LONGEST, beyond
from jh_looks import keys_in

MOST_TEXTS = 8                      # that one reference can be
MOST_GIVEN = 64                     # and one of a workflow, whose values stand in lists: matrix.a
MOST_DEEP = 16                      # references in references
MOST_STEPS = 100_000                # for one file: then it is named. (The largest of three thousand installed makefiles that end at all need 25,000)


LEFT_OUT = [0]                      # how often a text that can matter to a rule was left out of what a reference can be: the file is named (jh_shell.in_shell)
MOST_JUDGED, MOST_JUDGED_STEPS = 1000, 20_000                       # what old values of a name differ in: so many texts are asked about, in so many steps
# (harmless: nothing in it that a shell reads as more than a part of a word. The mark of harmless words that were left out before is one of them)
_PLAIN_RE = re.compile("[A-Za-z0-9_@%+=:,./ \t" + HIDDEN + "-]*\\Z")
_QUOTES_RE = re.compile(r"""\\"|"([^"'\\]*)"|'([^"'\\]*)'""")       # quotes that close in the text, and \": the words between them stay what they are
# What the rules for commands ask for (jh_looks.LETS_AN_AGENT, FEEDS_A_SHELL; tests/test_slow_inputs.py holds these words to the rules). An option that counts
# only behind the name of its agent is not among them: where the name stands and a mark behind it, the file is named (jh_shell.filled_in)
_OPTIONS = ("--dangerously-skip-permissions", "--permission-mode", "--dangerously-bypass-approvals-and-sandbox", "--trust-all-tools")
_AGENTS = ("claude", "codex", "gemini", "copilot", "aider", "cursor-agent", "bypassPermissions")
_LOADS, _RUNS = ("curl", "wget"), ("eval", "source", "sh", "bash", "zsh", "ksh", "dash", "-c")
# and how the keys begin for which a rule asks (jh_core.REPORTED_TOKEN_SHAPES), or a long row of letters and digits, which can be the rest of one
_BEGINS_OF_KEYS = (r"AKIA|ASIA|gh[pousr]_|github_pat_|xox[baprs]-|AIza|(?<![A-Za-z0-9])sk-|[sr]k_live_|\bnpm_|pypi-|\bglpat-|\bhf_|\bgsk_|\bSG\.|\bdop_v1_|\bshp(?:at|ca|pa|ss)_"
                   r"|\bsntry[us]_|\bCCIP(?:AT|RJ)_|\bdp\.(?:pt|ct|sa|scim|audit|st)\.|\bshippo_live_|\bxkeysib-|\bPMAK-|:AA|hooks\.slack\.com|\beyJ")
_KEYS = _BEGINS_OF_KEYS + r"|(?<![0-9A-Za-z])(?:(?=[A-Za-z]*[0-9])(?=[0-9]*[A-Za-z])[0-9A-Za-z]{16}|[0-9A-Za-z]{20})"
_ASKED = "|".join(map(re.escape, _OPTIONS + _AGENTS))
_ASKED_RE = (re.compile(_ASKED + r"|curl|wget|eval|source|(?:^|[\s/])(?:(?:ba|z|k|da)?sh\b|\.(?:\s|\Z))|(?<![\w-])-\w{0,8}c(?![\w-])|" + _KEYS),        # of any file,
             re.compile(_ASKED + "|" + _KEYS))      # and of a makefile: there no rule asks for what is fed to a shell


def _pieces(anywhere: Tuple[str, ...], words: Tuple[str, ...]) -> Tuple[Set[str], Set[str], Set[str], Set[str], int]:
    """Of the words that a rule asks for: what one of them ends with; begins with; begins with, of those that need not begin a word; what stands in one;
    and how long the longest is"""
    words = anywhere + words
    return ({word[i:] for word in words for i in range(1, len(word))}, {word[:i] for word in words for i in range(1, len(word))},
            {word[:i] for word in anywhere for i in range(1, len(word))},
            {word[i:j] for word in words for i in range(len(word)) for j in range(i + 1, len(word) + 1)}, max(map(len, words)))


_PIECES = (_pieces(_OPTIONS + _LOADS, _AGENTS + _RUNS), _pieces(_OPTIONS, _AGENTS))
_WEIGHS: Dict[Tuple[str, bool], bool] = {}                          # what weighs() said of a text: the same few values are asked about again and again
_WEIGHS_SIGNS, _ASKS_SIGNS = [0], [0]                               # (and how many signs the texts have of which an answer is kept)


def weighs(text: str, make: bool = False) -> bool:
    """Can a text matter to a rule that asks for commands or for keys (`make`: to one that reads a makefile)? Not if it is harmless words: plain signs, none
    of them a word such a rule asks for or the beginning of a key, and neither its first word the end nor its last word the beginning of one that what
    stands beside it could make whole (cl, beside aude). What nobody can know is not asked about: that is not the doing of the file"""
    said = _WEIGHS.get((text, make))
    if said is None:
        if len(_WEIGHS) >= 20_000 or _WEIGHS_SIGNS[0] > 4_000_000:  # (no more than that is kept)
            _WEIGHS.clear()
            _WEIGHS_SIGNS[0] = 0
        said = _WEIGHS[text, make] = _weighs(text, make)
        _WEIGHS_SIGNS[0] += len(text)
    return said


def _weighs(text: str, make: bool) -> bool:
    if BROUGHT in text:
        return True
    text = text.replace(HOLE, "").replace("\\\n", "")              # (a line that goes on in the next one: a shell takes the two signs away)
    for _ in range(2):                                              # ('a="b"': and the quotes in the quotes)
        text = _QUOTES_RE.sub(r"\1\2", text)
    if not text.strip():
        return False
    return _PLAIN_RE.match(text) is None or _ASKED_RE[make].search(text) is not None or bool(keys_in(text)) or _a_piece(text, make)


def _a_piece(text: str, make: bool) -> bool:
    """Is the first word of a text of plain signs the end, or its last word the beginning, of a word that a rule asks for?"""
    ends, begins, anywhere, within, longest = _PIECES[make]
    first, last = "" if text[0].isspace() else text.split(None, 1)[0], "" if text[-1].isspace() else text.rsplit(None, 1)[-1]
    if first and len(first) == len(text) and first in within:
        return True
    for i in range(1, min(len(first), longest) + 1):               # (the end of a word that began before the text)
        if first[:i] in ends and not (first[i:i + 1].isalnum() or first[i:i + 1] == "_"):
            return True
    if last in begins:
        return True
    for i in range(max(1, len(last) - longest), len(last)):        # (the beginning of a word that goes on behind the text)
        rest, before = last[i:], last[i - 1]
        if rest in anywhere and (rest[0] == "-" or not (before.isalnum() or before == "_")) or before in "/=" and rest in begins:
            return True
    return False


KEY_BEGINS = ("AKIA", "ASIA", "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_", "xoxb-", "xoxa-", "xoxp-", "xoxr-", "xoxs-", "AIza", "sk-", "sk-proj-", "sk_live_", "rk_live_",
              "npm_", "pypi-AgEIcHlwaS5vcmc", "glpat-", "hf_", "gsk_", "SG.", "dop_v1_", "shpat_", "shpca_", "shppa_", "shpss_", "sntryu_", "sntrys_eyJ", "CCIPAT_", "CCIPRJ_",
              "dp.pt.", "dp.ct.", "dp.sa.", "dp.scim.", "dp.audit.", "dp.st.", "shippo_live_", "xkeysib-", "PMAK-", "eyJ")
_ITS_OPTIONS = ("--yolo", "--approval-mode", "--allow-all-tools", "--yes-always", "--force")       # (those that count behind the name of their agent)
_ASKED_WHOLE_RE = re.compile(_ASKED + "|" + "|".join(map(re.escape, _ITS_OPTIONS)) + r"|\b(?:curl|wget)\b|" + _BEGINS_OF_KEYS)
_NOT_PLAIN_RE = re.compile("[^A-Za-z0-9_@%+=:,./ \t-]")
_ASKS: Dict[str, int] = {}                                          # what asked_in() said of a text


_KEY_BEGINS_RE = re.compile(_BEGINS_OF_KEYS)
_PYPI = "AgEIcHlwaS5vcmc"
# a key cut short: how one begins for which a rule asks, and behind that less than a whole one has (jh_core.REPORTED_TOKEN_SHAPES, to which
# tests/test_cut_short.py holds this list); then the end of the text, a blank or a mark
_CUT_SHAPES = (
    r"A[KS]IA[0-9A-Z]{0,15}", r"gh[pousr]_[A-Za-z0-9]{0,35}", r"github_pat_[A-Za-z0-9_]{0,21}", r"xox[baprs]-[A-Za-z0-9-]{0,9}", r"AIza[0-9A-Za-z_\-]{0,34}",
    r"(?<![A-Za-z0-9])sk-[A-Za-z0-9_\-]{0,19}", r"[sr]k_live_[0-9a-zA-Z]{0,19}", r"\bnpm_[A-Za-z0-9]{0,35}",
    "pypi-(?:" + _PYPI + r"[A-Za-z0-9_\-]{0,49}|" + "|".join(_PYPI[:i] for i in range(len(_PYPI) - 1, -1, -1)) + ")",
    r"\bglpat-[A-Za-z0-9_\-]{0,19}", r"\bhf_[A-Za-z0-9]{0,33}", r"\bgsk_[A-Za-z0-9]{0,49}",
    r"\bSG\.(?:[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{0,42}|[A-Za-z0-9_\-]{0,22})", r"\bdop_v1_[a-f0-9]{0,63}", r"\bshp(?:at|ca|pa|ss)_[a-fA-F0-9]{0,31}",
    r"\bsntryu_[a-f0-9]{0,63}", r"\bsntrys_(?:eyJ[A-Za-z0-9+/=]{0,3000}(?:_[A-Za-z0-9+/]{0,42})?|ey?)?",
    r"\bCCIP(?:AT|RJ)_(?:[1-9A-HJ-NP-Za-km-z]{16,24}_[0-9a-f]{0,39}|[1-9A-HJ-NP-Za-km-z]{0,24})",
    r"\bdp\.(?:pt|ct|sa|scim|audit)\.[A-Za-z0-9]{0,39}", r"\bdp\.st\.(?:(?:[a-z0-9_-]{2,35}\.)?[A-Za-z0-9]{0,39}|[a-z0-9_-]{0,35})",
    r"\bshippo_live_[a-fA-F0-9]{0,39}", r"\bxkeysib-(?:[a-f0-9]{64}-[A-Za-z0-9]{0,15}|[a-f0-9]{0,64})",
    r"\bPMAK-(?:[a-fA-F0-9]{24}-[a-fA-F0-9]{0,33}|[a-fA-F0-9]{0,24})", r"(?<=[0-9]{6}):AA[A-Za-z0-9_-]{0,32}",
    r"hooks\.slack\.com(?:/services/(?:T[A-Z0-9]{0,40}(?:/(?:B[A-Z0-9]{0,40}(?:/[A-Za-z0-9]{0,19})?)?)?)?|/[a-z]{0,8})?",
    r"\beyJ[A-Za-z0-9_-]{0,2000}(?:\.(?:eyJ[A-Za-z0-9_-]{0,2000}(?:\.[A-Za-z0-9_-]{0,9})?|ey?)?)?",
)
_CUT_ENDS = r"(?=[\s" + HOLE + HIDDEN + r"]|\Z)"
_CUT_KEY_RE = re.compile("(?:" + "|".join(_CUT_SHAPES) + ")" + _CUT_ENDS)
_LOADS_RE = re.compile(r"\b(?:curl|wget)\b")
_CUT_KEYS: Dict[str, bool] = {}                                     # what cut_key_in() said of a text
_CUT_SIGNS = [0]                                                    # (and how many signs these texts have together)


def cut_key_in(text: str) -> bool:
    """Does a key stand in the text cut short: how one begins, and behind that less than a whole one has, up to the end of the text, a blank or a
    mark? (What is put behind it can make it whole. Where one text has more than 64 such beginnings, it is taken to be so)"""
    said = _CUT_KEYS.get(text)
    if said is None:
        if len(_CUT_KEYS) >= 20_000 or _CUT_SIGNS[0] > 4_000_000:
            _CUT_KEYS.clear()
            _CUT_SIGNS[0] = 0
        said = False
        for n, begin in enumerate(_KEY_BEGINS_RE.finditer(text)):
            if n >= 64 or _CUT_KEY_RE.match(text, begin.start()) is not None:
                said = True
                break
        _CUT_KEYS[text] = said
        _CUT_SIGNS[0] += len(text)
    return said


def loads_in(text: str) -> bool:
    """Does a download command stand in the value? (As asked_in() looks at one: without its marks, its quotes and its backslashes)"""
    plain = text.replace(HOLE, "").replace(HIDDEN, "")
    plain = _QUOTES_RE.sub(r"\1\2", _QUOTES_RE.sub(r"\1\2", plain)).replace("\\", "")
    return _LOADS_RE.search(_NOT_PLAIN_RE.sub(" ", plain)) is not None


def asked_in(text: str) -> int:
    """How much a value of a name in a script can matter to a rule. 2: a download command stands in it, an agent or one of its options, a key or the
    beginning of one; 1: it can be a piece of one of these, or is what a shell is run by; 0: neither. (Where a name has more values than are followed,
    those that can matter are kept before the others: jh_shell.keep. Its signs that are no part of a word are as blanks here: only its words are asked
    about, not what a shell would make of the text if it read it again.)"""
    said = _ASKS.get(text)
    if said is None:
        if len(_ASKS) >= 20_000 or _ASKS_SIGNS[0] > 4_000_000:
            _ASKS.clear()
            _ASKS_SIGNS[0] = 0
        said = _ASKS[text] = _asked_in(text)
        _ASKS_SIGNS[0] += len(text)
    return said


def _asked_in(text: str) -> int:
    if BROUGHT in text:
        return 2
    text = text.replace(HOLE, "").replace(HIDDEN, "")
    for _ in range(2):                                              # (cu''rl is curl where a shell reads the value again)
        text = _QUOTES_RE.sub(r"\1\2", text)
    text = _NOT_PLAIN_RE.sub(" ", text.replace("\\", ""))
    if not text.strip():
        return 0
    if _ASKED_WHOLE_RE.search(text) is not None or keys_in(text):
        return 2
    if _ASKED_RE[False].search(text) is not None or _a_piece(text, False):      # (as weighs() of this text, which is plain signs without a key by now)
        return 1
    words = text.split()                                            # (and a piece of an option of one agent, or of the beginning of a key)
    first, last = words[0], words[-1]
    return int(any(one.endswith(first) or one.startswith(last) or len(words) == 1 and first in one for one in _ITS_OPTIONS) or
               any(one.startswith(last) or any(first.startswith(one[i:]) for i in range(1, len(one) - 1)) for one in KEY_BEGINS))


def _matters(text: str, make: bool) -> bool:
    """Can a text matter to a rule? In a makefile, where a function makes one text out of another: weighs(). In a workflow: is something in it that a
    rule asks for, or a piece of that (asked_in)? A value in which nothing of the kind stands in plain sight is as one that is not followed"""
    return weighs(text, True) if make else asked_in(text) >= 1


def _too_long(a: str, b: str, make: bool) -> str:
    """Two parts that are longer together than is followed: a mark stands for them. Where one of them can matter to a rule, the file is named: the mark
    alone says nothing of an option that stood behind a long list"""
    LEFT_OUT[0] += _matters(a, make) or _matters(b, make)
    return beyond(a + b)


def _begin_of(texts: Sequence[str], written: bool = False) -> str:
    """What all the texts begin with, to the end of a word. `written`: values of a makefile as they stand there: and outside every reference"""
    begin = os.path.commonprefix(texts)
    if written and ("$(" in begin or "${" in begin):
        begin = begin[:_open_in(begin)]
    if all(not one[len(begin):len(begin) + 1].strip() for one in texts):
        return begin
    i, deep = len(begin), 0
    while i and (deep or not begin[i - 1].isspace()):               # (the last blank, and no bracket of a reference open behind it)
        i -= 1
        if written:
            deep += 1 if begin[i] in ")}" else -1 if deep and begin[i] in "({" else 0
    return begin[:i]


_BRACKET_RE = re.compile(r"[(){}]")


def _open_in(text: str) -> int:
    """How much of a text stands before the first reference that nothing closes: $( and what it holds"""
    open_at: List[int] = []
    for m in _BRACKET_RE.finditer(text):
        i = m.start()
        if text[i] in ")}":
            if open_at:
                open_at.pop()
        elif open_at or text[i - 1:i] == "$":
            open_at.append(i if open_at else i - 1)
    return open_at[0] if open_at else len(text)


def _alike(texts: Sequence[str], make: bool = False, later: Optional[List[str]] = None) -> bool:
    """Do the texts differ in harmless words alone, behind what all of them begin with? `later`: they are values of a makefile as they stand there, and what
    they differ in can hold a reference: such a rest is put there, and what it comes to is asked when all lines are read"""
    begin = _begin_of(texts, later is not None)
    for one in texts:
        rest = one[len(begin):]
        if later is not None and "$" in rest:
            later.append(rest)
        elif _matters(rest, make):
            return False
    return True


def _same_but(a: str, b: str, make: bool) -> bool:
    """Are two texts the same but for harmless words in one place?"""
    begin = _begin_of((a, b))
    end = _begin_of((a[len(begin):][::-1], b[len(begin):][::-1]))
    return not _matters(a[len(begin):len(a) - len(end)], make) and not _matters(b[len(begin):len(b) - len(end)], make)


def few(texts: Iterable[str], last: bool = False, most: int = MOST_TEXTS, make: bool = False) -> List[str]:
    """So many of them at most. Where there are more, a mark stands for those that are left out, behind what all of these begin with: they are not all.
    `last`: the last ones count most"""
    out = list(dict.fromkeys(texts))
    return out if len(out) <= most else kept(out, most, last, make)


def kept(out: List[str], most: int, last: bool, make: bool) -> List[str]:
    """So many texts, one of them for those that are left out: the newest (or the oldest), where they differ in harmless words alone; else harmless texts,
    where there are enough of them. Where there are not, a text that can matter to a rule is left out: that is counted, and the file is named"""
    gone, stay = (out[:1 - most], out[1 - most:]) if last else (out[most - 1:], out[:most - 1])
    if not _alike(gone, make):
        light = [one for one in out if not _matters(one, make)]
        if len(out) - len(light) < most:                            # (there is room for all that can matter)
            gone = light[:len(out) - most + 1] if last else light[most - 1 - len(out):]
            left = frozenset(gone)
            stay = [one for one in out if one not in left]
        else:
            LEFT_OUT[0] += 1
    return [_one_for(gone), *stay] if last else [*stay, _one_for(gone)]


def _one_for(texts: List[str], written: bool = False) -> str:
    """One text for all of these: what they begin with, and the mark for the rest. More words behind a mark need no mark of their own.
    `written`: values of a makefile as they stand there: a reference that not all of them have is not begun"""
    if min(texts) == max(texts):
        return texts[0]
    begin = os.path.commonprefix(texts)
    if written and "$" in begin:
        begin = begin[:_open_in(begin)]
        begin = begin[:-1] if begin.endswith("$") and not begin.endswith("$$") else begin
    return begin if begin.endswith(HIDDEN) and all(not one[len(begin):len(begin) + 1].strip() for one in texts) else begin + HIDDEN


def _as_one(row: Sequence[str], make: bool) -> Sequence[str]:
    """The texts of a row, those that are harmless as one"""
    light = [one for one in row if not _matters(one, make)] if len(row) > 1 else []
    if len(light) < 2:
        return row
    harmless = frozenset(light)
    return [one for one in row if one not in harmless] + [_one_for(light)]


def every(rows: Sequence[Sequence[str]], most: int = MOST_TEXTS, make: bool = False) -> List[str]:
    """Each text that can be made of one part of each row. Where those are more than `most`, the harmless parts of a row count as one, a mark standing for
    them; and of what is still too many, harmless texts are left out before others"""
    out = [""]
    for wide in (False, True):
        out = [""]
        for row in [_as_one(row, make) for row in rows] if wide else rows:
            out = list(dict.fromkeys(a + b if len(a) + len(b) <= LONGEST else _too_long(a, b, make) for a in out for b in row))
            if len(out) > most and not wide:
                break
            if len(out) > most:
                out = kept(out, most, False, make)
        else:
            break
    return out


def _few(texts: Iterable[str], last: bool = False) -> List[str]:
    """few(), of a makefile"""
    return few(texts, last, make=True)


def _every(rows: Sequence[Sequence[str]], most: int = MOST_TEXTS) -> List[str]:
    """every(), of a makefile"""
    return every(rows, most, True)


# ---------------------------------------------------------------------------------------------------------------------------
# Makefiles
# ---------------------------------------------------------------------------------------------------------------------------

_WHEN_RE = re.compile(r"[ ]*(?:(if(?:n?eq|n?def))|endif)\b")
_TO_THE_END_RE = re.compile(r"\s*\S*")
_SET_RE = re.compile(r"[ ]*(?:[^\s:#=]+[ \t]*:[ \t]*)?((?:(?:override|export|private)[ \t]+)*)([^\s:#=+?!]+)[ \t]*(:{0,3}=|\?=|\+=|!=)[ \t]*(.*)\Z", re.S)
# (the blanks behind the name are one row, and more of them only behind a sign: two rows that could each take any share took four times as long for twice the blanks)
_DEFINE_RE = re.compile(r"[ ]*(?:override[ \t]+)?define[ \t]+([^\s=:+?!]+)[ \t]*(?:(?::{0,3}=|\?=|\+=|!=)[ \t]*)?(?:#.*)?\Z")
_ENDS_RULE_RE = re.compile(r"[ ]*(?:-?include|sinclude|export|unexport|undefine|vpath|load)\b")
_ENDS_RE = re.compile(r"[ \t]*endef\b")
_GOES_ON_RE = re.compile(r"\\\r?\n[ \t]*")
_TO_A_REMARK_RE = re.compile(r"((?:[^$#\\]|\\+(?![\\#]))*)(\\*(?=#))?")
_CALLS_RE = re.compile(r"([a-z-]+)[ \t\n]+(.*)\Z", re.S)
_PERCENT_RE = re.compile(r"(\\*)%")
_NUMBER_RE = re.compile(r"\s*[-+]?\d{1,300}\s*\Z")
_OTHERWISE_RE = re.compile(r"([^:]+):([^=]*)=(.*)\Z", re.S)             # $(A:x=y)
# how many arguments a function takes: a comma behind the last one belongs to it
_FUNCTIONS = {"subst": 3, "patsubst": 3, "strip": 1, "findstring": 2, "filter": 2, "filter-out": 2, "sort": 1, "word": 2, "wordlist": 3, "words": 1, "firstword": 1,
              "lastword": 1, "dir": 1, "notdir": 1, "suffix": 1, "basename": 1, "addsuffix": 2, "addprefix": 2, "join": 2, "if": 3, "or": 0, "and": 0, "foreach": 3,
              "call": 0, "value": 1, "shell": 1, "eval": 1, "let": 3, "info": 1, "warning": 1, "error": 1, "wildcard": 1, "realpath": 1, "abspath": 1, "file": 2,
              "origin": 1, "flavor": 1, "intcmp": 5, "guile": 1}
# what make itself takes these names for, until a line sets them (a file that is included, or the one who calls make, can set them too)
_OF_MAKE = {"AR": "ar", "ARFLAGS": "-rv", "AS": "as", "CC": "cc", "CO": "co", "CPP": "$(CC) -E", "CTANGLE": "ctangle", "CWEAVE": "cweave", "CXX": "g++",
            "F77": "$(FC)", "FC": "f77", "GET": "get", "LD": "ld", "LEX": "lex", "LINT": "lint", "M2C": "m2c", "MAKE": "make", "MAKEINFO": "makeinfo", "OBJC": "cc",
            "PC": "pc", "RM": "rm -f", "SHELL": "/bin/sh", "TANGLE": "tangle", "TEX": "tex", "TEXI2DVI": "texi2dvi", "WEAVE": "weave", "YACC": "yacc"}
_OF_WORDS = frozenset(("subst", "word", "wordlist", "words", "firstword", "lastword", "join", "findstring", "patsubst"))
_ASKS_THE_WORLD = frozenset(("wildcard", "realpath", "abspath", "file", "origin", "flavor", "guile"))


def _percent(pattern: str) -> Tuple[str, int]:
    """Where the % is that stands for any text (-1: there is none), and the text without the backslashes in front of one that does not"""
    out, at = "", 0
    for m in _PERCENT_RE.finditer(pattern):
        out += pattern[at:m.start()] + "\\" * (len(m.group(1)) // 2)
        at = m.end() - 1
        if len(m.group(1)) % 2 == 0:
            return out + pattern[at:], len(out)
    return out + pattern[at:], -1


def _fits(pattern: str, word: str) -> Optional[str]:
    """What stands for the  %  when the word is like that, or None"""
    pattern, at = _percent(pattern)
    if at < 0:
        return "" if word == pattern else None
    head, tail = pattern[:at], pattern[at + 1:]
    return word[len(head):len(word) - len(tail)] if len(word) >= len(head) + len(tail) and word.startswith(head) and word.endswith(tail) else None


def _changed(old: str, new: str, text: str) -> str:
    """$(patsubst old,new,text)"""
    new, to = _percent(new)
    old, at = _percent(old)
    if at < 0:                                                      # (then the blanks stay as they are, and nothing is found in a text of blanks alone)
        return _put_for(old, new, text)
    head, tail, out, size = old[:at], old[at + 1:], [], 0           # (taken apart once, and not for each word: see _fits)
    least, before, behind = len(head) + len(tail), new[:to], new[to + 1:]
    for word in text.split():
        if len(word) >= least and word.startswith(head) and word.endswith(tail):
            word = before + word[len(head):len(word) - len(tail)] + behind if to >= 0 else new
        if word:                                                    # (no blank for a word that becomes nothing)
            size += len(word) + 1
            if size > LONGEST + 1:                                  # (longer than is followed: it is not made. A long text put to each of thousands of words
                return _too_long(new, text, True)                   # took gigabytes, in a makefile of a few lines)
            out.append(word)
    return " ".join(out)


def _put_for(old: str, new: str, text: str) -> str:
    """The same for a pattern without %: each word that is this one"""
    out, at, n, size = [], 0, len(text), 0                          # type: List[str], int, int, int
    while True:
        p = text.find(old, at) if old else _TO_THE_END_RE.match(text, at).end()                    # type: ignore[union-attr]
        if p < 0:
            return "".join([*out, text[at:]]) if size + n - at <= LONGEST else _too_long(new, text, True)
        end = p + len(old)
        is_one = (p == 0 or text[p - 1].isspace()) and (end >= n or text[end].isspace())
        out += [text[at:p], new if is_one else old]
        size += p - at + len(out[-1])
        if size > LONGEST:                                          # (longer than is followed: it is not made)
            return _too_long(new, text, True)
        at = end
        if at >= n:
            return "".join(out)


def _mark(*texts: str) -> str:
    """The mark of what nobody follows that stands in one of the texts, or nothing"""
    return next((mark for mark in (HIDDEN, BROUGHT, HOLE) if any(mark in one for one in texts)), "")


def _directory(word: str) -> str:
    return word[:word.rfind("/") + 1] or "./"


def _suffix_at(word: str) -> int:
    at = word.rfind(".")
    return at if at > word.rfind("/") else len(word)


def _lines_joined(text: str) -> str:
    """The lines that go on are one, with a blank for the backslash and the blanks around it. (The blanks before it are taken off each part: looked for in
    front of every blank, a long row of blanks took four times as long for twice the row)"""
    parts = _GOES_ON_RE.split(text)
    return " ".join([part.rstrip(" \t") for part in parts[:-1]] + parts[-1:])


class Make:
    """The variables of a makefile, and what a reference comes to."""

    def __init__(self, text: str, shell: Callable[[str], Optional[str]]) -> None:
        self.shell = shell                                          # what a harmless command prints, or None
        self.steps = 0
        self.over = False                   # was a reference left alone: the steps of the file used up, or deeper than is followed? (The file is named)
        self.judged: Optional[Dict[str, None]] = {}                 # what old values of a name differ in, where a reference stands in it: is it harmless?
        self.left = False                   # was a value that can matter to a rule left out? (The file is named, and no more is asked about its values)
        self.held: Dict[str, List[str]] = {}
        self.at_once: Set[str] = set()                              # a := b: what a += c adds to it is worked out there too
        self.given: Dict[str, List[str]] = {}                       # what a shell was given for each $(shell ...) and X != ..., as the names were then
        self.said: Dict[str, Optional[str]] = {}                    # and what each of these commands prints
        self.done: Set[Tuple[str, str]] = set()                     # a := b: worked out where it is set, and not again
        self.of_rules: Dict[str, List[str]] = {}                    # all: a = b: what a name is for one rule only
        self.perhaps = 0
        self.prefixes = "\t"                                        # what a line of a recipe can begin with: .RECIPEPREFIX = >
        self.define(text)
        steps, over, judged, self.judged = self.steps, self.over, list(self.judged or ()), None
        self.steps = max(steps, MOST_STEPS - MOST_JUDGED_STEPS)     # (all lines are read: now it can be said what those references come to)
        if len(judged) > MOST_JUDGED or any(weighs(said, True) for rest in judged for said in self.fill(rest, {})) or self.over and not over:
            LEFT_OUT[0] += 1
        self.steps, self.over = steps, over

    def define(self, text: str) -> None:
        """Take in every variable that the lines set."""
        lines = _lines_joined(text).split("\n")
        i = perhaps = self.perhaps = 0                              # perhaps: how many ifeq ... endif stand around the line
        of_a_rule, prefix = False, "\t"                             # (a tab makes a recipe line only below a rule. Whatever sets a variable ends that)
        while i < len(lines):
            line = lines[i].rstrip("\r")
            i += 1
            many = _DEFINE_RE.match(line)
            if many:
                begin, deep = i, 1
                while i < len(lines) and deep:
                    deep += 1 if _DEFINE_RE.match(lines[i]) else -1 if _ENDS_RE.match(lines[i]) else 0
                    i += 1
                self.set(many.group(1), "\n".join(lines[begin:i - (not deep)]))
                of_a_rule = False
                continue
            if of_a_rule and line[:1] == prefix:
                continue
            line = line.lstrip("\t")
            line = _without_remark(line) if "#" in line else line
            when = _WHEN_RE.match(line)
            if when:
                self.perhaps = perhaps = max(perhaps + (1 if when.group(1) else -1), 0)
            one = _SET_RE.match(line) if "=" in line else None
            of_a_rule = one is None and (":" in line or of_a_rule and _ENDS_RULE_RE.match(line) is None)
            if one:
                name, how, value = one.group(2), one.group(3), one.group(4)
                if name == ".RECIPEPREFIX":
                    prefix = self.fill(value, {})[0][:1]
                    prefix = prefix if prefix not in ("", HOLE, HIDDEN) else "\t" if how != "+=" and "$" not in value else " "
                    self.prefixes += prefix
                if how != "+=":
                    (self.at_once.add if how in (":=", "::=") else self.at_once.discard)(name)
                of_one = line[:one.start(1)].strip() != ""
                if how == "+=":                                     # (certainly there: then it is no longer what it was. all: a += b is for that alone)
                    were = (self.held.get(name) if not of_one else self.values_of(name)) or [_OF_MAKE.get(name, "")]           # (CC += -O2: cc -O2)
                    if not perhaps and not of_one:
                        self.held[name] = []
                    now = self.fill(value, {}) if name in self.at_once else [value]
                    for old in list(were):
                        for more in now:
                            said = (old + " " + more).lstrip()
                            self.set(name, said, False, of_one)
                            if name in self.at_once:
                                self.done.add((name, said))
                elif how == "!=":
                    for command in self.fill(value, {}):
                        self.gives(value, command)
                        what = self.printed(command)
                        self.set(name, HOLE if what is None else what, False, of_one)
                elif how[0] == ":" and "$" in value:
                    for said in self.fill(value, {}):
                        self.set(name, said, False, of_one)
                        self.done.add((name, said))
                else:
                    self.set(name, value, how == "?=", of_one)
            elif "$(eval" in line or "${eval" in line:
                self.fill(line, {})

    def values_of(self, name: str) -> Optional[List[str]]:
        """What the lines say that a name is, for all rules or for one, and what make says where none of them does"""
        held = self.held.get(name)
        if held is None and name in _OF_MAKE:
            held = [_OF_MAKE[name]]
        return self.of_rules[name] + (held or []) if name in self.of_rules else held

    def set(self, name: str, value: str, unless: bool = False, of_one: bool = False) -> None:
        known = _OF_MAKE.get(name)
        held = (self.of_rules if of_one else self.held).setdefault(name, [known] if unless and known is not None else [])             # (CC ?= x: only for make -R)
        if self.perhaps and not held and not of_one:                # (ifdef X, a = b, endif: and where nobody set X it is nothing, or what the caller says)
            held.append(HOLE if known is None else known)
        self.steps += min(len(value), LONGEST) >> 8                 # (a long one costs more)
        value = value if len(value) <= LONGEST else _too_long(value, "", True)
        if value not in held:
            held.insert(0 if unless else len(held), value)
            if len(held) > MOST_TEXTS:                              # (the last one counts most)
                i = self.pair_in(held)
                held[i:i + 2] = [_one_for(held[i:i + 2], True)]

    def pair_in(self, held: List[str]) -> int:
        """Where two values stand that become one: the oldest two that differ in harmless words alone. Where no two do, the two oldest: what they
        differ in can matter to a rule, and the file is named"""
        for i in range(len(held) - 1) if not self.left else ():
            later: List[str] = []
            if _alike(held[i:i + 2], True, later) and (self.judged is not None or not later):
                if self.judged is not None:
                    self.judged.update(dict.fromkeys(later))
                    if len(self.judged) > MOST_JUDGED:              # (more than are asked about)
                        break
                return i
        if not self.left:
            self.left = True
            LEFT_OUT[0] += 1
        return 0

    def gives(self, written: str, command: str) -> None:
        """A shell is given this command, and that is how it stands in the file"""
        held = self.given.setdefault(written.strip(), [])
        if command not in held and len(held) < MOST_TEXTS:
            held.append(command)
        elif command not in held and not any(_same_but(one, command, True) for one in held):           # (a command that nobody looks at)
            LEFT_OUT[0] += 1

    def printed(self, command: str) -> Optional[str]:
        if command not in self.said:
            said = self.shell(command)
            self.said[command] = None if said is None else said.replace("\n", " ").rstrip()
        return self.said[command]

    def fill(self, text: str, given: Dict[str, str], deep: int = 0, most: int = MOST_TEXTS) -> List[str]:
        """What the text comes to"""
        rows, at = [], 0
        while True:
            i = text.find("$", at)
            if i < 0 or i + 1 >= len(text):
                break
            rows.append([text[at:i]])
            at, more = self.reference(text, i, given, deep)
            rows.append(more)
            if len(rows) > 2000:
                return [beyond(text)]
        rows.append([text[at:]])
        return _every(rows, most) or [HOLE]

    def reference(self, text: str, i: int, given: Dict[str, str], deep: int = 0) -> Tuple[int, List[str]]:
        """What stands at the dollar: where it ends, and what it can be"""
        end, out = self.at_dollar(text, i, given, deep)
        self.steps += sum(map(len, out)) >> 8                       # (what is long costs more: a few lines can make texts of thousands of signs, each handed on
        return end, out                                             # thousands of times, and a step was one whatever its length)

    def at_dollar(self, text: str, i: int, given: Dict[str, str], deep: int) -> Tuple[int, List[str]]:
        self.steps += 1
        opens = text[i + 1:i + 2]
        if opens == "$":
            return i + 2, ["$"]
        if opens not in ("(", "{"):
            return i + 2, self.value(opens, given, deep)
        end = _closing(text, i + 1, opens)
        inner = text[i + 2:end]
        if deep >= MOST_DEEP or self.steps > MOST_STEPS:            # (more than is followed)
            self.over = True                                        # (nobody says where what it is would have mattered)
            return end + 1, [HIDDEN]
        call = _CALLS_RE.match(inner)
        if call and call.group(1) in _FUNCTIONS:
            return end + 1, self.called(call.group(1), _arguments(call.group(2), _FUNCTIONS[call.group(1)], opens), given, deep + 1)
        out: List[str] = []
        for name in self.fill(inner, given, deep + 1):
            swap = _OTHERWISE_RE.match(name)
            if swap:
                old, new = swap.group(2), swap.group(3)
                old, new = (old, new) if _percent(old)[1] >= 0 else ("%" + _percent(old)[0], "%" + new)
                out += [_changed(old, new, one) for one in self.value(swap.group(1), given, deep + 1)]
            else:
                out += self.value(name, given, deep + 1)
        return end + 1, _few(out) or [HOLE]

    def value(self, name: str, given: Dict[str, str], deep: int) -> List[str]:
        if name in given:
            return [given[name]]
        held = self.values_of(name)                                 # ($(a ) is not $(a): a name that nothing sets)
        if not name.strip():
            return [""]
        if held is None and name in "123456789":                    # $(1), where nobody calls
            return [""]
        if held is None:                                            # (of a file that is included, or of the one who calls make)
            return [HOLE]
        if deep >= MOST_DEEP or self.steps > MOST_STEPS:            # (more than is followed. The short form $a comes here without having been asked:
            self.over = True                                        # a = $a$a$a is three times itself at each of sixteen levels)
            return [HIDDEN]
        out: List[str] = []
        for one in held:
            out += self.fill(one, given, deep + 1) if "$" in one and (name, one) not in self.done else [one]
        return _few(out, True)

    def called(self, name: str, args: List[str], given: Dict[str, str], deep: int) -> List[str]:
        """$(name args): the arguments are not worked out yet"""
        fill = self.fill
        if name in _ASKS_THE_WORLD:
            return [HOLE]
        if name == "if":
            asked = fill(args[0].strip(), given, deep)              # (blanks that it comes to count as something)
            out = fill(args[1] if len(args) > 1 else "", given, deep) if any(asked) else []
            return _few(out + (fill(args[2], given, deep) if len(args) > 2 else [""]) if not all(asked) or _mark(*asked) else out)
        if name in ("or", "and"):
            out = []
            for i, arg in enumerate(args):
                some = fill(arg.strip(), given, deep)
                last = i == len(args) - 1
                if name == "or":
                    out += [one for one in some if one or last]
                    if all(some) and not _mark(*some):
                        return _few(out)
                elif last:
                    out += some
                elif not any(some):
                    return [""]
            return _few(out) or [""]
        if name == "foreach" and len(args) == 3:
            out = []
            for var in fill(args[0].strip(), given, deep)[:1]:
                for words in fill(args[1], given, deep):
                    self.steps += min(len(words.split()), 1000)     # (each word is a turn)
                    if len(words.split()) > 1000:
                        out.append(beyond(words))
                        continue
                    out += _every([part for i, word in enumerate(words.split()) for part in ([" "] * (i > 0), fill(args[2], {**given, var: word}, deep)) if part])
            return _few(out) or [""]
        if name == "let" and len(args) == 3:
            names, out = args[0].split(), []
            for words in fill(args[1], given, deep):
                row = words.split(None, len(names) - 1) if names else []
                some = {one: row[i] if i < len(row) else "" for i, one in enumerate(names)}
                out += fill(args[2], {**given, **some}, deep)
            return _few(out) or [""]
        if name == "call":
            return self.asked_for(args, given, deep)
        if name == "value":
            return _few(said for one in fill(args[0].strip(), given, deep) for said in self.values_of(one) or [HOLE])
        out = []
        if name == "intcmp":
            for a, b in _each([fill(arg, given, deep) for arg in (args + ["", ""])[:2]]):
                known = _NUMBER_RE.match(a) is not None and _NUMBER_RE.match(b) is not None
                sign = (int(a) > int(b)) - (int(a) < int(b)) if known else 0
                if len(args) < 3:
                    out += [str(int(a)) if sign == 0 else ""] if known else [HOLE]
                    continue
                at = sign + 1 if len(args) > 4 else min(sign + 1, 1)                                # (less, equal, more; or less, and not less)
                out += [one for i, arg in enumerate((args[2:] + ["", ""])[:max(len(args) - 2, 2)]) if not known or i == at for one in fill(arg, given, deep)]
            return _few(out) or [HOLE]
        for one in _each([fill(arg, given, deep) for arg in args]):
            if name == "shell":
                self.gives(args[0], one[0])
            out.append(self.worked_out(name, one))
            if name in _OF_WORDS and any(HOLE in arg for arg in one):                               # (what nobody knows can be nothing, too)
                out.append(self.worked_out(name, [arg.replace(HOLE, "") for arg in one]))
        return _few(out) or [HOLE]

    def asked_for(self, args: List[str], given: Dict[str, str], deep: int) -> List[str]:
        """$(call f,a,b)"""
        out: List[str] = []
        for one in _each([self.fill(arg if i else arg.strip(), given, deep) for i, arg in enumerate(args)]):
            name = one[0].strip()
            if name in _FUNCTIONS:
                out.append(self.worked_out(name, one[1:]) if name not in ("if", "or", "and", "foreach", "call", "let", "value") else HOLE)
                continue
            some = {**given, **{str(i): arg for i, arg in enumerate(one)}, **{str(i): "" for i in range(len(one), 10)}}
            for body in self.values_of(name) or [HOLE]:
                out += [body] if (name, body) in self.done else self.fill(body, some, deep)
        return _few(out) or [HOLE]

    def worked_out(self, name: str, args: List[str]) -> str:
        """A function of the texts it is given"""
        a, b, c = (args + ["", "", ""])[:3]
        if name == "subst":
            if a and len(c) + c.count(a) * (len(b) - len(a)) > LONGEST:                             # (longer than is followed: it is not made at all. A makefile of
                return _too_long(b, c, True)                        # 477 signs took three gigabytes)
            return c.replace(a, b) if a else c + b
        if name == "patsubst":
            return _changed(a.strip(), b.strip(), c)
        if name == "strip":
            return " ".join(a.split())
        if name == "findstring":
            return a if a in b else _mark(a, b)
        if name in ("filter", "filter-out"):                        # (a word that nobody knows can be one of them, and none)
            some = a.split()
            return " ".join(word for word in b.split() if _mark(word) or any(_fits(one, word) is not None for one in some) == (name == "filter")) or _mark(a)
        if name == "sort":
            return " ".join(sorted(set(a.split())))
        if name in ("word", "wordlist"):
            try:
                begin, end = int(a), int(b if name == "wordlist" else a)
            except ValueError:
                return HOLE
            some = (c if name == "wordlist" else b).split()
            before = _mark(*some[:max(end, 0)])                     # (that can be several words)
            return " ".join(some[max(begin, 1) - 1:max(end, 0)]) if not before else before
        if name == "words":
            return HOLE if _mark(a) else str(len(a.split()))
        if name in ("firstword", "lastword"):
            return (a.split() or [""])[0 if name == "firstword" else -1]
        if name in ("dir", "notdir", "suffix", "basename"):
            each = {"dir": _directory, "notdir": lambda w: w[w.rfind("/") + 1:], "suffix": lambda w: w[_suffix_at(w):], "basename": lambda w: w[:_suffix_at(w)]}[name]
            return " ".join(one for one in map(each, a.split()) if one or name in ("basename", "notdir")) or _mark(a)
        if name in ("addsuffix", "addprefix"):
            words = b.split()
            if sum(map(len, words)) + len(words) * (len(a) + 1) > LONGEST + 1:
                return _too_long(a, b, True)                        # (as above)
            return " ".join(word + a if name == "addsuffix" else a + word for word in words)
        if name == "join":
            x, y = a.split(), b.split()
            return " ".join((x[i] if i < len(x) else "") + (y[i] if i < len(y) else "") for i in range(max(len(x), len(y))))
        if name == "shell":
            said = self.printed(a)
            return HOLE if said is None else said
        if name == "eval":
            self.define(a)
        return ""                                                   # info, warning, error


def _without_remark(line: str) -> str:
    """A = b\\#c $(shell echo d#e) # f: the last one alone begins a remark. (A backslash before it makes it a sign, and two of them are one)"""
    out, i, n = [], 0, len(line)                                    # type: List[str], int, int
    while i < n:
        m = _TO_A_REMARK_RE.match(line, i)
        out.append(m.group(1))                                      # type: ignore[union-attr]
        i = m.end(1)                                                # type: ignore[union-attr]
        if i >= n:
            break
        if line[i] == "$":
            end = i + 2 - (line[i + 1:i + 2] == "\\")
            if line[i + 1:end] in ("(", "{"):
                opens, closes, deep = line[i + 1], ")" if line[i + 1] == "(" else "}", 1
                while end < n and deep:
                    deep += (line[end] == opens) - (line[end] == closes)
                    end += 1
            out.append(line[i:end])
            i = end
            continue
        signs = m.group(2) or ""                                    # type: ignore[union-attr]
        out.append("\\" * (len(signs) // 2))
        if len(signs) % 2 == 0:
            break
        out.append("#")
        i += len(signs) + 1
    return "".join(out)


def _each(rows: List[List[str]]) -> List[List[str]]:
    """Every row of arguments that can be made of these"""
    out: List[List[str]] = [[]]
    for row in rows:
        out = [a + [b] for a in out for b in row]
        if len(out) > MOST_TEXTS:
            LEFT_OUT[0] += any(weighs(one, True) for some in out[MOST_TEXTS - 1:] for one in some)
            out[MOST_TEXTS - 1:] = [[_one_for([some[i] for some in out[MOST_TEXTS - 1:]]) for i in range(len(out[0]))]]
    return out


def closing(text: str, i: int, opens: str, last: Optional[int] = None) -> int:
    """Where the bracket ends that opens at i, before `last`. (make counts brackets of that one kind, whatever else stands there.)"""
    closes, deep = ")" if opens == "(" else "}", 0
    last = len(text) if last is None else last
    for at in range(i, last):
        if text[at] == opens:
            deep += 1
        elif text[at] == closes:
            deep -= 1
            if not deep:
                return at
    return last


_closing = closing


def _arguments(text: str, most: int, opens: str) -> List[str]:
    """The arguments of a function: commas in brackets of the kind it stands in itself are none of its own"""
    out: List[str] = []
    begin = deep = 0
    for i, c in enumerate(text):
        if c == opens:
            deep += 1
        elif c == (")" if opens == "(" else "}"):
            deep -= 1
        elif c == "," and not deep and (not most or len(out) < most - 1):
            out.append(text[begin:i])
            begin = i + 1
    return out + [text[begin:]]


# ---------------------------------------------------------------------------------------------------------------------------
# Workflows: ${{ ... }}
# ---------------------------------------------------------------------------------------------------------------------------

_TOKEN_RE = re.compile(r"\s*(?:'((?:[^']|'')*)'|(0x[0-9a-fA-F]+|[-+]?\d+(?:\.\d+)?(?:[eE][-+]?\d+)?)|(\|\||&&|[!=<>]=|[!<>()\[\],.*])|([A-Za-z_][\w-]*))")


class _Unknown:
    """What nobody can know"""


UNKNOWN = _Unknown()
NO = _Unknown()                                                     # something that counts as a no: nobody can say more of it


def _can_be(value: Any, true: bool) -> bool:
    return not true if value is NO else isinstance(value, _Unknown) or _is_true(value) is true


def _is_true(value: Any) -> bool:
    return not (value is None or value is False or value == "" and isinstance(value, str) or isinstance(value, (int, float)) and not value)


def _as_text(value: Any) -> str:
    if isinstance(value, _Unknown):
        return HOLE
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, float) and value == int(value):
        return str(int(value))
    return "Object" if isinstance(value, dict) else "Array" if isinstance(value, list) else str(value)


class Expression:
    """One expression of a workflow. Each step gives every value that it can have."""

    def __init__(self, text: str, look: Callable[[str], Optional[List[str]]]) -> None:
        self.look = look                                            # what is known of a name: env.A, matrix.a, inputs.a
        self.tokens: List[Tuple[str, Any]] = []
        self.at, self.too_long, self.left_out = 0, False, False
        at, text = 0, text.rstrip()
        while at < len(text):
            m = _TOKEN_RE.match(text, at)
            if m is None or len(self.tokens) > 1000:
                self.too_long, self.tokens = m is not None, []
                break
            said, number, sign, name = m.groups()
            self.tokens.append(("text", said.replace("''", "'")) if said is not None else ("number", number) if number else ("sign", sign) if sign else ("name", name))
            at = m.end()

    def texts(self) -> List[str]:
        """What it can put into the line"""
        if not self.tokens:
            return [HIDDEN if self.too_long else HOLE]
        try:
            out = self.either(0)
        except (IndexError, ValueError, RecursionError, KeyError, TypeError):
            return [HOLE]
        said = [one if len(one) <= LONGEST else beyond(one) for one in map(_as_text, out)]
        return few(said + [HIDDEN] * self.left_out, most=MOST_GIVEN + 2) if self.at == len(self.tokens) and said else [HOLE]

    def few(self, values: List[Any]) -> List[Any]:
        """So many of them at most; and it is remembered when some are left out"""
        self.left_out = self.left_out or len(values) > MOST_GIVEN + 1
        LEFT_OUT[0] += any(isinstance(one, str) and asked_in(one) >= 1 for one in values[MOST_GIVEN + 1:])
        return values[:MOST_GIVEN + 1]

    def is_next(self, *signs: str) -> bool:
        return self.at < len(self.tokens) and self.tokens[self.at][0] == "sign" and self.tokens[self.at][1] in signs

    def take(self, *signs: str) -> bool:
        found = self.is_next(*signs)
        self.at += found
        return found

    def either(self, deep: int) -> List[Any]:
        if deep > MOST_DEEP:
            raise ValueError
        out = self.both(deep)
        while self.take("||"):
            more = self.both(deep)
            out = self.few([one for one in out if _can_be(one, True)] + (more if any(_can_be(one, False) for one in out) else []))
        return out

    def both(self, deep: int) -> List[Any]:
        out = self.compared(deep)
        while self.take("&&"):
            more = self.compared(deep)
            out = self.few([NO if one is UNKNOWN else one for one in out if _can_be(one, False)] + (more if any(_can_be(one, True) for one in out) else []))
        return out

    def compared(self, deep: int) -> List[Any]:
        out = self.one(deep)
        while self.take("==", "!=", "<", ">", "<=", ">="):
            self.one(deep)
            out = [UNKNOWN]                                         # (what a comparison says is not worked out: both ways are)
        return out

    def one(self, deep: int) -> List[Any]:
        if self.take("!"):
            self.one(deep + 1)
            return [UNKNOWN]
        kind, said = self.tokens[self.at]
        self.at += 1
        if kind == "text":
            out = [said]
        elif kind == "number":
            out = [int(said, 16) if said[:2] == "0x" else float(said)]
        elif kind == "sign":
            if said != "(":
                raise ValueError
            out = self.either(deep + 1)
            if not self.take(")"):
                raise ValueError
        elif self.take("("):
            args = []
            while not self.take(")"):
                args.append(self.either(deep + 1))
                if not self.take(",") and not self.is_next(")"):
                    raise ValueError
            out = self.called(said.lower(), args)
        elif said.lower() in ("true", "false", "null"):
            out = [{"true": True, "false": False, "null": None}[said.lower()]]
        else:
            return self.named(said, deep)
        return self.parts(out, deep)

    def parts(self, out: List[Any], deep: int) -> List[Any]:
        """fromJSON('["a", "b"]')[0]"""
        while self.is_next(".", "["):
            if self.take("."):
                key: List[Any] = [self.tokens[self.at][1]]
                self.at += 1
            else:
                self.at += 1
                key = self.either(deep + 1)
                if not self.take("]"):
                    raise ValueError
            got = []
            for one in out:
                for k in key:
                    k = int(k) if isinstance(k, float) and isinstance(one, list) else k
                    got.append(one[k] if isinstance(one, dict) and k in one or isinstance(one, list) and isinstance(k, int) and 0 <= k < len(one) else UNKNOWN)
            out = self.few(got)
        return out

    def named(self, name: str, deep: int) -> List[Any]:
        """env.A, matrix['a'], github.event.inputs.a: known by its last name, when that is set in this file"""
        whole = [name]
        while self.is_next(".", "["):
            if self.take("."):
                whole.append(str(self.tokens[self.at][1]))
                self.at += 1
            else:
                self.at += 1
                key = self.either(deep + 1)
                whole.append(str(key[0]) if len(key) == 1 and isinstance(key[0], str) else HOLE)
                if not self.take("]"):
                    raise ValueError
        first = whole[0].lower()                                    # (github.…: what the runner says of the event. Of that, a file gives the default of an input)
        asked = len(whole) > 1 and first not in ("secrets", "runner") and (first != "github" or [one.lower() for one in whole[1:-1]] == ["event", "inputs"])
        held = self.look(whole[-1]) if asked else None
        return list(held) + [UNKNOWN] if held else [UNKNOWN]

    def called(self, name: str, args: List[List[Any]]) -> List[Any]:
        if name == "case":                                          # case(a, 'x', b, 'y', 'z')
            return self.few([one for i, arg in enumerate(args) if i % 2 or i == len(args) - 1 for one in arg])
        out: List[Any] = []
        for one in _each_value(args, self.few):
            out.append(self.worked_out(name, one))
        return out or [UNKNOWN]

    def worked_out(self, name: str, args: List[Any]) -> Any:
        if name == "format" and args and isinstance(args[0], str):
            rest = args[1:]

            def put(m: "re.Match[str]") -> str:
                if m.group(1) is None:
                    return m.group()[0]
                return _as_text(rest[int(m.group(1))]) if int(m.group(1)) < len(rest) else HOLE
            return re.sub(r"\{(\d{1,4})\}|\{\{|\}\}", put, args[0])
        if name == "join" and args:
            sep = _as_text(args[1]) if len(args) > 1 else ","
            return sep.join(map(_as_text, args[0])) if isinstance(args[0], list) else UNKNOWN if isinstance(args[0], _Unknown) else _as_text(args[0])
        if name == "fromjson" and args and isinstance(args[0], str) and HOLE not in args[0]:
            try:
                return json.loads(args[0])
            except (ValueError, RecursionError):
                return UNKNOWN
        if name == "tojson" and args and not isinstance(args[0], _Unknown):
            return json.dumps(int(args[0]) if isinstance(args[0], float) and args[0] == int(args[0]) else args[0], indent=2, ensure_ascii=False, default=lambda one: HOLE)
        return UNKNOWN


def _each_value(rows: List[List[Any]], few: Callable[[List[Any]], List[Any]]) -> List[List[Any]]:
    out: List[List[Any]] = [[]]
    for row in rows:
        out = few([a + [b] for a in out for b in row])
    return out
