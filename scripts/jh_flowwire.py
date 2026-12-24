"""The value-flow reading (jh_flow) put to use by the scan: for JH102, JH103 and JH104 in Python, JavaScript and
TypeScript, and for nothing else. jh_rules hands over the findings a rule's patterns made on one file; apply()
hands them back, each one as it was unless the reading proves something about it:

    request   request input provably reaches the text (verdict "request", confidence "high"): the finding keeps
              its rating, its message gains one sentence naming the lines the input travels through, and
              extra["flow"] holds the verdict and the trace. A sink proven this way that no finding of the rule
              stands for becomes a finding of the rule, on the sink's line, only while NEW_FINDINGS is on.
    fixed     the text is provably constant (a verdict PROOF_VERDICTS lists for the file's language, confidence
              "high"): the finding keeps its rating and its place on the list, its message gains the sentence
              FIXED_NOTE, and extra["flow"] is {"verdict": "fixed"}. With --set-aside-fixed-text the scan leaves
              it out of the list and counts it (set_aside["flow_fixed"]).

Every other verdict, any "medium" confidence, and any doubt about which call a finding stands for leave the
finding exactly as the patterns made it. A file the reading does not analyse (a limit, a syntax error, an
internal error) is left alone whole.

When a finding is said to hold fixed text (proved_fixed). The patterns know a line; the reading knows calls and the
expressions that build text. A line is tied to a call only where nothing else can be meant:
  - every sink of the rule's kind and every build whose lines hold the finding's line is "fixed" at "high": one
    "unknown", "request", "sanitised", "bound" or "medium" among them keeps the finding. JH102 and JH103 name a
    call: for them a build that begins before a sink on the finding's line and ends where it ends or later is not
    counted, as it is text built around what the call returns (`out += (eval(src))`), never the text it runs;
  - a sink stands for the line only on the line its call starts on, or on the lines of its text argument when
    the reading gives them (text_line, text_end_line). The other lines of a call that runs over several are not
    its own: a callback handed to it has its body there. JH103 in Python names a call by `shell=` on another of
    its lines too, where that is the call's own keyword: one parenthesis deep in it, with strings and comments
    blanked (_shell_keyword);
  - on the line the call starts on, the finding must be in the call (_in_call): at or after the sink's start,
    with no other expression begun in between. JH102 and JH103 name a call, so it must be the sink's own name
    (no other call opens between the two); JH104 names text, anywhere in the call;
  - the reading counts columns in UTF-8 bytes where the scan counts characters: each is turned into the
    scan's count before the two are compared (_ccol);
  - with no sink on the line, a "fixed" build alone is not enough (the text may be added to later and run
    elsewhere): a sink of the kind must name the build's lines in its trace, and every sink that does must be
    "fixed" at "high". JH104 only.
When unsure, the finding stays.

Which finding carries a proof of input (apply). A finding stands for the sink of the rule's kind or the build with
the fewest lines among those on its line (stands_for); a sink reaches a later line of its own call only if no
function starts in between.
  - a finding that stands for a "request" sink carries the sink's proof;
  - a "request" sink with no such finding looks for a finding of the text it runs: one that stands for a
    "request" build which the sink's trace passes, or which begins on the line below a traced line (the statement
    starts there and the text on the next line); or one on a traced line where the reading has nothing. The
    nearest carries the proof. If there is none, the sink becomes a finding: the same call is never listed twice;
  - a finding left over that stands for a "request" build carries the build's proof; and one on a line where the
    reading has nothing carries the proof of a "request" build that ends on the line above or begins on the line
    below, if no finding stands for that build.
A finding proven fixed carries no proof of input, and a finding never borrows the proof of a neighbouring call.

Which files are read. A file with a pattern finding of one of the three rules is read. A file with none is read
only while NEW_FINDINGS is on (otherwise the reading could change nothing in it), and then only if it could hold a
sink the reading knows at confidence "high" (may_hold_sink): a new finding needs one. The
test is on words, and the words come from the reading's own sink tables when this module is imported; nothing
here knows a framework or the shape of a handler. A minified file, a file over MAX_BYTES and a file whose lines
the scan and the reading would count differently are not read.

Standard library only. Nothing here runs a file."""
from __future__ import annotations

import ast
import re
from typing import Any, Dict, FrozenSet, List, Optional, Sequence, Tuple

import jh_flow
import jh_flowcore
from jh_core import Finding, Rule, SourceFile, is_test_path, make_finding, redact_secrets, trim, visible_text

RULE_KIND = {"JH102": "code", "JH103": "command", "JH104": "sql", "JH113": "path"}
# The rules no pattern stands for: every sink of the rule's kind the reading proves request input reaches is a finding
# of the rule (see apply), whatever NEW_FINDINGS says; for a path, only a call that opens, reads, writes, deletes,
# lists, moves or sends a file or a folder (jh_flow.PATH_FINDING_CALLS), never one that only asks whether it is there,
# and only where the request is read and the path built in the function that makes the call (see _one_function).
# JH113 itself is not shipped (jh_rules.PATH_TRAVERSAL is in no rule table, and says why), so as shipped no scan asks
# for it; this is the wiring it runs on in the tests and on the day it returns.
READING_RULES = frozenset(("JH113",))
# the kinds of sink a reading records: those of the rules here
KINDS = frozenset(RULE_KIND.values())
LANGS = ("python", "js", "ts")
MAX_BYTES = 1_000_000           # a larger file is not read, and neither is a minified one
# The verdicts that prove the text of a finding fixed, by the file's language. A verdict joins a language's tuple only
# after a review of the reading and the regression battery show no finding wrongly removed by it there.
#   "bound" (values handed over as parameters) is in none: the reading gives it to a tagged template whose value
#   is raw SQL made by another call, and to a method that was replaced.
#   JavaScript and TypeScript have none: a review found "fixed" given wrongly there (an array changed in place, a
#   field written through brackets or Object.assign, a labelled break, a direct eval, .call and .bind).
# A match on a verdict that is not listed leaves the finding exactly as the patterns made it.
PROOF_VERDICTS = {"python": ("fixed",), "js": (), "ts": ()}

# A finding the pattern already rates as a fixed literal claims only that a shell is used with fixed text. A proof
# that the text is fixed confirms that claim rather than showing it false, so it never takes such a finding off.
LITERAL_NOTE = "The command is a fixed literal"
PROOF_CONFIDENCE = "high"
# Each finding is held against each place the reading has. In a file with more pairs than this (a thousand calls and as
# many findings, all in one file) the findings stay as they are, every one listed: only their notes are left out.
MOST_PAIRS = 1000000
TRACE_STEPS = 12
TRACE_TEXT = 120
SENTENCE = "Input from the request reaches this text: %s."
# What a finding says whose text is proven fixed. It stays listed and rated as it was: the proof is the reading's, of
# one file, and a fault in the reading must not hide a finding nobody then looks at.
FIXED_NOTE = ("Following the values in this file, jankhunt42 saw nothing here but text written in the program itself. "
              "It can miss a way in, so the finding stays listed: check where each part comes from.")
# What a pattern rule says of a finding in test code, said of a finding made here too (jh_rules and
# jh_checks.dynamic_exec): JH102 and JH104 are minor there at low confidence, and JH104 says why.
TEST_NOTE = {"JH102": "", "JH104": " It is in test code, where it is usually test data."}
# A sink the reading proves request input reaches, that no finding of the rule stands for, made a finding of the rule
# (see apply). Off: judged on the corpus on 19 December before it shipped, both rules' findings made this way were
# more than one in ten wrong. JH103: values checked by a helper in another file, which a reading of one file cannot
# see; a file the request writes taken for one a shell started later may run; an argument list built up with append
# read as a whole. JH104: fixed pieces repeated as many times as the request chooses, with a backslash in a quoted
# literal, which only some databases read as an escape. It returns once these are told apart. Tests switch it on.
NEW_FINDINGS = False

# JH103 claims that a shell reads the command. Where the reading finds request input in a command only as an element
# a program may read as one of its options (one that begins with a dash, with no "--" before it), with no shell
# reading it as text, that is not the claim, and no finding is made of it (a finding the patterns made there is
# left as it is). A shell or an interpreter that reads the input as code, a program the input chooses, and an
# option written in the code whose value is the input are each still reported.

# The one type of a sink's receiver that the reading gives in its code and not in a table: the result of any call
# into this module (jh_flowcore.call_ref), whose text-taking methods are TEXT_CLAUSE_METHODS. A test compares this
# with jh_flowcore's text, and fails when another type of a sink's receiver is given in code.
TEXT_CLAUSE_TYPE = "sql.clause"
CODE_TYPES = {TEXT_CLAUSE_TYPE: "sqlalchemy"}

_UNSET = object()
_WORD = re.compile(r"[A-Za-z_$][\w$]*")
_QUOTED_NAME = re.compile(r"""["'`]([\w$@][\w$.@/:-]{0,120})["'`]""")
# line ends the scan does not count (it splits on "\n" alone) and the reading's parsers do: line numbers would differ
_OTHER_LINE_END = {"python": re.compile("\r(?!\n)"), "js": re.compile("\r(?!\n)|[\u2028\u2029]"),
                   "ts": re.compile("\r(?!\n)|[\u2028\u2029]")}


# ---------------------------------------------------------------------------------------------------------------
# Which files are read
# ---------------------------------------------------------------------------------------------------------------

def wanted(sf: SourceFile) -> bool:
    """Whether the reading may be asked about this file at all."""
    if sf.lang not in LANGS or "minified" in sf.kinds:
        return False
    text = sf.text
    if len(text) > MAX_BYTES or (len(text) * 4 > MAX_BYTES and len(text.encode("utf-8", "replace")) > MAX_BYTES):
        return False
    return not _OTHER_LINE_END[sf.lang].search(text)


class Reading(object):
    """One file's reading, sorted for the questions asked here."""
    __slots__ = ("sinks", "builds")

    def __init__(self, result: Any) -> None:
        self.sinks: Dict[str, List[Any]] = {kind: [] for kind in RULE_KIND.values()}
        for s in result.sinks:
            if s.kind in self.sinks:
                self.sinks[s.kind].append(s)
        self.builds: List[Any] = list(result.builds)


def reading(sf: SourceFile) -> Optional[Reading]:
    """The file's reading, made at most once for a file however often it is scanned; None when the file is not
    one to read, or the reading did not analyse it."""
    got = sf.__dict__.get("_flow_reading", _UNSET)
    if got is not _UNSET:
        return got
    got = None
    if wanted(sf):
        try:
            path = sf.fs_rel or sf.rel
            result = (jh_flow.analyse_python(sf.text, path, kinds=KINDS) if sf.lang == "python"
                      else jh_flow.analyse_js(sf.text, path))
            if result.analysed:
                got = Reading(result)
        except Exception:               # it should not raise; if it does, the file is left as the patterns read it
            got = None
    sf.__dict__["_flow_reading"] = got
    return got


def _pieces(name: str) -> FrozenSet[str]:
    return frozenset(_WORD.findall(name))


def _last_word(name: str) -> str:
    """The word a call to a dotted name is written with: its last name, or for a module that is itself the
    function ("cross-spawn"), the last word of the module's name, which the file holds in its import string."""
    words = _WORD.findall(name.rsplit(".", 1)[-1])
    return words[-1] if words else name


def _types_in(value: object) -> List[str]:
    """The type names a table's value may carry: itself, an element of it, or what a sink "makes"."""
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        return [value["makes"]] if isinstance(value.get("makes"), str) else []
    if isinstance(value, (tuple, list)):
        return [t for item in value for t in _types_in(item)]
    return []


def sink_requirements(lang: str) -> List[Tuple[str, str, Optional[Tuple[FrozenSet[str], ...]]]]:
    """For each entry of the reading's sink tables that can give a sink at confidence "high": (the entry, a word
    the file must hold, and groups of words of which one whole group must be there too, or None).

    The word is the name the call is written with: a function's last name, a method's name. The groups are the
    names that bring the thing in: for a function, its module under any name the tables know it by; for a method
    of a typed object, whatever the tables say makes an object of that type (a constructor, an annotation, an
    imported object, a method or attribute of another typed object, followed back to names). A type no table
    entry makes has no groups, and its methods are asked for by name alone. Sinks known only by a method's name
    are never "high" and are left out (MEDIUM_SQL_METHODS, NAMED_SINK_METHODS, NAMED_TAGS)."""
    t = jh_flowcore.LANGS[lang]
    builtins = {"builtins", "globalThis", getattr(t, "BUILTINS", "builtins")}
    aliases: Dict[str, str] = {}
    for table in ("ALIASES", "MODULE_ALIASES"):
        aliases.update({k: v for k, v in (getattr(t, table, None) or {}).items()
                        if isinstance(k, str) and isinstance(v, str)})

    def head(name: str) -> str:
        return name.split(".", 1)[0]

    def modules(name: str) -> Optional[Tuple[FrozenSet[str], ...]]:
        """The module a dotted name starts with, under every name an alias gives it; None for a built-in."""
        roots, grew = {head(name)}, True
        while grew:
            grew = False
            for k, v in aliases.items():
                if head(v) in roots and head(k) not in roots:
                    roots.add(head(k))
                    grew = True
        if roots & builtins:
            return None
        return tuple(sorted((_pieces(r) for r in roots), key=sorted))

    def spelt(name: str) -> List[FrozenSet[str]]:
        """What a file that uses a dotted name must hold: its last name, and its module under one of its names."""
        last = _pieces(name.rsplit(".", 1)[-1])
        heads = modules(name) if "." in name else None
        return [last | h for h in heads] if heads else [last]

    # every type a table can give: by a name (a set of word groups), or from another type
    named: Dict[str, set] = {}
    derived: Dict[str, set] = {}
    known_types = {k[0] for name in jh_flowcore.TABLE_DEFAULTS for k in _dict(t, name) if isinstance(k, tuple)
                   and k and isinstance(k[0], str)}
    for name in jh_flowcore.TABLE_DEFAULTS:
        if name == "TYPE_NAMES":            # what a type is called in a report, not what makes one
            continue
        for k, v in _dict(t, name).items():
            for typ in _types_in(v):
                if isinstance(k, tuple) and k and isinstance(k[0], str):
                    derived.setdefault(typ, set()).add(k[0])
                elif isinstance(k, str):
                    if k in known_types:
                        derived.setdefault(typ, set()).add(k)
                    named.setdefault(typ, set()).update(spelt(k))
                    for a, target in aliases.items():       # the same thing under another name
                        if target == k:
                            named[typ].update(spelt(a))
    for typ, module in CODE_TYPES.items():
        named.setdefault(typ, set()).add(_pieces(module))
    for bare, full in _dict(t, "ANNOTATION_NAMES").items():     # a type named without its module
        for typ in _types_in(_dict(t, "ANNOTATION_TYPES").get(full)):
            named.setdefault(typ, set()).add(_pieces(bare))

    def makers(typ: str) -> Optional[Tuple[FrozenSet[str], ...]]:
        seen, todo, groups = set(), [typ], set()
        while todo:
            cur = todo.pop()
            if cur in seen:
                continue
            seen.add(cur)
            groups |= named.get(cur, set())
            todo.extend(derived.get(cur, ()))
        groups.discard(frozenset())
        return tuple(sorted(groups, key=sorted)) if groups else None

    out: List[Tuple[str, str, Optional[Tuple[FrozenSet[str], ...]]]] = []
    read = set(RULE_KIND.values())              # a sink of a kind no rule of the scan reports holds no finding
    for ref, spec in t.SINK_FUNCS.items():
        if isinstance(spec, dict) and spec.get("kind") not in read:
            continue
        out.append(("SINK_FUNCS %s" % ref, _last_word(ref), modules(ref)))
        for a, target in aliases.items():
            if target == ref:
                out.append(("SINK_FUNCS %s (as %s)" % (ref, a), _last_word(a), modules(ref)))
    for typ, method in t.SINK_METHODS:
        out.append(("SINK_METHODS %s.%s" % (typ, method), method, makers(typ)))
    objects = sorted(getattr(t, "PATH_OBJECTS", ()) or ())
    for method, how in sorted(_dict(t, "PATH_METHODS").items()):    # a path object's: whatever makes one
        if isinstance(how, dict) and how.get("kind") in read and objects:
            groups = set()
            for ref in objects:
                groups.update(modules(ref) or ())
            out.append(("PATH_METHODS %s" % method, method, tuple(sorted(groups, key=sorted)) or None))
    for key, how in _dict(t, "TAG_TYPES").items():
        if not (isinstance(how, tuple) and len(how) == 3 and how[2]):
            continue                        # a tag that runs nothing
        if isinstance(key, tuple):
            out.append(("TAG_TYPES %s.%s" % key, key[1], makers(key[0])))
        else:
            for group in makers(key) or ():     # a tag known by its object alone: whatever makes the object
                out.append(("TAG_TYPES %s" % key, sorted(group)[0], (group,)))
            if not makers(key):
                out.append(("TAG_TYPES %s" % key, "", None))
    for ref, how in _dict(t, "TAGS").items():
        if isinstance(how, tuple) and len(how) == 3 and how[2]:
            out.append(("TAGS %s" % ref, ref.rsplit(".", 1)[-1], modules(ref)))
    for method in sorted(getattr(t, "TEXT_CLAUSE_METHODS", ())):        # methods of a "sql.clause" object
        out.append(("TEXT_CLAUSE_METHODS %s" % method, method, makers(TEXT_CLAUSE_TYPE)))
    managers = tuple(sorted((frozenset((a,)) for a in getattr(t, "DJANGO_MANAGER_ATTRS", ())), key=sorted))
    for method in sorted(getattr(t, "DJANGO_MANAGER_SINKS", ())):       # Model.objects.raw: the manager is named
        out.append(("DJANGO_MANAGER_SINKS %s" % method, method, managers or None))
    return out


def _dict(tables: Any, name: str) -> Dict[Any, Any]:
    got = getattr(tables, name, None)
    return got if isinstance(got, dict) else {}


# derived once, when the scan first meets a file of the language: {word: None (enough alone) or groups}
REQUIREMENTS: Dict[str, Dict[str, Optional[Tuple[FrozenSet[str], ...]]]] = {}
for _lang in LANGS:
    _table: Dict[str, Optional[Tuple[FrozenSet[str], ...]]] = {}
    for _entry, _word, _groups in sink_requirements(_lang):
        if _word in _table and (_table[_word] is None or _groups is None):
            _table[_word] = None            # one entry asks for the word alone: the word alone is enough
        else:
            _table[_word] = tuple(sorted(set(_table.get(_word) or ()) | set(_groups or ()), key=sorted)) or None
    REQUIREMENTS[_lang] = _table


def file_words(sf: SourceFile) -> set:
    """The words a name of the file can be written with: every word of its code (comments and the contents of
    strings left out), and every string that is one name and nothing else ("child_process", 'node:vm',
    "execute"): a module is asked for by such a string, and so is an attribute in getattr. Prose in a string or
    a comment names nothing."""
    words = set(_WORD.findall("\n".join(sf.code)))
    for name in _QUOTED_NAME.findall("\n".join(sf.nocomment)):
        words.update(_WORD.findall(name))
    return words


def may_hold_sink(sf: SourceFile) -> bool:
    """Whether the file's text holds the words one of the reading's sinks cannot be written without. Not a
    reading: a file that passes may hold none, a file that fails holds none the reading would call "high"."""
    got = sf.__dict__.get("_flow_may_hold_sink")
    if got is None:
        words = file_words(sf)
        got = False
        for word, groups in REQUIREMENTS[sf.lang].items():
            if word in words and (groups is None or any(group <= words for group in groups)):
                got = True
                break
        sf.__dict__["_flow_may_hold_sink"] = got
    return got


# ---------------------------------------------------------------------------------------------------------------
# What the reading says of a finding
# ---------------------------------------------------------------------------------------------------------------

def _high(item: Any, verdicts: Sequence[str]) -> bool:
    return item.verdict in verdicts and item.confidence == PROOF_CONFIDENCE


def _holds(item: Any, line: int) -> bool:
    return item.line <= line <= item.end_line


def _trace_lines(item: Any) -> List[int]:
    return [step[0] for step in item.trace or ()]


def _function_spans(sf: SourceFile) -> Tuple[Tuple[int, int], ...]:
    """(first line, last line) of each function of the file, from its own syntax tree; read once a file."""
    got = sf.__dict__.get("_flow_spans")
    if got is None:
        try:
            tree = ast.parse(sf.text)
        except (SyntaxError, ValueError, RecursionError, MemoryError):
            tree = None
        got = tuple(sorted((n.lineno, n.end_lineno or n.lineno) for n in ast.walk(tree)
                           if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)))) if tree is not None else ()
        sf.__dict__["_flow_spans"] = got
    return got


def _one_function(sf: SourceFile, sink: Any) -> bool:
    """Does every line the request passes on its way to the sink lie in the innermost function that holds the sink?
    Judged on real code, a path the request reaches through other functions (a helper's parameter, a value kept
    between requests, what another module's call hands back) was too often not the request's at all."""
    spans = _function_spans(sf)

    def inner(line: int) -> Optional[Tuple[int, int]]:
        best = None
        for span in spans:
            if span[0] <= line <= span[1] and (best is None or span[0] > best[0]):
                best = span
        return best
    home = inner(sink.line)
    return all(inner(line) == home for line in _trace_lines(sink))


def _ccol(sf: SourceFile, line: int, col: int) -> Optional[int]:
    """A column of the reading on this line, as the scan counts columns (characters). Python's reading counts
    UTF-8 bytes, which differ wherever a character before it is not ASCII; None where the line is not there or
    the column falls inside a character."""
    if sf.lang != "python":
        return col
    raw = sf.raw[line - 1] if 0 < line <= len(sf.raw) else None
    if raw is None:
        return None
    if raw.isascii():
        return col
    try:
        return len(raw.encode("utf-8", "surrogatepass")[:col].decode("utf-8"))
    except UnicodeError:
        return None


def _own_lines(sink: Any, line: int) -> bool:
    """Whether the line is the sink's own: the line its call starts on, or a line of its text argument where the
    reading gives them. The other lines of a call over several lines may be the body of a callback handed to it."""
    if line == sink.line:
        return True
    first, last = getattr(sink, "text_line", None), getattr(sink, "text_end_line", None)
    return first is not None and last is not None and first <= line <= last


# The kinds whose rules name a call (JH102, JH103) rather than text (JH104).
CALL_KINDS = frozenset(("code", "command"))


def _encloses(build: Any, sink: Any) -> bool:
    """Whether the build begins before the sink's call and ends where the call ends or later: text built around
    the call (what it returns, joined to other text), never the text it is handed. Where either end is not
    known, no."""
    end_b, end_s = getattr(build, "end_col", None), getattr(sink, "end_col", None)
    if end_b is None or end_s is None:
        return False
    return (build.line, build.col) < (sink.line, sink.col) and (build.end_line, end_b) >= (sink.end_line, end_s)


def _in_call(start: Optional[int], code: str, column: int, kind: str) -> bool:
    """Whether a finding at this column (0-based) of the sink's first line is in the sink's own call. The sink
    starts at or before it, and between the two, outside any brackets, there is nothing but the names of a call
    (a space, an operator or a statement's end there means another expression has begun), and nothing closes
    that opened before the sink. JH102 and JH103 name a call, so no other call may open between them: the
    finding is at the sink's own name, or on `shell=True` one parenthesis deep. JH104 names text, anywhere in
    the call. `start` is where the sink starts, as the scan counts columns (_ccol)."""
    if start is None or column < start:
        return False
    depth = 0
    for ch in code[start:column]:
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
            if depth < 0:
                return False
        elif depth == 0 and not (ch.isalnum() or ch in "_$.?!"):
            return False
    if kind == "sql":
        return True
    return depth == (1 if re.match(r"shell\s*=", code[column:]) else 0)


def _shell_keyword(sink: Any, sf: SourceFile, line: int, column: int) -> bool:
    """Whether a finding at this column (0-based) of a later line of the sink's call is that call's own `shell=`
    keyword. Read on the lines with strings and comments blanked (SourceFile.code), from where the sink starts:
    nothing but the call's name up to its opening parenthesis, then `shell=` one parenthesis deep, that
    parenthesis never closed in between. Python only; every doubt answers no."""
    if sf.lang != "python" or not sink.line < line <= sink.end_line or line > len(sf.code):
        return False
    if not re.match(r"shell\s*=", sf.code[line - 1][column:]):
        return False
    start = _ccol(sf, sink.line, sink.col)
    if start is None:
        return False
    depth = 0
    for ln in range(sink.line, line + 1):
        code = sf.code[ln - 1]
        piece = code[start:] if ln == sink.line else (code[:column] if ln == line else code)
        for ch in piece:
            if ch in "([{":
                if depth == 0 and ch != "(":
                    return False
                depth += 1
            elif ch in ")]}":
                depth -= 1
                if depth < 1:
                    return False
            elif depth == 0 and not (ch.isalnum() or ch in "_."):
                return False
    return depth == 1


def proved_fixed(rd: Reading, kind: str, finding: Finding, sf: SourceFile) -> bool:
    """Whether the reading proves the text this finding stands for is fixed (the rules are in the module's
    docstring). Every doubt answers no."""
    proofs = PROOF_VERDICTS.get(sf.lang, ())
    if not proofs or LITERAL_NOTE in finding.message:
        return False
    line, column = finding.line, finding.column - 1
    sinks = [s for s in rd.sinks[kind] if _holds(s, line)]
    builds = [b for b in rd.builds if _holds(b, line)]
    if kind in CALL_KINDS:
        named = [s for s in sinks if _own_lines(s, line) or _shell_keyword(s, sf, line, column)]
        builds = [b for b in builds if not any(_encloses(b, s) for s in named)]
    if not all(_high(x, proofs) for x in sinks + builds):
        return False
    own = [s for s in sinks if _own_lines(s, line)]
    if own:
        code = sf.code[line - 1] if 0 < line <= len(sf.code) else ""
        return any(_in_call(_ccol(sf, line, s.col), code, column, kind) if s.line == line
                   else kind == "sql" or _shell_keyword(s, sf, line, column) for s in own)
    if kind in CALL_KINDS:
        return any(_shell_keyword(s, sf, line, column) for s in sinks)
    if kind != "sql" or not any(b.line < line or (b.line == line and (_ccol(sf, line, b.col) or 0) <= column)
                                for b in builds):
        return False
    tied = [s for s in rd.sinks[kind] if any(_holds(b, step) for b in builds for step in _trace_lines(s))]
    return bool(tied) and all(_high(s, proofs) for s in tied)


def _span(item: Any) -> int:
    return item.end_line - item.line


_FUNCTION_STARTS = re.compile(r"=>|\bfunction\b|\blambda\b")


def _reaches(sink: Any, finding: Finding, sf: SourceFile) -> bool:
    """Whether a sink whose lines hold the finding's line can be what the finding stands for: on the sink's own
    lines always; on another line of its call only if no function starts between the sink and the finding (the
    body of a callback is not the call's text)."""
    line = finding.line
    if _own_lines(sink, line):
        return True
    code = sf.code[sink.line - 1:line]
    if not code:
        return False
    start = _ccol(sf, sink.line, sink.col)
    if start is None:
        return False
    code = list(code)
    code[-1] = code[-1][:max(finding.column - 1, 0)]
    code[0] = code[0][start:] if len(code) > 1 else code[0][start:max(finding.column - 1, start)]
    return not _FUNCTION_STARTS.search("\n".join(code))


def stands_for(rd: Reading, kind: str, finding: Finding, sf: SourceFile) -> Optional[Any]:
    """What the reading has on the finding's line: of the sinks of the kind that reach the line and the builds
    that hold it, the one with the fewest lines; a sink before a build of the same size. None when it has
    nothing there."""
    best = None
    for rank, items in ((0, rd.sinks[kind]), (1, rd.builds)):
        for item in items:
            if _holds(item, finding.line) and (rank or _reaches(item, finding, sf)):
                key = (_span(item), rank, item.line, item.col)
                if best is None or key < best[0]:
                    best = (key, item)
    return best[1] if best else None


def _beside(items: Sequence[Any], line: int) -> Optional[Any]:
    """The item that ends on the line before or starts on the line after."""
    near = [x for x in items if line == x.line - 1 or line == x.end_line + 1]
    return min(near, key=lambda x: (x.line, x.col)) if near else None


def _trace(item: Any) -> List[List[object]]:
    steps = list(item.trace or ()) or [(item.line, "")]
    if len(steps) > TRACE_STEPS:
        steps = steps[:TRACE_STEPS - 7] + steps[-7:]
    return [[int(ln), trim(visible_text(redact_secrets(str(text))), TRACE_TEXT)] for ln, text in steps]


def sentence(item: Any) -> str:
    """The one sentence a proof of input adds: the lines, ascending, each once, twelve at most."""
    lines = sorted(set(_trace_lines(item)) or {item.line})
    shown = ", ".join("line %d" % ln for ln in lines[:TRACE_STEPS])
    if len(lines) > TRACE_STEPS:
        shown += " and %d more" % (len(lines) - TRACE_STEPS)
    return SENTENCE % shown


# A finding of a reading rule whose text passed, on every way to the call, a test the reading proves nothing of
# (jh_flowcore.UNPROVED_T): the same finding, said to be so and rated where a gate on the rule's own rating does
# not count it. It is never taken off the list: the test may be no check at all.
UNPROVED_NOTE = {
    "JH113": " The code tests this text on the way to the call, in a way jankhunt42 cannot prove keeps `..` and "
             "absolute paths out. Listed at a lower rating for that reason alone: the test is not proved to work.",
}


def _request_mark(item: Any) -> Tuple[Dict[str, object], str]:
    return {"verdict": "request", "trace": _trace(item)}, sentence(item)


def _mark(finding: Finding, flow: Dict[str, object], said: str = "") -> None:
    finding.extra = dict(finding.extra or {}, flow=flow)
    if said:
        finding.message = (finding.message or "").rstrip() + " " + said


def _new_finding(rule: Rule, sf: SourceFile, sink: Any) -> Finding:
    """A sink the reading proves request input reaches, as a finding of the rule: the rule's own title, rating
    and fix, and what the rule's patterns say of test code."""
    severity = confidence = None
    message = rule.message
    unproved = rule.id in UNPROVED_NOTE and getattr(sink, "unproved", False)
    if unproved:
        severity, confidence = "minor", "low"
        message += UNPROVED_NOTE[rule.id]
    if rule.id in TEST_NOTE and ("test" in sf.kinds or is_test_path(sf.rel)):
        severity, confidence = "minor", "low"
        message += TEST_NOTE[rule.id]
    f = make_finding(rule, sf, sink.line, column=(_ccol(sf, sink.line, sink.col) or 0) + 1, severity=severity,
                     confidence=confidence,
                     message=message)
    flow, said = _request_mark(sink)
    if unproved:
        flow["unproved"] = True
    _mark(f, flow, said)
    return f


def apply(sf: SourceFile, rule: Rule, findings: Sequence[Finding]) -> List[Finding]:
    """The rule's findings on this file as the reading leaves them (see the module's docstring), in line order
    with any new ones among them. With no reading, or nothing to say, the same findings in the same order."""
    kind = RULE_KIND.get(rule.id)
    findings = list(findings)
    new = NEW_FINDINGS or rule.id in READING_RULES
    if kind is None or not (findings or (new and may_hold_sink(sf))):
        return findings
    rd = reading(sf)
    if rd is None or (not new and len(findings) * (len(rd.sinks[kind]) + len(rd.builds)) > MOST_PAIRS):
        return findings
    fixed = {i for i, f in enumerate(findings) if proved_fixed(rd, kind, f, sf)}
    own = [None if i in fixed else stands_for(rd, kind, f, sf) for i, f in enumerate(findings)]
    builds = {id(b) for b in rd.builds}
    carried: Dict[int, Any] = {}                    # position in findings -> the sink or build whose proof it carries
    stood_for = set()                               # id() of each sink and build some finding carries the proof of
    waiting = []
    for sink in rd.sinks[kind]:
        if not _high(sink, ("request",)) or (kind == "path" and (
                sink.callee not in jh_flow.PATH_FINDING_CALLS or not _one_function(sf, sink))):
            continue
        on = [i for i, item in enumerate(own) if item is sink]
        for i in on:                                # a finding on the sink's own call carries the sink's proof
            carried[i] = sink
        if not on:
            waiting.append(sink)
    added: List[Finding] = []
    for sink in waiting:                            # a sink with no finding on its call
        steps = _trace_lines(sink)
        before = [step for step in steps if not _holds(sink, step)]
        same_text, on_trace = [], []
        for i, item in enumerate(own):
            if i in fixed:
                continue
            if item is None:
                if findings[i].line in before:
                    on_trace.append(i)              # a line the input passes, where the reading has nothing else
            elif id(item) in builds and _high(item, ("request",)) and (
                    any(_holds(item, step) for step in steps) or item.line - 1 in before):
                same_text.append(i)                 # in the text the sink runs: its trace passes the build, or the
                #                                     statement that starts on the line above it
        free = [i for i in same_text + on_trace if i not in carried]
        if free:
            carried[min(free, key=lambda i: (abs(findings[i].line - sink.line), findings[i].line))] = sink
        elif not same_text and new and not (kind == "command" and getattr(sink, "dash", False) is True):
            added.append(_new_finding(rule, sf, sink))      # no finding stands for it: it becomes one
    stood_for.update(id(item) for item in carried.values())
    for i, item in enumerate(own):                  # then each finding left, by the text built on its line
        if i in carried or i in fixed:
            continue
        if item is None:                            # nothing on its line: the text that ends on the line above or
            item = _beside(rd.builds, findings[i].line)     # starts on the line below, if no finding stands for it
            if item is None or id(item) in stood_for or any(o is item for o in own):
                continue
        if _high(item, ("request",)):
            carried[i] = item
            stood_for.add(id(item))
    marks = [(i, _request_mark(carried[i])) for i in sorted(carried)]       # all worked out before any is written
    for i, (flow, said) in marks:
        _mark(findings[i], flow, said)
    for i in sorted(fixed - set(carried)):
        _mark(findings[i], {"verdict": "fixed"}, FIXED_NOTE)
    if added:
        findings = sorted(findings + added, key=lambda f: f.line)
    return findings
