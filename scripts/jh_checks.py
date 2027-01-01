#!/usr/bin/env python3
"""Special (multi-line / structural) checks for jankhunt42 rules."""
from __future__ import annotations

import ast
from bisect import bisect_right
import functools
import ipaddress
import itertools
import json
import os
import re
import subprocess
import unicodedata
import urllib.parse
from typing import Any, Dict, Iterator, List, Optional, Sequence, Set, Tuple

import jh_agent
import jh_needs
import jh_query
import jh_yaml

try:                                    # Python 3.11+: Codex's own reading of config.toml is checkable exactly
    import tomllib
except ImportError:                     # 3.9 and 3.10 keep the line reader alone
    tomllib = None
from jh_core import CLAUDE_HOOK_EVENTS, Finding, Rule, SourceFile, SEV_RANK, is_test_path, make_finding, redact_secrets, run_git, trim

CHECKS: Dict[str, object] = {}


def check(name: str):
    def deco(fn):
        CHECKS[name] = fn
        return fn
    return deco


def indent_of(line: str) -> int:
    expanded = line.expandtabs(4)
    return len(expanded) - len(expanded.lstrip())


def python_functions(sf: SourceFile) -> Iterator[Tuple[int, int, str, bool]]:
    """Yield (start_idx, end_idx, name, is_async) for Python defs."""
    lines = sf.code
    for i, line in enumerate(lines):
        m = re.match(r"^(\s*)(?:(async)\s+)?def\s+([A-Za-z_]\w*)\s*\(", line)
        if not m:
            continue
        base = indent_of(line)
        # Find the end of a possibly multi-line signature before scanning the body.
        sig_end = i
        paren_depth = 0
        for k in range(i, min(len(lines), i + 60)):
            paren_depth += lines[k].count("(") - lines[k].count(")")
            if paren_depth <= 0 and ":" in lines[k]:
                sig_end = k
                break
        j = sig_end + 1
        last = sig_end
        while j < len(lines):
            cur = lines[j]
            if not cur.strip():
                j += 1
                continue
            if indent_of(cur) <= base:
                break
            last = j
            j += 1
        yield i, last, m.group(3), bool(m.group(2))


def _brace_blocks(sf: SourceFile, start: int, max_lines: int = 4000) -> Tuple[int, bool]:
    """Return (end_line, opened) for a brace block beginning at start."""
    depth = 0
    opened = False
    j = start
    limit = min(len(sf.code), start + max_lines)
    while j < limit:
        depth += sf.code[j].count("{") - sf.code[j].count("}")
        if "{" in sf.code[j]:
            opened = True
        if opened and depth <= 0:
            return j, True
        j += 1
    return min(j, len(sf.code) - 1), opened


# Comments that silence a tool are not a reason for ignoring an error.
_PRAGMA_RE = re.compile(r"(?i)^\s*(?:(?:#|//|/\*+|\*)\s*)?(?:noqa|pragma|type:\s*ignore|pylint:|nosec|fmt:|isort:|"
                        r"eslint-disable|ts-ignore|@ts-ignore|@ts-expect-error|istanbul|c8\s|prettier-ignore|nolint|!?oclint\b|nosonar\b)")


def _explains(text: str, marker: str) -> bool:
    """True when `text` carries a comment that is more than a tool pragma."""
    if marker == "#":
        if "#" not in text:
            return False
        comment = text.split("#", 1)[1]
        return bool(comment.strip()) and not _PRAGMA_RE.match(comment)
    m = re.search(r"//(.*)$|/\*+(.*?)(?:\*/|$)|^\s*\*\s?(.*)$", text)
    if not m:
        return False
    comment = next(g for g in m.groups() if g is not None)
    return bool(comment.strip()) and not _PRAGMA_RE.match(comment)


# calls whose failure decides an outcome: swallowing one turns a failure into a silent success
_CONSEQUENTIAL_RE = re.compile(r"(?i)\b(?:\w*verif(?:(?!verif)\w)*|\w*authenticat(?:(?!authenticat)\w)*|"
                               r"\w*authori[sz](?:(?!authori[sz])\w)*|log_?in|sign_?in|"
                               r"\w*payment(?:(?!payment)\w)*|charge\w*|refund\w*|checkout|commit|transaction|"
                               r"save\w*|insert\w*|upsert\w*|transfer\w*|withdraw\w*|grant\w*|revoke\w*|"
                               r"publish\w*|deploy\w*|migrat\w*|send(?:Mail|Email|Message)?\w*|pay\w*)\s*\(|"
                               r"\.(?:update|delete|insert|upsert|destroy|remove)\w*\s*\(|"
                               r"\b(?:payment|billing|charge)\w*\.(?:\w+\.){0,12}(?:process|capture|execute|submit|pay|refund)\w*\s*\(|"
                               r"\b(?:db|repo\w*|api|client|http|axios|supabase|prisma|knex|store|service|model)\."
                               r"(?:\w+\.){0,12}(?:create|put|post|patch|write|save)\w*\s*\(")
_SUCCESS_AFTER_RE = re.compile(r"(?i)\b(?:toast\.success|success(?:fully)?\b|verified\b|saved\b|return\s+true\b|"
                               r"ok\s*:\s*true)")


def _handler_severity(sf: SourceFile, body: str, end_line: int) -> Tuple[str, str]:
    """("major", why) when the try body calls something whose failure decides
    an outcome (verify, save, pay, commit...) or the code goes on to claim
    success; ("minor", "") otherwise: best-effort cleanup, a fallback, a
    handler followed by raise/throw on an error path."""
    after = [sf.code[k] for k in range(end_line, min(end_line + 4, len(sf.code))) if sf.code[k].strip()]
    if after and re.match(r"^\s*(?:raise|throw)\b", after[0]):
        return "minor", ""
    if sf.lang == "csharp":
        # deleting a file or folder is cleanup: of 12 major findings judged that it alone made major, 11 fit minor
        body = _CS_FS_DELETE_RE.sub("", body)
    m = _CONSEQUENTIAL_RE.search(body)
    if m:
        return "major", ("This handler discards an error from `%s(...)`."
                         % m.group(0).rstrip("( "))
    if any(_SUCCESS_AFTER_RE.search(line) for line in after[:3]):
        return "major", "The handler swallows the error, and the code right after reports success."
    return "minor", ""


def _try_body(sf: SourceFile, i: int, python: bool) -> str:
    """The code of the try block this handler closes: by indentation in
    Python, by matching braces elsewhere (up to 300 lines back)."""
    lo = max(0, i - 300)
    if python:
        base = indent_of(sf.code[i])
        for k in range(i - 1, lo - 1, -1):
            if re.match(r"^\s*try\s*:", sf.code[k]) and indent_of(sf.code[k]) == base:
                return "\n".join(sf.code[k:i])
        return "\n".join(sf.code[lo:i])
    text = "\n".join(sf.code[lo:i] + [sf.code[i]])
    at = text.rfind("catch")
    close = first = text.rfind("}", 0, at)
    for _ in range(20):
        depth, k = 0, -1
        for k in range(close, -1, -1):
            depth += (text[k] == "}") - (text[k] == "{")
            if depth == 0:
                break
        if depth != 0 or k < 0:
            break
        if re.search(r"\btry\s*$", text[:k]):
            return text[k + 1:close]
        # the block before is another catch of the same try, `catch (IOException) { ... }`: the try is above it
        clause = _CATCH_CLAUSE_END_RE.search(text[:k])
        if not clause:
            break
        close = text.rfind("}", 0, clause.start())
        if close < 0:
            break
    return text[:first]


# a catch clause ending the text, whose block follows: `catch`, `catch (IOException e)`, `catch (Exception ex) when (...)`
_CATCH_CLAUSE_END_RE = re.compile(r"\bcatch\b(?:\s{0,40}\([^(){};]{0,200}\))?(?:\s{0,40}when\s{0,4}\((?:[^()]|\([^()]*\)){0,300}\))?"
                                  r"\s*$")


# an exception clause that names only import-time errors.
_IMPORT_ERR_RE = re.compile(r"^(?:ModuleNotFoundError|ImportError)$")


def _except_only_import_error(clause: str) -> bool:
    """True if the exception clause (the text between `except` and `:`) names ONLY
    ImportError and/or ModuleNotFoundError — a single name or a parenthesised tuple
    of just those two, with an optional `as name`. Those are import-time errors;
    they never wrap the OSError a failed write/save raises, so an empty handler
    that catches only them cannot hide a write failure (the JH201 concern). Keep
    firing on `except Exception`, a bare `except`, or anything that also catches
    OSError."""
    clause = re.sub(r"\bas\s+\w+\s*$", "", clause.strip()).strip()     # drop a trailing `as name`
    if clause.startswith("(") and clause.endswith(")"):
        clause = clause[1:-1]
    parts = [p.strip() for p in clause.split(",") if p.strip()]        # drop empties (a trailing comma: `(ImportError,)`)
    return bool(parts) and all(_IMPORT_ERR_RE.match(p) for p in parts)


_LISTENER_TEARDOWN = re.compile(
    r"""(?<![\w$])(?P<target>[A-Za-z_$][\w$]*)\.(?P<register>addEventListener|on|addListener)\(\s*"""
    r"""(?P<event>"[\w.-]+"|'[\w.-]+')\s*,\s*(?P<listener>[A-Za-z_$][\w$]*)\s*\)\s*(?:;\s*)?"""
    r"""return\s*\(\s*\)\s*=>\s*\{\s*try\s*\{\s*(?P=target)\.(?P<remove>removeEventListener|off|removeListener)"""
    r"""\(\s*(?P=event)\s*,\s*(?P=listener)\s*\)\s*(?:;\s*)?\}\s*catch(?:\s*\([^()]*\))?\s*\{\s*\}\s*\}\s*;?""")
_REMOVE_LISTENER = {"addEventListener": "removeEventListener", "on": "off", "addListener": "removeListener"}


def _cleanup_handlers(sf: SourceFile) -> Dict[int, str]:
    """Identify the empty handler by its own line, only with a local lifetime witness."""
    actions = {}
    if sf.lang in ("js", "ts") and "catch" in sf.text:
        text = "\n".join(sf.nocomment)
        for m in _LISTENER_TEARDOWN.finditer(text):
            if m["remove"] == _REMOVE_LISTENER[m["register"]]:
                start = text.rfind("catch", m.start(), m.end())
                line = text.count("\n", 0, start)
                if re.search(r"\bcatch\b", sf.code[line]):
                    actions[line] = "unregistering the listener"
    if sf.lang != "python" or "NamedTemporaryFile" not in sf.text:
        return actions
    tree = _python_tree(sf)
    if tree is None:
        return actions
    for function in ast.walk(tree):
        if not isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef)) or len(function.body) < 2:
            continue
        owned, cleanup = function.body[-2:]
        if not isinstance(owned, ast.With) or len(owned.items) != 1 or not isinstance(cleanup, ast.Try):
            continue
        item = owned.items[0]
        if not (isinstance(item.optional_vars, ast.Name) and isinstance(item.context_expr, ast.Call)
                and ast.unparse(item.context_expr.func) == "tempfile.NamedTemporaryFile"):
            continue
        name = item.optional_vars.id
        if any(isinstance(n, ast.Name) and n.id == name and isinstance(n.ctx, (ast.Store, ast.Del))
               for stmt in owned.body for n in ast.walk(stmt)):
            continue
        if len(cleanup.body) != 1 or cleanup.orelse or cleanup.finalbody or len(cleanup.handlers) != 1:
            continue
        call = cleanup.body[0]
        handler = cleanup.handlers[0]
        if (len(handler.body) == 1 and isinstance(handler.body[0], ast.Pass) and isinstance(call, ast.Expr)
                and isinstance(call.value, ast.Call) and ast.unparse(call.value.func) in ("os.unlink", "os.remove")
                and len(call.value.args) == 1 and not call.value.keywords
                and ast.unparse(call.value.args[0]) == name + ".name"):
            actions[handler.lineno - 1] = "removing the temporary file"
    return actions


# a finding the code's own comment calls deliberate (JH201): kept, and labelled
AUTHOR_SAYS_NOTE = "A comment here says this is deliberate; the comment was not checked."


# JH201 on a dropped promise error (JavaScript/TypeScript `.catch(() => {})`) and on a Rust error arm that does
# nothing are withdrawn: judged samples found too many wrong (the promise awaited or handled elsewhere, a fallback
# value checked on the next line; a Rust arm followed by a fallback, or a negative test). Neither is read while its
# switch is False; the code stays for a later release, when a fresh judged sample shows most of what it reports right
PROMISE_JH201 = False
RUST_JH201 = False
# Dart's typed handler with nothing in it (`on FormatException {}`), withdrawn on 10 December before it shipped: on the
# release measurement's corpus half of a judged sample was a narrow catch the code then handled by falling back
DART_ON_JH201 = False
# The empty catch with its brace on the line below (`catch (e)`, `{`, `}`), withdrawn on 10 December before it
# shipped, in JavaScript and TypeScript (4 of 14 judged wrong) and in C# (about 6,200 new findings on the release
# measurement's corpus, one in four of a fresh judged sample wrong: too much noise to gate a build on). The brace on
# the catch line is read as before; Java, PHP and C++ keep the reading
JS_CATCH_ALONE_JH201 = False
CSHARP_CATCH_ALONE_JH201 = False
# JH132 on a secret-named key in the env block of the Next.js config, withdrawn on 11 December before release: the one
# finding it added on the release measurement's corpus was judged wrong (the value was read only by server code, so
# it never reached the browser). Angular environment files and Nuxt's runtimeConfig.public are read as before
NEXT_ENV_JH132 = False
# JH201 on Go's recovered panic dropped (`defer func() { recover() }()`), withdrawn on 11 December before release: 10
# of 47 judged wrong on the release measurement's corpus, mostly tests that expect a panic and fail on the next line
# when none comes. Go's error checked and then dropped is read as before (7 of all 8 it found judged right)
GO_RECOVER_JH201 = False
# JH201 on a C# empty catch that names one exception type other than Exception (`catch (OperationCanceledException)`,
# `catch (IOException)`), or narrows itself with a `when` filter, withdrawn on 11 December: of 46 judged on the release
# measurement's corpus, 29 were wrong. The code had named the one failure it expected (a cancellation on shutdown, a
# parse it falls back from, a test that expects the exception) and let every other error through. File system failures
# judged on their own were 6 of 20 wrong, from 6 projects, so they stay off with the rest. A bare `catch` and
# `catch (Exception)` are read as before
CSHARP_NARROW_JH201 = False


@check("empty_handler")
def empty_handler(sf: SourceFile, rule: Rule) -> List[Finding]:
    out: List[Finding] = []

    cleanup = _cleanup_handlers(sf)
    def add(line: int, end: int, message: Optional[str] = None, explained: bool = False,
            body: Optional[str] = None, raised: bool = True) -> None:
        if line in cleanup:
            out.append(make_finding(rule, sf, line + 1, severity="info",
                                    message="This cleanup handler ignores an error while " + cleanup[line] + "."))
            return
        if sf.lang == "csharp" and _CANCEL_REQUESTED_ONLY_RE.search(sf.code[line]):
            return
        if sf.lang == "csharp" and not CSHARP_NARROW_JH201 and _csharp_narrow_catch(sf.code[line]):
            return
        if body is None:
            body = _try_body(sf, line, sf.lang == "python")
        severity, why = _handler_severity(sf, body, end + 1) if raised else ("minor", "")
        # Attribute a state change only to the immediate, unconditional continuation.
        following = next((ln for ln in sf.code[end + 1:end + 5] if ln.strip()), "")
        if (re.fullmatch(r"\s*(?:try:\s*)?(?:await\s+)?[\w.]+\.close\(\s*\)\s*(?:;\s*)?", body)
                and indent_of(following) == indent_of(sf.code[line])
                and re.match(r"\s*[\w.]+(?:\.[\w]+\s*=(?!=)|\.(?:add|push|append|remove)\()", following)):
            why = "This handler discards an error from close(). The failure path continues to a state update."
        text = (message + " " + why).strip() if message and why else (why or message)
        extra = None
        if explained:
            # A comment beside the handler says it is deliberate. That is the author's word, not evidence: the finding
            # stays at its level, and says what the comment claims was not checked
            text = (text or rule.message).rstrip() + " " + AUTHOR_SAYS_NOTE
            extra = {"author_says": "deliberate"}
        # at minor, the author's word makes it less likely to matter, never gone: low confidence (it weighs less in the
        # Jank Score, and reports group it); a major one rests on what the handler drops, not on the comment
        confidence = ("low" if explained else "medium") if severity == "minor" else None
        out.append(make_finding(rule, sf, line + 1, end_line=end + 1 if end != line else None, severity=severity,
                                confidence=confidence, message=text, extra=extra))

    # withdrawn (RUST_JH201 False): a Rust file is read as in 4.23.3, by the `catch` reading below, which still finds
    # an empty catch in JavaScript that a Rust raw string holds
    if sf.lang == "rust" and RUST_JH201:
        for i, line, end, scrutinee in _rust_empty_err_arms(sf):
            add(i, end, "The error arm does nothing with the error.", explained=_explains(sf.raw[i], "//"),
                body=scrutinee)
        return out
    if sf.lang == "go":
        # Go has no catch: an error checked and dropped, or a recovered panic dropped. The catch reading below still
        # runs, as before, for what a Go string holds
        for i, end, body, what in _go_empty_handlers(sf):
            if what == GO_PANIC_DROPPED and not GO_RECOVER_JH201:
                continue
            add(i, end, what, explained=any(_explains(sf.raw[k], "//") for k in range(i, end + 1)), body=body)
    if sf.lang == "python":
        for i, line in enumerate(sf.code):
            m = re.match(r"^(\s*)except\b([^:]*?):\s*(?:(pass|\.\.\.)\s*)?$", line)
            if not m:
                continue
            base = indent_of(line)
            same = m.group(3)
            if _except_only_import_error(m.group(2)):
                continue           # ImportError/ModuleNotFoundError only: an empty handler here can't swallow the OSError a write raises
            if same:
                add(i, i, "The except block contains only '%s'." % same, explained=_explains(sf.raw[i], "#"))
                continue
            j = i + 1
            while j < len(sf.code) and not sf.code[j].strip():
                j += 1
            if j < len(sf.code) and indent_of(sf.code[j]) > base and re.match(r"^\s*(?:pass|\.\.\.)\s*$", sf.code[j]):
                add(i, j, "The except block contains only '%s'." % sf.code[j].strip(),
                    explained=any(_explains(sf.raw[k], "#") for k in range(i, j + 1)))
    else:
        for i, line in enumerate(sf.code):
            if DART_ON_JH201 and sf.lang == "dart" and "on" in line:
                on = _DART_ON_RE.match(line)
                if on:
                    end = i if on.group(1) else _next_code_line(sf, i)
                    if end < len(sf.code) and (end == i or re.match(r"^\s*\}\s*;?\s*$", sf.code[end])):
                        add(i, end, explained=any(_explains(sf.raw[k], "//") for k in range(i, end + 1)))
                    continue
            if not re.search(r"\bcatch\b", line):
                continue
            promise = _JS_EMPTY_CATCH_RE.search(line) if PROMISE_JH201 and sf.lang in ("js", "ts", "vue", "svelte") else None
            if promise:
                # promise.catch(() => {}): always minor. What the chain calls and what follows it do not say whether the
                # failure matters here: of 30 such findings raised to major on those signs and judged, one deserved it
                # (the rest: teardown in tests, best-effort notices, a fallback value the next lines check)
                add(i, i, "The promise's error is caught and dropped.", explained=_explains(sf.raw[i], "//"),
                    body="", raised=False)
                continue
            # Comments can explain cleanup; a failed consequential operation still needs review.
            if re.search(r"\bcatch\b(?:(?!\bcatch\b)[^{])*\{\s*\}\s*(?:;\s*)?$", line):
                add(i, i, explained=_explains(sf.raw[i].split("catch", 1)[-1], "//"))
                continue
            if re.search(r"\bcatch\b(?:(?!\bcatch\b)[^{])*\{\s*$", line):
                j = _next_code_line(sf, i)
                if j < len(sf.code) and re.match(r"^\s*\}\s*(?:;\s*)?$", sf.code[j]):
                    add(i, j, explained=_explains(sf.raw[i].split("catch", 1)[-1], "//") or
                        any(_explains(sf.raw[k], "//") for k in range(i + 1, j)))
                continue
            # the brace on a line of its own, as C# and much Java, PHP and C++ lay it out:
            #     catch (Exception)
            #     {
            #     }
            if _CATCH_ALONE_RE.match(line) and (JS_CATCH_ALONE_JH201 or sf.lang not in ("js", "ts", "vue", "svelte")) \
                    and (CSHARP_CATCH_ALONE_JH201 or sf.lang != "csharp"):
                j = _next_code_line(sf, i)
                if j < len(sf.code) and re.match(r"^\s*\{\s*\}\s*;?\s*$", sf.code[j]):
                    end = j
                elif j < len(sf.code) and re.match(r"^\s*\{\s*$", sf.code[j]):
                    end = _next_code_line(sf, j)
                    if end >= len(sf.code) or not re.match(r"^\s*\}\s*;?\s*$", sf.code[end]):
                        continue
                else:
                    continue
                add(i, end, explained=any(_explains(sf.raw[k], "//") for k in range(i, end + 1)))
    return out


# C#: a cancellation caught only when its token asked for it, `catch (OperationCanceledException) when
# (stoppingToken.IsCancellationRequested)`: the work was told to stop and stopped; nothing failed
_CANCEL_REQUESTED_ONLY_RE = re.compile(r"\bcatch\s{0,4}\(\s{0,4}(?:System\.)?(?:Threading\.(?:Tasks\.)?)?"
                                       r"(?:Operation|Task)CanceledException\b(?:\s{1,4}\w{1,60})?\s{0,4}\)"
                                       r"\s{0,4}when\s{0,4}\(\s{0,4}[\w.]{1,120}\.IsCancellationRequested\s{0,4}\)")
_CS_FS_DELETE_RE = re.compile(r"\b(?:System\.IO\.)?(?:File|Directory)\.Delete\s{0,4}\(")
_CS_CATCH_CLAUSE_RE = re.compile(r"\bcatch\b\s{0,4}(?:\(\s{0,4}(?:global::)?([\w.]{1,200}))?")


def _csharp_narrow_catch(line: str) -> bool:
    """True when the last catch on the line names one exception type other than Exception, or has a `when` filter."""
    clauses = list(_CS_CATCH_CLAUSE_RE.finditer(line))
    if not clauses:
        return False
    last = clauses[-1]
    if re.search(r"^[^{]*?\bwhen\s{0,4}\(", line[last.end():]):
        return True
    return bool(last.group(1)) and last.group(1) not in ("Exception", "System.Exception")


# Dart's typed handler with no catch: `on SocketException {}`, `} on FormatException {` then `}`
_DART_ON_RE = re.compile(r"^\s{0,80}(?:\}\s{0,4})?on\s{1,4}[\w.]{1,80}(?:<[\w.<>, ?]{1,80}>)?\s{0,4}\{\s{0,4}(\})?\s{0,4};?\s{0,4}$")
# a catch clause alone on its line, its block starting on the next: `catch`, `} catch (IOException e)`,
# `catch (Exception ex) when (ex is HttpRequestException)`
_CATCH_ALONE_RE = re.compile(r"^\s{0,80}(?:\}\s{0,4})?catch\b(?:\s{0,4}\([^(){};]{0,200}\))?"
                             r"(?:\s{1,4}when\s{0,4}\(.{0,300}\))?\s{0,4}$")


# Go: `if err != nil {` (with or without an init statement) and `if r := recover(); r != nil {`, the block closed on
# the same line or the next line with code; `defer func() { recover() }()` on one line or three
_GO_ERR_NAME = r"(?:err\w{0,20}|\w{1,40}(?:Err|Error)\w{0,10})"
_GO_ERR_IF_RE = re.compile(r"^\s{0,80}if\s{1,4}(?:(?P<init>[^;{}\n]{1,300});\s{0,4})?(?P<var>%s)\s{0,4}!=\s{0,4}nil"
                           r"\s{0,4}\{\s{0,4}(?P<close>\})?\s{0,4}$" % _GO_ERR_NAME)
_GO_RECOVER_IF_RE = re.compile(r"^\s{0,80}if\s{1,4}(?P<var>\w{1,40})\s{0,4}:?=\s{0,4}recover\(\s{0,4}\)\s{0,4};\s{0,4}"
                               r"(?P=var)\s{0,4}!=\s{0,4}nil\s{0,4}\{\s{0,4}(?P<close>\})?\s{0,4}$")
_GO_DEFER_RE = re.compile(r"^\s{0,80}defer\s{1,4}func\s{0,4}\(\s{0,4}\)\s{0,4}\{\s{0,4}(?P<rest>.{0,80}?)\s{0,4}$")
_GO_RECOVER_ONLY = r"(?:_\s{0,4}=\s{0,4})?recover\(\s{0,4}\)\s{0,4};?"
GO_ERR_DROPPED = "The error is checked and then dropped: the block does nothing with it."
GO_PANIC_DROPPED = "The recovered panic is dropped: nothing logs, returns or reports it."


def _go_empty_handlers(sf: SourceFile) -> Iterator[Tuple[int, int, str, str]]:
    """(line, last line, what failed, message) for each Go error check or recover that does nothing."""
    code = sf.code
    for i, line in enumerate(code):
        if "nil" in line and "if" in line:
            m = _GO_ERR_IF_RE.match(line) or _GO_RECOVER_IF_RE.match(line)
            if not m:
                continue
            if m.group("close"):
                end = i
            else:
                end = _next_code_line(sf, i)
                if end >= len(code) or not re.match(r"^\s*\}\s*$", code[end]):
                    continue
            if "recover" in line:
                yield i, end, "", GO_PANIC_DROPPED
                continue
            body = m.groupdict().get("init") or ""
            if not body:
                # the statement that set the error, a few lines up
                var = re.escape(m.group("var"))
                body = next((code[k] for k in range(i - 1, max(-1, i - 6), -1)
                             if re.search(r"\b%s\s{0,4}(?:,\s{0,4}\w{1,40}\s{0,4}){0,4}:?=(?!=)" % var, code[k])), "")
            yield i, end, body, GO_ERR_DROPPED
        elif "defer" in line and "func" in line:
            m = _GO_DEFER_RE.match(line)
            if not m:
                continue
            rest = m.group("rest")
            if re.fullmatch(_GO_RECOVER_ONLY + r"\s{0,4}\}\s{0,4}\(\s{0,4}\)", rest):
                yield i, i, "", GO_PANIC_DROPPED
            elif not rest:
                j = _next_code_line(sf, i)
                if j < len(code) and re.fullmatch(r"\s{0,80}" + _GO_RECOVER_ONLY + r"\s{0,4}", code[j]):
                    k = _next_code_line(sf, j)
                    if k < len(code) and re.fullmatch(r"\s{0,80}\}\s{0,4}\(\s{0,4}\)\s{0,4}", code[k]):
                        yield i, k, "", GO_PANIC_DROPPED


def _next_code_line(sf: SourceFile, i: int) -> int:
    """The next line after i with code on it (comments and blank lines skipped); len(sf.code) if none."""
    j = i + 1
    while j < len(sf.code) and not sf.code[j].strip():
        j += 1
    return j


# JavaScript/TypeScript: .catch(() => {}), .catch(_ => undefined), .catch(function () {}), .catch(() => null)
_JS_EMPTY_CATCH_RE = re.compile(r"\.catch\s{0,4}\(\s{0,4}(?:(?:async\s{1,4})?(?:\(\s{0,4}[\w$]{0,40}\s{0,4}\)|[\w$]{1,40})\s{0,4}=>"
                                r"\s{0,4}(?:\{\s{0,4}\}|null|undefined|void\s{1,4}0)|function\s{0,4}[\w$]{0,40}\s{0,4}\(\s{0,4}[\w$]{0,40}"
                                r"\s{0,4}\)\s{0,4}\{\s{0,4}\})\s{0,4}\)")
# Rust: an Err arm that does nothing (Err(_) => {}, Err(e) => (), on one line or with the braces on the next), and
# `if let Err(..) = expr {}`
_RUST_ERR_ARM_RE = re.compile(r"^\s{0,80}(?:[\w:]{0,80}::)?Err\s{0,4}\(\s{0,4}[\w.]{0,40}\s{0,4}\)\s{0,4}=>\s{0,4}"
                              r"(?:\{\s{0,4}\}|\(\s{0,4}\)|(\{))\s{0,4},?\s{0,4}$")
_RUST_IF_LET_ERR_RE = re.compile(r"\bif\s{1,4}let\s{1,4}(?:[\w:]{0,80}::)?Err\s{0,4}\(\s{0,4}[\w.]{0,40}\s{0,4}\)\s{0,4}="
                                 r"\s{0,4}([^{}\n]{1,300}?)\s{0,4}\{\s{0,4}(\}|$)")


def _rust_empty_err_arms(sf: SourceFile) -> Iterator[Tuple[int, str, int, str]]:
    """(line, text, last line, what was matched on) for each Rust error arm that does nothing. What was matched on is
    the nearest `match ... {` above (up to 30 lines), so the handler's severity reads what failed."""
    for i, line in enumerate(sf.code):
        if "Err" not in line:
            continue
        end = i
        m = _RUST_ERR_ARM_RE.match(line)
        scrutinee = ""
        if m:
            if m.group(1):                  # the arm's block opens here: empty only if the next line closes it
                j = i + 1
                while j < len(sf.code) and not sf.code[j].strip():
                    j += 1
                if j >= len(sf.code) or not re.match(r"^\s*\}\s*(?:,\s*)?$", sf.code[j]):
                    continue
                end = j
            for k in range(i - 1, max(-1, i - 30), -1):
                head = re.search(r"\bmatch\s{1,4}([^{\n]{1,300})\{\s*$", sf.code[k])
                if head:
                    scrutinee = head.group(1)
                    break
            yield i, line, end, scrutinee
            continue
        m = _RUST_IF_LET_ERR_RE.search(line)
        if m:
            if not m.group(2):
                j = i + 1
                while j < len(sf.code) and not sf.code[j].strip():
                    j += 1
                if j >= len(sf.code) or not re.match(r"^\s*\}\s*$", sf.code[j]):
                    continue
                end = j
            yield i, line, end, m.group(1)


_SECRET_GENERATOR_RE = re.compile(
    r"(?i)^(?:(?:generate|create|make|issue|random|new|get)_?)?"
    r"(?:password|passphrase|(?:access_?|refresh_?|auth_?)?token|secret|nonce|salt|otp|api_?key|session_?id)s?$")
_JS_NAMED_FUNCTION_RE = re.compile(
    r"\bfunction\s+([A-Za-z_$][\w$]*)\s*\([^{}\n]{0,300}\)[^{};\n]{0,120}\{")
_RETURN_WEAK_RNG_RE = re.compile(r"^[ \t]*return[ \t]*(?:\([ \t\n]*)*(?:`[ \t]*)?(?P<call>Math\.random\s*\()", re.M)


_RNG_CALL_RE = re.compile(r"(?i)\brandom\.(?:random|randint|randrange|choice|choices|getrandbits|sample)\s*\(|\bMath\.random\s*\(")


def one_a_place(found: List[Finding]) -> List[Finding]:
    """The findings of a rule that reports each call, once for each place (two of its patterns can match one)."""
    seen: Set[Tuple[int, int]] = set()
    return [f for f in sorted(found, key=lambda f: (f.line, f.column))
            if (f.line, f.column) not in seen and not seen.add((f.line, f.column))]     # type: ignore[func-returns-value]


@check("insecure_rng")
def insecure_rng(sf: SourceFile, rule: Rule) -> List[Finding]:
    out: List[Finding] = []

    def add(line: int, column: int) -> None:
        out.append(make_finding(rule, sf, line, column=column))

    # Preserve the existing line-local secret assignments in every supported language.
    patterns = jh_needs.held(sf.code).those([re.compile(p) for p in rule.patterns])
    for i, line in enumerate(sf.code if patterns else ()):
        for m in (m for p in patterns for m in p.finditer(line)):
            for call in _RNG_CALL_RE.finditer(line, m.start(), m.end()):
                # in the plain layout a word can stand far from the call: the value has to be for a secret by its own name
                if not sf.plain or jh_query.draws_a_secret(line, sf.nocomment[i], sf.lang, call.start()):
                    add(i + 1, call.start() + 1)
    if sf.lang not in ("js", "ts", "vue", "svelte"):
        return one_a_place(out)
    code = "\n".join(sf.code)
    starts = [0] + [m.end() for m in re.finditer("\n", code)]
    for function in _JS_NAMED_FUNCTION_RE.finditer(code):
        if not _SECRET_GENERATOR_RE.fullmatch(function[1]):
            continue
        # Only a flat, bounded body: nested functions/objects need more context, not inherited trust.
        body = code[function.end():function.end() + 4000]
        close = re.search(r"[{}]", body)
        if not close or close[0] != "}":
            continue
        for rng in _RETURN_WEAK_RNG_RE.finditer(body[:close.start()]):
            at = function.end() + rng.start("call")
            add(bisect_right(starts, at), at - starts[bisect_right(starts, at) - 1] + 1)
    return one_a_place(out)


def _return_in_finally_regex(sf: SourceFile, rule: Rule) -> List[Finding]:
    out: List[Finding] = []
    for i, line in enumerate(sf.code):
        if not re.match(r"^\s*finally\s*:", line):
            continue
        base = indent_of(line)
        inside: List[Tuple[int, str]] = []        # the loops and functions around a line, by their indentation
        for j in range(i + 1, len(sf.code)):
            cur = sf.code[j]
            if not cur.strip():
                continue
            if indent_of(cur) <= base:
                break
            while inside and indent_of(cur) <= inside[-1][0]:
                inside.pop()
            word = re.match(r"\s*(?:async\s+)?(\w+)", cur)
            leaves = word[1] if word else ""
            if leaves in ("return", "break", "continue") and not any(
                    kind in ("def", "class") or leaves != "return" for _, kind in inside):
                out.append(make_finding(rule, sf, j + 1,
                                        message="Control flow inside finally discards exceptions and pending returns."))
            if leaves in ("for", "while", "def", "class"):
                inside.append((indent_of(cur), leaves))
    return out


@check("return_in_finally")
def return_in_finally(sf: SourceFile, rule: Rule) -> List[Finding]:
    """Use the AST when possible so nested loops in finally are not misread."""
    tree = _python_tree(sf)
    if tree is None:
        return _return_in_finally_regex(sf, rule)

    found: Dict[int, str] = {}

    class Flow(ast.NodeVisitor):
        def __init__(self) -> None:
            self.loop_depth = 0

        def visit_For(self, node: ast.AST) -> None:
            self.loop_depth += 1
            self.generic_visit(node)
            self.loop_depth -= 1

        visit_AsyncFor = visit_For

        def visit_While(self, node: ast.AST) -> None:
            self.loop_depth += 1
            self.generic_visit(node)
            self.loop_depth -= 1

        def _skip(self, node: ast.AST) -> None:
            return None

        visit_FunctionDef = _skip
        visit_AsyncFunctionDef = _skip
        visit_Lambda = _skip
        visit_ClassDef = _skip

        def visit_Return(self, node: ast.Return) -> None:
            found.setdefault(node.lineno, "return")
            self.generic_visit(node)

        def visit_Break(self, node: ast.Break) -> None:
            if self.loop_depth == 0:
                found.setdefault(node.lineno, "break")
            self.generic_visit(node)

        def visit_Continue(self, node: ast.Continue) -> None:
            if self.loop_depth == 0:
                found.setdefault(node.lineno, "continue")
            self.generic_visit(node)

    try_types: Tuple[type, ...] = (ast.Try,)
    try_star = getattr(ast, "TryStar", None)
    if try_star is not None:
        try_types += (try_star,)
    for node in ast.walk(tree):
        if not isinstance(node, try_types) or not node.finalbody:
            continue
        flow = Flow()
        for stmt in node.finalbody:
            flow.visit(stmt)

    out: List[Finding] = []
    for line, kind in sorted(found.items()):
        out.append(make_finding(
            rule, sf, line,
            message="A %s in a finally block overrides an in-flight exception or return." % kind,
        ))
    return out


_BLOCKING = re.compile(
    r"\b(?:time\.sleep|requests\.(?:get|post|put|patch|delete|head|request)|"
    r"urllib\.request\.|subprocess\.(?:run|call|check_output|check_call)|"
    r"os\.system|os\.popen|socket\.create_connection)\s*\("     # socket.socket() and bind() do not wait
)
# subprocess.Popen(...) returns a handle and does not stall the loop; waiting on it does: a trailing
# .wait()/.communicate(), the same call on the handle later (proc.communicate()), or leaving a
# `with subprocess.Popen(...) as p:` block, whose exit waits for the process
_POPEN_BLOCK = re.compile(r"\bsubprocess\.Popen\s*\(.*?\)\s*\.(?:wait|communicate)\s*\(|"
                          r"^\s*with\s+subprocess\.Popen\s*\(")
_POPEN_HANDLE = re.compile(r"^\s*((?:self\.)?\w+)\s*=\s*subprocess\.Popen\s*\(")
_POPEN_WAITS = re.compile(r"\b((?:self\.)?\w+)\.(?:(?:wait|communicate)\s*\(|std(?:out|err)\.read(?:line|lines)?\s*\()|"
                          r"\bfor\s+\w+\s+in\s+((?:self\.)?\w+)\.std(?:out|err)\b")


def _behind_header(line: str) -> str:
    """What stands behind the colon of a function's header on its own line: the body of a function written on one line."""
    at, depth = line.find("("), 0
    for i in range(at, len(line)) if at >= 0 else ():
        depth += (line[i] in "([{") - (line[i] in ")]}")
        if not depth and line[i] == ":":
            return line[i + 1:]
    return ""


@check("blocking_in_async")
def blocking_in_async(sf: SourceFile, rule: Rule) -> List[Finding]:
    out: List[Finding] = []
    funcs = list(python_functions(sf))
    test = "test" in sf.kinds or is_test_path(sf.rel)
    for start, end, name, is_async in funcs:
        if not is_async:
            continue
        handles: Set[str] = set()
        for j in range(start, end + 1):
            line = sf.code[j] if j > start else _behind_header(sf.code[j])      # async def f(): requests.get(x)
            waits = bool(handles) and any(not handles.isdisjoint((w[0] or w[1], (w[0] or w[1]).rsplit(".", 1)[-1]))
                                          for w in _POPEN_WAITS.findall(line))
            handle = _POPEN_HANDLE.match(line)
            if handle:
                handles.add(handle.group(1))
            if not (_BLOCKING.search(line) or _POPEN_BLOCK.search(line) or waits):
                continue
            if "await " in line or "to_thread" in line or "run_in_executor" in line:
                continue
            # the innermost function holding the line decides: a nested sync def is not the event loop,
            # and a nested async def reports the line itself
            inner = [f for f in funcs if start < f[0] < j <= f[1]]
            if inner:
                continue
            out.append(make_finding(rule, sf, j + 1, severity="minor" if test else None,
                                    confidence="low" if test else None,
                                    message="Blocking call in async function '%s' stalls the event loop.%s"
                                            % (name, " It is in test code." if test else "")))
    return out


def _statement(lines: Sequence[str], start: int, max_lines: int = 25) -> str:
    buf: List[str] = []
    depth = 0
    opened = False
    for j in range(start, min(len(lines), start + max_lines)):
        line = lines[j]
        buf.append(line)
        depth += line.count("(") - line.count(")")
        if "(" in line:
            opened = True
        if opened and depth <= 0:
            break
    return "\n".join(buf)


_HTTP_RE = re.compile(r"\b(?:requests|httpx)\.(?:get|post|put|patch|delete|head|request|stream)\s*\(")
_URLOPEN_RE = re.compile(r"\b(?:urlopen|urlretrieve)\s*\(")
_SUBPROC_RE = re.compile(r"\bsubprocess\.(?:run|call|check_output|check_call)\s*\(")
# asyncio.wait_for(call, N) wraps a call in a deadline and asyncio.timeout(N) opens a
# timed block; either contradicts "the HTTP call has no timeout" (but None means no deadline)
_WAIT_FOR = re.compile(r"\basyncio\.(?:wait_for|timeout)\s*\(")
_NO_DEADLINE = re.compile(r"(?:,\s*|\btimeout\s*=\s*|\btimeout\s*\(\s*)None\s*\)")
_TIMEOUT_BLOCK = re.compile(r"^(\s*)async\s+with\s+(?:asyncio\.timeout(?:_at)?|async_timeout\.timeout|"
                            r"anyio\.(?:fail_after|move_on_after))\s*\((?!\s*None\s*\))")


def _in_timeout_block(lines, start, max_lines=40):
    """The call on line `start` is inside an `async with asyncio.timeout(N):` block above it."""
    indent = len(lines[start]) - len(lines[start].lstrip())
    for j in range(start - 1, max(-1, start - max_lines), -1):
        line = lines[j]
        if not line.strip():
            continue
        lead = len(line) - len(line.lstrip())
        if lead < indent:
            if _TIMEOUT_BLOCK.match(line):
                return True
            indent = lead               # an enclosing block that is not a timeout: keep looking outward
            if lead == 0:
                return False
    return False


def _enclosing_wait_for(lines, start, max_lines=25):
    # True when the call on line `start` sits inside an open asyncio.wait_for(...)/
    # asyncio.timeout(...) whose "(" is on an earlier line. A closed one above (depth
    # back to 0) does not count, so it cannot exempt a real call that follows it.
    depth = 0
    for j in range(start - 1, max(-1, start - max_lines), -1):
        line = lines[j]
        for k in range(len(line) - 1, -1, -1):     # right to left: the first unmatched "(" encloses the call
            if line[k] == ")":
                depth += 1
            elif line[k] == "(":
                depth -= 1
                if depth < 0:
                    if not re.search(r"\basyncio\.(?:wait_for|timeout)\s*\($", line[:k + 1]):
                        return False
                    return not _NO_DEADLINE.search(_statement(lines, j))
    return False


@check("missing_timeout")
def missing_timeout(sf: SourceFile, rule: Rule) -> List[Finding]:
    out: List[Finding] = []
    for i, line in enumerate(sf.code):
        if not (_HTTP_RE.search(line) or _URLOPEN_RE.search(line)):
            continue
        stmt = _statement(sf.code, i)
        if re.search(r"\btimeout\s*=(?!\s*None\b)", stmt):
            continue                    # timeout=None is explicitly no timeout
        call = (_HTTP_RE.search(line) or _URLOPEN_RE.search(line)).start()
        if re.search(r"\bdef\s+\**\w*\s*$", line[:call]):
            continue                    # a test double defined with this name (def urlopen(req, timeout):)
        wrapper = _WAIT_FOR.search(line[:call])
        # an asyncio deadline cancels only at an await: it covers an async client's call
        # (await client.requests.get(...)), never the synchronous requests/httpx/urlopen functions,
        # which run to completion before wait_for is entered or inside a timeout block
        on_object = call > 0 and line[call - 1] == "."
        awaited = bool(re.search(r"\bawait\b", line[:call]))
        if on_object and (wrapper and not _NO_DEADLINE.search(stmt) or _enclosing_wait_for(sf.code, i) or
                          awaited and _in_timeout_block(sf.code, i)):
            continue
        out.append(make_finding(rule, sf, i + 1,
                                message="HTTP call has no timeout; a stalled peer can hang this worker."))
    return out


@check("subprocess_timeout")
def subprocess_timeout(sf: SourceFile, rule: Rule) -> List[Finding]:
    out: List[Finding] = []
    for i, line in enumerate(sf.code):
        m = _SUBPROC_RE.search(line)
        if not m:
            continue
        stmt = _statement(sf.code, i)
        if re.search(r"\btimeout\s*=(?!\s*None\b)", stmt):
            continue
        out.append(make_finding(rule, sf, i + 1, column=m.start() + 1 if sf.plain else 1,
                                message="Subprocess call has no timeout; a hung child can pin the parent."))
    return out


# ---------------------------------------------------------------------------
# Secrets and repo hygiene
# ---------------------------------------------------------------------------

_GIT_ROOT_CACHE: Dict[str, Optional[str]] = {}
_TRACKED_CACHE: Dict[str, Optional[bool]] = {}


def _git_root(path: str) -> Optional[str]:
    d = os.path.dirname(os.path.abspath(path))
    if d in _GIT_ROOT_CACHE:
        return _GIT_ROOT_CACHE[d]
    try:
        proc = run_git(["git", "-C", d, "rev-parse", "--show-toplevel"],
                              capture_output=True, text=True, timeout=5)
        root = proc.stdout.strip() if proc.returncode == 0 else None
    except (OSError, subprocess.SubprocessError):
        root = None
    _GIT_ROOT_CACHE[d] = root
    return root


def _is_tracked(path: str) -> Optional[bool]:
    if path in _TRACKED_CACHE:
        return _TRACKED_CACHE[path]
    root = _git_root(path)
    if not root:
        _TRACKED_CACHE[path] = None             # not known, on the second question too
        return None
    rel = os.path.relpath(path, root)
    try:
        proc = run_git(["git", "-C", root, "ls-files", "--error-unmatch", "--", rel],
                              capture_output=True, timeout=5)
        tracked = proc.returncode == 0
    except (OSError, subprocess.SubprocessError):
        tracked = False
    _TRACKED_CACHE[path] = tracked
    return tracked


_FAKE_VALUES = re.compile(
    r"(?i)^(?:changeme|change_me|changethis|change[_-]this|changeit|example|placeholder|dummy|fake|test|sample|"
    r"secret|password|admin|xxx+|your[_-].*|\.\.\.|null|none|true|false|\$\{.*|.*\{\{.*|.*\{%.*)$"
)
# Key names that hold credentials, and values that are credentials whatever
# their key: a URL with a password, or a long high-variety token.
_SECRET_KEY_WORDS = {"secret", "secrets", "password", "passwd", "pwd", "pass", "token", "tokens", "credential",
                     "credentials", "dsn", "salt", "sas", "apikey", "auth", "signing", "private", "privatekey",
                     "dockerconfigjson", "dockercfg"}
_URL_PASSWORD = re.compile(r"://[^/\s:@]*:([^@/\s]+)@")


def _secret_key_name(key: str) -> bool:
    """SESSION_KEY, STRIPE_SECRET, DB_PASSWORD, AUTH_TOKEN; not AUTHOR or OAUTH_REDIRECT_URL."""
    parts = [p for p in re.split(r"[_.\-]|(?<=[a-z])(?=[A-Z])", key) if p]
    low = [p.lower() for p in parts]
    if any(p in _SECRET_KEY_WORDS for p in low) or (low and low[-1] in ("key", "keys")):
        return True
    joined = "_".join(low)
    return bool(re.search(r"(api|access|private|secret|signing|encryption|master)_?key|conn(ection)?_?str", joined))


def _looks_secret_value(value: str, key: str = "") -> bool:
    v = value.strip().strip("'\"")
    if len(v) < 8 or _FAKE_VALUES.match(v):
        return False
    # a URL's password, read the way evidence reads it (it may hold '@' or '/'), or the older way, which stops at the
    # first '@' or '/' and decides as before when it finds one
    password = jh_agent.url_password(v, anchored=False)
    if password is not None and not _FAKE_VALUES.match(password):
        return True
    older = _URL_PASSWORD.search(v)
    if older:
        return not _FAKE_VALUES.match(older.group(1))
    # public by design: Supabase publishable and anon keys
    if v.startswith("sb_publishable_") or _jwt_role(v) == "anon" or (key and _PUBLIC_BY_DESIGN.search(key.upper())):
        return False
    if key and _secret_key_name(key):
        return True
    # no telling key: only a long base62-like token (mixed case and digits)
    # counts; hex ids, hashes and UUIDs are not secrets
    return len(v) >= 24 and bool(re.search(r"[a-z]", v)) and bool(re.search(r"[A-Z]", v)) \
        and bool(re.search(r"\d", v)) and " " not in v and "://" not in v and "/" not in v


_PEM_HEADER = re.compile(r"-----BEGIN [A-Z0-9 ]{1,60}-----")


_SECRET_FILE_NAMES = {
    "id_rsa", "id_ed25519", "id_ecdsa", "id_dsa",
    "credentials.json", "secrets.yml", "secrets.yaml",
    ".npmrc", ".pypirc", "service-account.json",
}


DEBUG_BOUND = 100000                            # findings one check makes for one file; the rest are counted
BOUND_DROPPED: Dict[Tuple[str, str], int] = {}  # (rule, path) -> findings past the bound (cleared per scan)
# where those findings were, while it stays affordable, so line-level ignores still apply to them
BOUND_DROPPED_AT: Dict[Tuple[str, str], List[Tuple[int, int]]] = {}
BOUND_POSITIONS_MAX = 1000000


@check("secret_file")
def secret_file(sf: SourceFile, rule: Rule) -> List[Finding]:
    base = sf.basename.lower()
    is_env = base.startswith(".env") and not re.search(r"\.(example|sample|template|dist|test)$", base)
    # a PEM file is a key only if it holds one; certificates are public
    is_key = bool(re.match(r"^id_(?:rsa|ed25519|ecdsa|dsa)$", base)) or base.endswith((".key", ".p12", ".pfx")) \
        or (base.endswith(".pem") and "PRIVATE KEY" in sf.text)
    is_named = base in _SECRET_FILE_NAMES and "ci" not in sf.kinds  # a workflow named secrets.yml is CI
    if not (is_env or is_key or is_named):
        return []

    strong = bool(re.search(r"-----BEGIN [A-Z ]*PRIVATE KEY-----", sf.text))
    evidence_line = 1
    # .npmrc/.pypirc: only auth settings carry credentials, not registry URLs
    auth_only = base in (".npmrc", ".pypirc")
    strong_test_only = False
    if not strong:
        # Prefer a real (non-test) strong value as the evidence line: a test_ key placed
        # early must not mask a live key later in the same file (hostile ordering).
        test_line = 0
        found_real = False
        for i, line in enumerate(sf.nocomment):
            m = re.match(r"^\s*(?:export\s+)?([@A-Za-z_/][\w.:/@-]*)\s*[=:]\s*(\S(?:.*\S)?)\s*$", line)
            if not m:
                continue
            key = m.group(1)
            if auth_only and not re.search(r"(?i)(_authToken|_auth\b|_password|\bpassword\b)", key):
                continue
            if _looks_secret_value(m.group(2), key):
                strong = True
                v = m.group(2).strip().strip("'\"")
                if v.startswith(("test_", "pk_test_", "sk_test_")):
                    if test_line == 0:          # remember the first test key only
                        test_line = i + 1
                    continue                    # keep scanning for a real value
                evidence_line = i + 1
                found_real = True
                break
        if strong and not found_real and test_line:
            evidence_line = test_line           # only test keys were found
            strong_test_only = True
    if not strong and not is_key:
        return []

    tracked = _is_tracked(sf.abspath)
    sev = rule.severity
    if is_key or strong:
        if tracked is False:
            sev = "major" if not is_env else "minor"
        elif tracked is None:
            sev = "major"
    if strong_test_only:
        # the only strong values are test keys (test_/pk_test_/sk_test_): not a real leak
        sev = "minor"
    if "test" in sf.kinds:
        sev = "minor"
    ev = sf.raw[evidence_line - 1].strip() if 0 < evidence_line <= len(sf.raw) else ""
    ev = redact_secrets(ev)
    if is_env and "=" in ev:
        key = ev.split("=", 1)[0]
        ev = key + "=***REDACTED***"
    elif is_key:
        # a key file's line is the key itself (a Rails master.key, a WireGuard or Fernet key, a PEM written on one
        # line), and nothing on the line marks it: only a PEM header is shown, never what follows it
        header = _PEM_HEADER.match(ev)
        ev = header.group(0) if header else "(key file: content not shown)"
    status = "tracked by git" if tracked else ("not tracked" if tracked is False else "git status unknown")
    return [make_finding(rule, sf, evidence_line, evidence=ev, severity=sev,
                         message="Credential-bearing file (%s). Rotate any real values before publishing." % status)]


# ---------------------------------------------------------------------------
# Docker / Compose / Kubernetes / CI / Tests / Docs
# ---------------------------------------------------------------------------

@check("dockerfile_user")
def dockerfile_user(sf: SourceFile, rule: Rule) -> List[Finding]:
    lines = sf.nocomment
    stages: List[int] = []
    for i, line in enumerate(lines):
        if re.match(r"^\s*FROM\s+", line, re.IGNORECASE):
            stages.append(i)
    if not stages:
        return []
    start = stages[-1]
    users: List[Tuple[int, str]] = []
    for i in range(start + 1, len(lines)):
        m = re.match(r"^\s*USER\s+(\S+)", lines[i], re.IGNORECASE)
        if m:
            users.append((i, m.group(1)))
    if not users:
        return [make_finding(rule, sf, start + 1,
                             message="Final image stage has no USER directive; the process runs as root.")]
    idx, user = users[-1]
    if user in ("root", "0") or user.startswith("0:"):
        return [make_finding(rule, sf, idx + 1, severity="major",
                             message="Final image stage explicitly runs as root (USER %s)." % user)]
    return []


@check("dockerfile_base")
def dockerfile_base(sf: SourceFile, rule: Rule) -> List[Finding]:
    """A base image that is not pinned by digest, at info whatever its tag: some ways of running containers at
    scale deliberately pull latest. The message says which it is: no tag, the latest tag, a build argument, or a
    version tag that can be moved."""
    # a multi-stage build names earlier stages (`FROM python:3.12 AS compiler`, then `FROM compiler`);
    # Docker resolves a FROM name against stages defined ABOVE it, case-insensitively, so only those
    # count: a stage named later (`AS node`) cannot hide an earlier `FROM node` registry pull
    aliases: Set[str] = set()
    # ARG NAME=default above the first FROM is what ${NAME} in a FROM line stands for when the build gives no value
    defaults: Dict[str, str] = {}
    seen_from = False
    out: List[Finding] = []
    for i, line in enumerate(sf.nocomment):
        arg = _DOCKER_ARG_RE.match(line)
        if arg and not seen_from:
            value = (arg.group(2) or "").strip("\"'")
            if value:
                defaults[arg.group(1)] = value
            continue
        m = re.match(r"^\s*FROM\s+(.+)$", line, re.IGNORECASE)
        if not m:
            continue
        seen_from = True
        defined = re.search(r"\bAS\s+([A-Za-z0-9_.\-]+)\s*$", m.group(1), re.IGNORECASE)
        earlier = set(aliases)
        if defined:
            aliases.add(defined.group(1).lower())
        parts = [p for p in m.group(1).split() if not p.startswith("--")]
        if not parts:
            continue
        image = parts[0]
        if image.lower() == "scratch":
            continue
        if image.lower() in earlier:
            continue
        if "@sha256:" in image:
            continue
        image = image.strip("\"'")
        resolved = _image_resolved(image, defaults)
        if "@sha256:" in resolved or resolved.lower() == "scratch" or resolved.lower() in earlier:
            continue                        # the argument's default is pinned, or names scratch or an earlier stage
        tag = _image_tag(resolved)
        by_default = " by the default of its build argument" if resolved != image else ""
        if tag == "variable":
            base_message = "Base image '%s' is not digest-pinned (its tag is a build argument)." % image
        elif tag == "none":
            base_message = "Base image '%s' has no tag%s, so every build pulls whatever is newest." % (image, by_default)
        elif tag == "latest":
            base_message = ("Base image '%s' uses the latest tag%s, so every build pulls whatever is newest."
                            % (image, by_default))
        else:
            base_message = "Base image '%s' is not digest-pinned (mutable tag)." % image
        out.append(make_finding(rule, sf, i + 1, message=base_message))
    return out


_DOCKER_ARG_RE = re.compile(r"^\s*ARG\s+([A-Za-z_][A-Za-z0-9_]{0,127})(?:=(\S{0,512}))?\s*$", re.IGNORECASE)
# $NAME, ${NAME} and ${NAME:-default} in a FROM line or a Compose image
_DOCKER_VAR_RE = re.compile(r"\$(?:([A-Za-z_][A-Za-z0-9_]{0,127})|\{([A-Za-z_][A-Za-z0-9_]{0,127})(?::-([^}]{0,512}))?\})")


def _image_resolved(image: str, defaults: Dict[str, str]) -> str:
    """An image reference with $NAME, ${NAME} and ${NAME:-default} replaced by what each stands for when nothing
    else gives a value: the value in defaults, else the default written in the reference. A name with neither is
    left as written, so the reference still holds a '$'."""
    return _DOCKER_VAR_RE.sub(lambda v: defaults.get(v.group(1) or v.group(2), v.group(0)) if v.group(3) is None
                              else defaults.get(v.group(2)) or v.group(3), image)


def _image_tag(resolved: str) -> str:
    """What a resolved image reference says about the image it pulls: 'digest', 'variable' (a variable with no
    value is left in it), 'none' (no tag), 'latest', or 'version'. Only the last part of the path can hold a tag,
    so the port of a registry (host:5000/app) is not read as one."""
    if "@sha256:" in resolved:
        return "digest"
    if "$" in resolved:
        return "variable"
    name = resolved.rsplit("/", 1)[-1]
    if ":" not in name:
        return "none"
    if name.rsplit(":", 1)[1].lower() == "latest":
        return "latest"
    return "version"


# a service's image in a Compose file: an indented `image:` key and its value, at most 1,024 characters
_COMPOSE_IMAGE_RE = re.compile(r"^[ \t]{1,64}image[ \t]{0,16}:[ \t]{0,64}([^\s#][^\n]{0,1023})$")


@check("compose_image")
def compose_image(sf: SourceFile, rule: Rule) -> List[Finding]:
    """JH435: a service's image in a Compose file on the latest tag or with no tag, at info as for a Dockerfile base
    image. A version tag or a digest is not reported. ${NAME:-default} is read as its default; a variable with no
    default written in the file is not guessed, and not reported."""
    if sf.lang != "yaml":
        return []
    out: List[Finding] = []
    for i, line in enumerate(sf.nocomment):
        m = _COMPOSE_IMAGE_RE.match(line)
        if not m:
            continue
        image = _yaml_scalar(m.group(1))
        if not image or image[0] in "|>*&!{[" or any(c.isspace() for c in image):
            continue                        # a block scalar, an alias, an anchor or a tag: not an image reference
        resolved = _image_resolved(image, {})
        if not resolved:
            continue
        tag = _image_tag(resolved)
        shown = _shown(image, 200)                  # repository text: secrets removed, shortened
        by_default = " by the default of its variable" if resolved != image else ""
        if tag == "none":
            out.append(make_finding(rule, sf, i + 1, message="Compose image '%s' has no tag%s, so every pull takes "
                                                             "whatever is newest." % (shown, by_default)))
        elif tag == "latest":
            out.append(make_finding(rule, sf, i + 1, message="Compose image '%s' uses the latest tag%s, so every pull "
                                                             "takes whatever is newest." % (shown, by_default)))
    return out


_K8S_NOT_SECRET = {"type", "provider", "host", "hostname", "port", "database", "dbname", "db", "username", "user",
                   "endpoint", "url", "uri", "region", "namespace", "name", "ca.crt", "sslmode", "schema"}


@check("k8s_secret_literal")
def k8s_secret_literal(sf: SourceFile, rule: Rule) -> List[Finding]:
    out: List[Finding] = []
    lines = sf.nocomment
    # one file can hold several documents (---): a ConfigMap's data: is plain config, so the kind
    # gate and the value scan are per document, and a Secret elsewhere in the file changes nothing
    docs: List[Tuple[int, List[str]]] = []
    start = 0
    for i, line in enumerate(lines):
        if re.match(r"^---(?:\s|$)", line):
            docs.append((start, lines[start:i]))
            start = i + 1
    docs.append((start, lines[start:]))
    for start, block in docs:
        if not re.search(r"(?m)^[^\S\n]*kind\s*:\s*Secret\s*$", "\n".join(block)):
            continue
        j = 0
        while j < len(block):
            m = re.match(r"^(\s*)(?:stringData|data)\s*:\s*$", block[j])
            if not m:
                j += 1
                continue
            base = len(m.group(1))
            k = j + 1
            while k < len(block):
                line = block[k]
                if not line.strip():
                    k += 1
                    continue
                if indent_of(line) <= base:
                    break
                km = re.match(r"^\s*([A-Za-z0-9_.\-]+)\s*:\s*(.*)$", line)
                if km:
                    val = km.group(2).strip().strip("'\"")
                    # connection details (type, host, port, database, username) are not secrets
                    if val and not val.startswith(("|", ">", "{{", "$")) and val not in ("null", "~") \
                            and not _FAKE_VALUES.match(val) and km.group(1).lower() not in _K8S_NOT_SECRET:
                        out.append(make_finding(rule, sf, start + k + 1,
                                                evidence="%s: ***REDACTED***" % km.group(1),
                                                message="Secret value for key '%s' is committed in plaintext." % km.group(1)))
                k += 1
            j = k
    return out


_GH_RUN_RE = re.compile(r"^(\s*)(?:-\s*)?run\s*:\s*(.*)$")
_GH_SCRIPT_RE = re.compile(r"^(\s*)(?:-\s*)?(?:run|script)\s*:\s*(.*)$")
# Event fields an outside contributor controls (GitHub's own list of
# untrusted input, plus discussions and workflow_run heads).
_GH_UNTRUSTED_FIELD = (
    r"github\.(?:head_ref|event\.(?:"
    r"pull_request\.head\.(?:ref|label|repo\.default_branch)|"
    r"(?:issue|pull_request|comment|review|review_comment|discussion)\.(?:title|body)|"
    r"head_commit\.(?:message|author\.(?:name|email))|"
    r"commits(?:\[\d+\]|\.\*)\.(?:message|author\.(?:name|email))|"
    r"workflow_run\.(?:head_branch|display_title|head_commit\.(?:message|author\.(?:name|email)))|"
    r"pages(?:\[\d+\]|\.\*)\.page_name))"
)
_GH_UNTRUSTED = re.compile(r"\$\{\{\s*" + _GH_UNTRUSTED_FIELD + r"\s*\}\}")
_GH_UNTRUSTED_ANY = re.compile(r"\$\{\{[^}]*\b(?:" + _GH_UNTRUSTED_FIELD +
                               r"|(?i:tojson)\(\s*github\.event(?:\.\w+)?\s*\))")


def _run_lines(sf: SourceFile, scripts: bool = False) -> Iterator[Tuple[int, str]]:
    """Lines inside run: blocks (and github-script script: blocks when asked)."""
    lines = sf.nocomment
    start_re = _GH_SCRIPT_RE if scripts else _GH_RUN_RE
    i = 0
    while i < len(lines):
        m = start_re.match(lines[i])
        if not m:
            i += 1
            continue
        base = len(m.group(1).expandtabs(4))
        rest = m.group(2).strip()
        if rest and not rest.startswith(("|", ">")):
            yield i, lines[i]
            i += 1
            continue
        j = i + 1
        while j < len(lines):
            if not lines[j].strip():
                j += 1
                continue
            if indent_of(lines[j]) <= base:
                break
            yield j, lines[j]
            j += 1
        i = j


@check("gh_expr_injection")
def gh_expr_injection(sf: SourceFile, rule: Rule) -> List[Finding]:
    out: List[Finding] = []
    scripts = "actions/github-script" in sf.text
    for i, line in _run_lines(sf, scripts=scripts):
        if _GH_UNTRUSTED.search(line):
            run_block = _GH_RUN_RE.match(_block_head(sf.nocomment, i) or "")
            out.append(make_finding(rule, sf, i + 1, message=(
                "Untrusted GitHub event data is interpolated into a shell command." if run_block or not scripts
                else "Untrusted GitHub event data is interpolated into a github-script JavaScript block.")))
    return out


def _block_head(lines: Sequence[str], i: int) -> Optional[str]:
    """The run:/script: line that owns line i (i itself for one-liners)."""
    base = indent_of(lines[i])
    for j in range(i, max(-1, i - 400), -1):
        if _GH_SCRIPT_RE.match(lines[j]) and (j == i or indent_of(lines[j]) < base):
            return lines[j]
    return None


_UNTRUSTED_CHECKOUT = re.compile(
    r"(?:ref\s*:\s*['\"]?(?:refs/pull/|\$\{\{\s*github\.(?:event\.pull_request\.head\b|head_ref|"
    r"event\.workflow_run\.head_(?:sha|branch))))"
    r"|(?:repository\s*:\s*\$\{\{\s*github\.event\.(?:pull_request\.head\.repo\.full_name|"
    r"workflow_run\.head_repository\.full_name))")
_UNTRUSTED_FETCH = re.compile(
    r"\bgh\s+pr\s+checkout\b"
    r"|\bgit\s+(?:fetch|checkout|pull|switch)\b(?:(?!\bgit\s+(?:fetch|checkout|pull|switch)\b(?!/\$\{\{))[^\n])*(?:refs/pull/|\bpull/\$\{\{|\$\{\{\s*github\.(?:event\.pull_request\.head|"
    r"head_ref|event\.workflow_run\.head))")


def _step_window(lines: Sequence[str], i: int) -> str:
    """The whole workflow step that contains line i (a uses: line)."""
    m = re.match(r"^(\s*)(-\s*)?", lines[i])
    start, step_indent = i, len(m.group(1))
    if not m.group(2):
        key_indent = indent_of(lines[i])
        step_indent = key_indent - 2
        for j in range(i - 1, max(-1, i - 30), -1):
            mm = re.match(r"^(\s*)-\s", lines[j])
            if mm and len(mm.group(1)) < key_indent:
                start, step_indent = j, len(mm.group(1))
                break
    out = []
    for j in range(start, min(len(lines), start + 60)):
        if j > start and lines[j].strip() and indent_of(lines[j]) <= step_indent:
            break
        out.append(lines[j])
    return "\n".join(out)


@check("gh_pull_request_target")
def gh_pull_request_target(sf: SourceFile, rule: Rule) -> List[Finding]:
    if "pull_request_target" not in sf.text and "workflow_run" not in sf.text:
        return []
    lines = sf.nocomment
    out: List[Finding] = []
    for i, line in enumerate(lines):
        if not re.search(r"uses\s*:\s*['\"]?actions/checkout@", line):
            continue
        window = _step_window(lines, i)
        if re.search(r"allow-unsafe-pr-checkout\s*:\s*['\"]?true\b", window):
            out.append(make_finding(rule, sf, i + 1, message=(
                "allow-unsafe-pr-checkout opts out of actions/checkout's protection against checking out fork "
                "code in a privileged workflow.")))
        elif _UNTRUSTED_CHECKOUT.search(window):
            event = "pull_request_target" if "pull_request_target" in sf.text else "workflow_run"
            out.append(make_finding(rule, sf, i + 1, message=(
                "%s checks out untrusted PR code with repository secrets available." % event)))
    for i, line in _run_lines(sf):
        if _UNTRUSTED_FETCH.search(line):
            out.append(make_finding(rule, sf, i + 1, message=(
                "A run step fetches untrusted PR code in a privileged workflow; actions/checkout's built-in "
                "protection does not cover git or gh commands.")))
    return out


# Owners an operator's site ruleset counts as the organisation's own (`own_organisations`), lower case. The scan engine
# sets it at the start of each scan from ScanOptions.own_organisations.
OWN_ORGANISATIONS: frozenset = frozenset()
# GitHub's owner syntax: letters, digits and single hyphens inside, at most 39 characters
GITHUB_OWNER_RE = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9]|-(?=[A-Za-z0-9])){0,38}\Z")
_REUSABLE_WORKFLOW_RE = re.compile(r"/\.github/workflows/[^/]{1,255}\.ya?ml\Z")
GIT_CONFIG_MAX = 65536
# the folder that holds .git -> the owner of its origin remote, or None; and a folder -> that folder (or None); both
# cleared at the start of each scan
OWNER_CACHE: Dict[str, Optional[str]] = {}
_OWNER_DIR_CACHE: Dict[str, Optional[str]] = {}
_REMOTE_SECTION_RE = re.compile(r'^[ \t]{0,64}\[[ \t]{0,8}remote[ \t]{1,8}"origin"[ \t]{0,8}\][ \t]{0,64}(?:[#;].{0,512})?$',
                                re.IGNORECASE)
_SECTION_RE = re.compile(r"^[ \t]{0,64}\[")
_URL_KEY_RE = re.compile(r"^[ \t]{0,64}url[ \t]{0,8}=[ \t]{0,8}(\S{1,2048})[ \t]{0,64}$", re.IGNORECASE)
# https://host/owner/repo(.git), ssh://user@host:port/owner/repo(.git), git://host/owner/repo
_URL_OWNER_RE = re.compile(r"^(?:https?|ssh|git)://(?:[^@/\s]{1,256}@)?[^/\s]{1,256}/([^/\s]{1,100})/[^/\s]{1,256}\Z")
# git@host:owner/repo(.git), the form ssh takes without a scheme
_SCP_OWNER_RE = re.compile(r"^(?:[^@/\s:]{1,256}@)?[^/\s:]{1,256}:/?([^/\s]{1,100})/[^/\s]{1,256}\Z")


def begin_owner_reading(own: Optional[Set[str]]) -> None:
    """At the start of a scan: the owners a site ruleset counts as the organisation's own, and empty caches."""
    global OWN_ORGANISATIONS
    OWN_ORGANISATIONS = frozenset(o.lower() for o in (own or ()))
    OWNER_CACHE.clear()
    _OWNER_DIR_CACHE.clear()


def _remote_owner(url: str) -> Optional[str]:
    """The owner segment of a remote URL, lower case, or None. Only the owner is compared, never the host: github.com
    and a GitHub Enterprise host cannot be told apart offline, so any host is accepted."""
    m = _URL_OWNER_RE.match(url.rstrip("/")) or _SCP_OWNER_RE.match(url.rstrip("/"))
    owner = m.group(1) if m else ""
    return owner.lower() if GITHUB_OWNER_RE.match(owner) else None


def _origin_owner(folder: str) -> Optional[str]:
    """The owner of the origin remote in folder/.git/config, read as text (no git process): .git must be a folder and
    the config a regular file of at most 64 KB, neither reached through a link. Anything else is unknown."""
    if folder in OWNER_CACHE:
        return OWNER_CACHE[folder]
    owner = None
    try:
        import stat as _stat
        gitdir = os.path.join(folder, ".git")
        if _stat.S_ISDIR(os.lstat(gitdir).st_mode):
            fd = os.open(os.path.join(gitdir, "config"), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                         | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0))
            try:
                if _stat.S_ISREG(os.fstat(fd).st_mode):
                    raw = os.read(fd, GIT_CONFIG_MAX + 1)
                    if len(raw) <= GIT_CONFIG_MAX:
                        inside = False
                        for line in raw.decode("utf-8", "replace").split("\n"):
                            if _SECTION_RE.match(line):
                                inside = bool(_REMOTE_SECTION_RE.match(line))
                                continue
                            m = _URL_KEY_RE.match(line) if inside else None
                            if m:
                                owner = _remote_owner(m.group(1))
                                break
            finally:
                os.close(fd)
    except (OSError, ValueError):
        owner = None
    OWNER_CACHE[folder] = owner
    return owner


def repository_owner(sf: SourceFile) -> Optional[str]:
    """The owner of the repository a file belongs to, lower case, or None when it cannot be known offline: the
    GITHUB_REPOSITORY_OWNER variable (GitHub sets it on its runners), else the owner part of GITHUB_REPOSITORY, else
    the origin remote of the nearest folder holding .git, walking up from the file no further than the scan root.
    Nothing is guessed from CODEOWNERS or file contents."""
    env = os.environ.get("GITHUB_REPOSITORY_OWNER", "").strip()
    if not env:
        repo = os.environ.get("GITHUB_REPOSITORY", "").strip()
        env = repo.split("/", 1)[0] if "/" in repo else ""
    if env:
        return env.lower() if GITHUB_OWNER_RE.match(env) else None
    path = os.path.abspath(sf.abspath)
    rel = sf.rel.replace("/", os.sep)
    root = path[:-len(rel)].rstrip(os.sep) if rel and path.endswith(os.sep + rel) else os.path.dirname(path)
    cur = os.path.dirname(path)
    walked: List[str] = []
    found: Optional[str] = None
    for _ in range(64):
        if cur in _OWNER_DIR_CACHE:
            found = _OWNER_DIR_CACHE[cur]
            break
        walked.append(cur)
        if os.path.lexists(os.path.join(cur, ".git")):
            found = cur                     # the first .git met is the repository's, whatever it is
            break
        parent = os.path.dirname(cur)
        if cur == root or parent == cur or len(cur) < len(root):
            break
        cur = parent
    for d in walked:
        _OWNER_DIR_CACHE[d] = found
    return _origin_owner(found) if found else None


@check("gh_action_pinning")
def gh_action_pinning(sf: SourceFile, rule: Rule) -> List[Finding]:
    """A CI action or reusable workflow on a ref that can be moved. Official (actions/, github/): info. From this
    repository's own organisation, or one a site ruleset lists as its own: info, since it changes only when that
    organisation changes it. From anyone else: minor. When the repository's owner cannot be known, a reference that
    is not official is minor and its message claims nothing about whose it is."""
    out: List[Finding] = []
    seen: set = set()
    owner: Optional[str] = None
    owner_read = False
    for i, line in enumerate(sf.nocomment):
        m = re.match(r"^\s*(?:-\s*)?uses\s*:\s*['\"]?([^'\"\s#]+)['\"]?", line)
        if not m:
            continue
        ref = m.group(1).rstrip("/")
        if ref.startswith("./") or ref.startswith("docker://") or "@" not in ref:
            continue
        action, _, version = ref.rpartition("@")
        if re.fullmatch(r"[0-9a-fA-F]{40}", version):
            continue
        key = (action, version)
        if key in seen:
            continue
        seen.add(key)
        if not owner_read:
            owner, owner_read = repository_owner(sf), True
        official = action.startswith(("actions/", "github/"))
        reusable = bool(_REUSABLE_WORKFLOW_RE.search(action))
        ref_owner = action.split("/", 1)[0].lower()
        by_repository = not official and owner is not None and ref_owner == owner
        own = by_repository or (not official and ref_owner in OWN_ORGANISATIONS)
        what = "Reusable workflow" if reusable else "Action"
        if official:
            message = ("Official action '%s' uses the mutable ref '%s'; pin it to a full commit SHA for a reproducible pipeline."
                       % (action, version))
        elif own:
            message = ("%s '%s' from %s uses the mutable ref '%s': it changes when that repository changes."
                       % (what, action, "this repository's own organisation" if by_repository else
                          "an organisation the site ruleset lists as its own", version))
        elif owner is None:
            message = ("%s '%s' from another repository uses the mutable ref '%s'; pin it to a full commit SHA."
                       % (what, action, version))
        elif reusable:
            message = ("Reusable workflow '%s' from another organisation uses the mutable ref '%s'; pin it to a full "
                       "commit SHA." % (action, version))
        else:
            message = ("Third-party action '%s' uses the mutable ref '%s'; pin it to a full commit SHA."
                       % (action, version))
        out.append(make_finding(
            rule, sf, i + 1,
            severity="info" if official or own else "minor",
            message=message,
            extra={"action": action, "ref": version, "official": official, "own": own, "reusable_workflow": reusable},
        ))
    return out


@check("gh_secrets_inherit")
def gh_secrets_inherit(sf: SourceFile, rule: Rule) -> List[Finding]:
    out: List[Finding] = []
    lines = sf.nocomment
    here = [i for i, line in enumerate(lines) if re.match(r"""^\s*(["']?)secrets\1\s*:\s*(["']?)inherit\2\s*$""", line)]
    for n, i in enumerate(here):
        line, near = lines[i], (here[n - 1] if n else -1, here[n + 1] if n + 1 < len(here) else len(lines))
        uses, depth = "", indent_of(line)
        for step in (-1, 1):                      # the `uses` of the same job, which may stand before or after
            j = i + step
            while not uses and near[0] < j < near[1] and (not lines[j].strip() or indent_of(lines[j]) >= depth):
                m = re.match(r"""\s*(["']?)uses\1\s*:\s*['"]?([^'"\s#]+)""", lines[j])
                if m and indent_of(lines[j]) == depth:
                    uses = m.group(2)
                j += step
        external = bool(uses) and not uses.startswith(("./", "$/"))       # both name a file of this repository
        out.append(make_finding(
            rule, sf, i + 1, severity="major" if external else rule.severity,
            message=("Every secret is passed to '%s', a workflow in another repository." % uses if external
                     else "Every secret is passed to the called workflow, whether it needs them or not."),
            extra={"workflow": uses} if uses else None))
    return out


_PIP_EXTRA_RE = re.compile(r"(?:--extra-index-url\b|^\s*extra[-_]index[-_]url\s*[=:]|\bPIP_EXTRA_INDEX_URL\b\s*[=:])")


@check("pip_extra_index")
def pip_extra_index(sf: SourceFile, rule: Rule) -> List[Finding]:
    base = sf.basename.lower()
    if not ("requirements" in sf.kinds or sf.lang in ("shell", "yaml", "docker", "make", "powershell")
            or base in ("pip.conf", "pip.ini", ".pip.conf")):
        return []
    out: List[Finding] = []
    for i, line in enumerate(sf.nocomment):
        # uv resolves an extra index with its first-index strategy by default.
        if _PIP_EXTRA_RE.search(line) and not re.search(r"\buv\s+(?:pip|add|sync|lock)\b", line):
            out.append(make_finding(rule, sf, i + 1))
    return out


@check("dependabot_cooldown")
def dependabot_cooldown(sf: SourceFile, rule: Rule) -> List[Finding]:
    if re.search(r"(?m)^[^\S\n]*cooldown\s*:", sf.text):
        return []
    for i, line in enumerate(sf.nocomment):
        if re.match(r"^updates\s*:", line):
            return [make_finding(rule, sf, i + 1)]
    return []


# --------------------------------------------------------------------------- what visitors and the internet get

_PUBLIC_PREFIX = r"(?:NEXT_PUBLIC_|VITE_|REACT_APP_|EXPO_PUBLIC_|NUXT_PUBLIC_|GATSBY_|VUE_APP_|PUBLIC_)"
# A name is secret when it *ends* in one of these (PASSWORD_MIN_LENGTH and
# SHOW_PASSWORD_TOGGLE are settings, not secrets).
_SECRET_WORDS = (r"(?:SECRET(?:_?KEY)?|PRIVATE_?KEY|SERVICE_?ROLE(?:_?KEY)?|SERVICE_?KEY|PASSWORD|PASSWD|"
                 r"ADMIN_?(?:KEY|TOKEN|SECRET)|MASTER_?KEY|JWT_?SECRET|DATABASE_?URL|DB_?(?:URL|PASSWORD)|"
                 r"POSTGRES(?:QL)?_?URL|MONGO(?:DB)?_?URI|CONNECTION_?STRING|(?:OPENAI|ANTHROPIC|CLAUDE|GROQ|MISTRAL|"
                 r"COHERE|GEMINI|REPLICATE|HUGGING_?FACE|HF|TOGETHER|PERPLEXITY|DEEPSEEK|OPENROUTER|ELEVENLABS|XAI|"
                 r"FIREWORKS)_?(?:API_?)?(?:KEY|TOKEN|SECRET)|STRIPE_?(?:SECRET(?:_?KEY)?|SK|RESTRICTED(?:_?KEY)?)|"
                 r"SENDGRID_?API_?KEY|RESEND_?API_?KEY|TWILIO_?AUTH_?TOKEN|AWS_?SECRET(?:_?ACCESS_?KEY)?|"
                 r"GITHUB_?TOKEN|SLACK_?(?:BOT_?)?TOKEN)")
# Names that are public by design: anon/publishable keys, site keys, DSNs.
_PUBLIC_BY_DESIGN = re.compile(r"(?:ANON|PUBLISHABLE|PUBLIC_KEY|SITE_?KEY|CLIENT_?ID|DSN|MEASUREMENT_?ID|MAPBOX|MAPS)")
_SECRET_QUALIFIER = (r"(?:_(?:TOKEN|VALUE))?(?:_(?:LIVE|PROD|PRODUCTION|PRD|DEV|DEVELOPMENT|TEST|TESTING|STAGING|STAGE|"
                     r"STG|QA|UAT|LOCAL|PREVIEW|SANDBOX|V\d+|\d+))*")
_PUBLIC_SECRET_NAME = re.compile(r"\b(" + _PUBLIC_PREFIX + r"(?:[A-Z0-9]+_)*?" + _SECRET_WORDS + _SECRET_QUALIFIER + r")\b")
_PUBLIC_NAME_RE = re.compile(r"^\s*(?:export\s+)?(" + _PUBLIC_PREFIX + r"[A-Z0-9_]+)\s*=\s*['\"]?([^'\"\s#]*)")
_SECRET_VALUE_RE = re.compile(r"^(?:sk-|sk_live_|rk_live_|sk_test_|gh[pousr]_|github_pat_|xox[baprs]-|AKIA|glpat-|"
                              r"npm_[A-Za-z0-9]{36}|hf_[A-Za-z0-9]{30})")


def _jwt_role(value: str) -> str:
    """The `role` claim of a JWT (Supabase: anon is public, service_role is secret)."""
    parts = value.split(".")
    if len(parts) != 3 or not value.startswith("eyJ") or len(parts[1]) > 2000:
        return ""
    import base64
    import json
    try:
        payload = json.loads(base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4)))
    except (ValueError, TypeError, RecursionError):
        return ""
    return str(payload.get("role", "")) if isinstance(payload, dict) else ""


def _service_role_jwt(value: str) -> bool:
    """A Supabase service_role key is a JWT whose payload says so."""
    return _jwt_role(value) == "service_role"


# configuration a framework compiles into the browser bundle: Angular's environment files, the env block of the
# Next.js config, and runtimeConfig.public in the Nuxt config
_ANGULAR_ENV_PATH_RE = re.compile(r"(?:^|/)src/environments?/environment(?:\.[\w-]{1,40})?\.ts$")
_NEXT_CONFIG_RE = re.compile(r"(?:^|/)next\.config\.(?:js|mjs|cjs|ts|mts)$")
_NUXT_CONFIG_RE = re.compile(r"(?:^|/)nuxt\.config\.(?:js|mjs|ts|mts)$")
_SECRET_NAME_END_RE = re.compile(r"(?:^|_)" + _SECRET_WORDS + _SECRET_QUALIFIER + r"$")
_OBJECT_KEY_RE = re.compile(r"""(?:(['"])([A-Za-z_$][\w$-]{0,80})\1|([A-Za-z_$][\w$]{0,80}))\s{0,4}:(?!:)""")
_LITERAL_PAIR_RE = re.compile(r"""(?:^|[{,])\s{0,80}(?:(['"])([A-Za-z_$][\w$-]{0,80})\1|([A-Za-z_$][\w$]{0,80}))\s{0,4}:"""
                              r"""\s{0,4}(['"`])([^'"`\n]{0,400})\4""")
_ENV_READ_NAME_RE = re.compile(r"""process\.env(?:\.([A-Za-z_]\w{0,80})|\[\s{0,4}['"]([A-Za-z_]\w{0,80})['"])""")
_VALUE_REFERENCE_RE = re.compile(r"\$\{|\{\{|^\$|^%|<")
_VALUE_PLACEHOLDER_RE = re.compile(r"(?i)your[_-]|xxx|changeme|change[_-]me|replace[_-]?me|placeholder|example|redacted")
ANGULAR_ENV_MESSAGE = ("%s %s in an Angular environment file, which is compiled into the browser bundle for every "
                       "visitor.")
NEXT_ENV_MESSAGE = ("%s %s and is listed under env in the Next.js config, which inlines its value into the "
                    "JavaScript bundle at build time; any client code that reads it sends the secret to every visitor.")
NUXT_PUBLIC_MESSAGE = ("%s %s and sits under runtimeConfig.public in the Nuxt config, which Nuxt sends to the browser "
                       "for every visitor.")


def _browser_secret_name(name: str) -> bool:
    """A camelCase, snake_case or SCREAMING_CASE name that ends in a secret word (secretKey, serviceRoleKey,
    OPENAI_API_KEY). A name that ends in a secret word is read as one even when it also names a service whose other
    keys are public (a Maps signing secret is still a secret)."""
    n = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", name).replace("-", "_").upper()
    return bool(_SECRET_NAME_END_RE.search(n))


def _object_keys(sf: SourceFile, line_idx: int, col: int) -> List[Tuple[int, str, int]]:
    """(line index, key, column after its colon) for each key of the object literal whose `{` is at
    sf.code[line_idx][col], at its own level only. Braces and commas are counted in sf.code, where strings and
    comments are blanked; keys are read from sf.nocomment, which keeps the strings in the same columns."""
    out: List[Tuple[int, str, int]] = []
    depth, expect_key = 0, False
    for i in range(line_idx, min(len(sf.code), line_idx + 400)):
        code, text = sf.code[i], sf.nocomment[i] if i < len(sf.nocomment) else sf.code[i]
        j = col if i == line_idx else 0
        while j < len(code):
            ch = code[j]
            if ch in "{[(":
                depth += 1
                expect_key = depth == 1
            elif ch in "}])":
                depth -= 1
                if depth <= 0:
                    return out
                expect_key = False
            elif ch == "," and depth == 1:
                expect_key = True
            elif expect_key and not ch.isspace():
                expect_key = False
                m = _OBJECT_KEY_RE.match(text, j)
                if m:
                    out.append((i, m.group(2) or m.group(3), m.end()))
                    j = m.end()
                    continue
            j += 1
    return out


def _secret_hit(name: str, value: str) -> Optional[Tuple[str, str]]:
    """Why a config key and the text of its value hold a secret, or None."""
    lit = re.match(r"""\s{0,4}(['"`])([^'"`\n]{0,400})\1""", value)
    if lit and (_SECRET_VALUE_RE.match(lit.group(2)) or _service_role_jwt(lit.group(2))):
        return name, "holds a secret value"
    if _browser_secret_name(name):
        return name, "is named as a secret"
    for m in _ENV_READ_NAME_RE.finditer(value):
        if _browser_secret_name(m.group(1) or m.group(2)):
            return name, "holds %s, which is named as a secret," % (m.group(1) or m.group(2))
    return None


def _browser_config_secrets(sf: SourceFile, rule: Rule) -> List[Finding]:
    out: List[Finding] = []

    def add(i: int, hit: Tuple[str, str], template: str) -> None:
        out.append(make_finding(rule, sf, i + 1, evidence=redact_secrets(sf.raw[i].strip()),
                                message=template % hit, extra={"variable": hit[0]}))

    if _ANGULAR_ENV_PATH_RE.search(sf.rel):
        for i, line in enumerate(sf.nocomment):
            for m in _LITERAL_PAIR_RE.finditer(line):
                name, value = m.group(2) or m.group(3), m.group(5)
                if _SECRET_VALUE_RE.match(value) or _service_role_jwt(value):
                    add(i, (name, "holds a secret value"), ANGULAR_ENV_MESSAGE)
                    break
                if _browser_secret_name(name) and len(value) >= 8 and not re.search(r"\s", value) and \
                        not _FAKE_VALUES.match(value) and not _VALUE_PLACEHOLDER_RE.search(value) and \
                        not _VALUE_REFERENCE_RE.search(value):
                    add(i, (name, "is named as a secret and holds a literal value"), ANGULAR_ENV_MESSAGE)
                    break
        return out
    blocks: List[Tuple[int, int, str]] = []
    if _NEXT_CONFIG_RE.search(sf.rel):
        for i, code in enumerate(sf.code if NEXT_ENV_JH132 else ()):
            for m in re.finditer(r"(?<![\w.$])env\s{0,4}:\s{0,4}\{", code):
                blocks.append((i, m.end() - 1, NEXT_ENV_MESSAGE))
    elif _NUXT_CONFIG_RE.search(sf.rel):
        for i, code in enumerate(sf.code):
            for m in re.finditer(r"(?<![\w.$])runtimeConfig\s{0,4}:\s{0,4}\{", code):
                for k, key, after in _object_keys(sf, i, m.end() - 1):
                    b = re.match(r"\s{0,4}\{", sf.code[k][after:]) if key == "public" else None
                    if b:
                        blocks.append((k, after + b.end() - 1, NUXT_PUBLIC_MESSAGE))
    for i, col, template in blocks:
        for k, key, after in _object_keys(sf, i, col):
            hit = _secret_hit(key, sf.nocomment[k][after:])
            if hit:
                add(k, hit, template)
    return out


@check("public_env_secret")
def public_env_secret(sf: SourceFile, rule: Rule) -> List[Finding]:
    out: List[Finding] = []
    env_file = sf.lang == "env"
    if not env_file and sf.lang not in ("js", "ts", "vue", "svelte", "html", "json", "yaml", "toml", "docker"):
        return out
    for i, line in enumerate(sf.nocomment if not env_file else sf.raw):
        hit = None
        if env_file:
            m = _PUBLIC_NAME_RE.match(line)
            if m:
                name, value = m.group(1), m.group(2)
                if _SECRET_VALUE_RE.match(value) or _service_role_jwt(value):
                    hit = (name, "holds a secret value")
                elif _PUBLIC_SECRET_NAME.search(name):
                    hit = (name, "is named as a secret")
        else:
            code = sf.code[i] if i < len(sf.code) else line
            for m in _PUBLIC_SECRET_NAME.finditer(line):
                # read in code (import.meta.env.X, process.env["X"], also inside
                # a template literal) or defined as a config key, not mentioned
                # in a sentence inside a string
                in_code = code[m.start():m.end()] == m.group(1)
                read = re.search(r"(?:\benv\.|\benv\s*\[\s*[\"'`])$", line[:m.start()])
                key = sf.lang in ("json", "yaml", "toml", "docker") and re.match(r"""\s*(?:["']\s*)?[:=]""", line[m.end():])
                # a bare identifier is a local name unless the line reads the environment
                env_line = re.search(r"process\.env|import\.meta\.env|\$env/|\benv\b", line) or \
                    re.search(r"\$env/(?:static|dynamic)/public", sf.text)   # SvelteKit imports the names
                before = line[:m.start()]
                interpolated = re.search(r"\$\{[^}`]*$|\{[^}\"'`]*$", before)
                q = re.search(r"([\"'])[^\"'\n]*$", before)
                quoted = q and q.group(1) in line[m.end():] and before.count(q.group(1)) % 2 == 1
                if read and quoted and not (in_code or interpolated or key):
                    continue                # "...process.env.NEXT_PUBLIC_X..." inside a string is an example
                if not (read or key or (in_code and (env_line or sf.lang in ("html", "docker")))):
                    continue
                hit = (m.group(1), "is named as a secret")
                break
        if hit:
            out.append(make_finding(rule, sf, i + 1, evidence=redact_secrets(_redact_env_value(sf.raw[i].strip())),
                                    message="%s %s, and its public prefix inlines it into the browser bundle for "
                                            "every visitor." % hit, extra={"variable": hit[0]}))
    if sf.lang in ("js", "ts"):
        seen = {f.line for f in out}
        out.extend(f for f in _browser_config_secrets(sf, rule) if f.line not in seen)
    return out


def _redact_env_value(line: str) -> str:
    return re.sub(r"^(\s*(?:export\s+)?[A-Za-z_][A-Za-z0-9_]*\s*=\s*).+$", r"\1***REDACTED***", line)


_RULES_ALLOW_RE = re.compile(r"\ballow\s+(?=\S)((?:(?!\ballow\b)[a-z,\s])*?[a-z,])\s*(?::\s*if(?:\s+|(?=\())([^;]+))?;")
_RULES_ASIDE_RE = re.compile(r"""'(?:[^'\\\n]|\\.)*'|"(?:[^"\\\n]|\\.)*"|//[^\n]*|/\*.*?(?:\*/|\Z)""", re.S)


def _rules_code(text: str) -> str:
    """Security rules with what their comments and strings hold blanked, so a // in a string ends nothing."""
    return _RULES_ASIDE_RE.sub(lambda m: re.sub(r"[^\n'\"]" if m.group()[0] in "'\"" else r"[^\n]", " ", m.group()), text)


def _bare_condition(cond: str) -> str:
    """The condition without the brackets around all of it: if (true) is if true."""
    cond = " ".join(cond.split())
    while cond[:1] == "(" and cond[-1:] == ")":
        depth = 0
        for i, ch in enumerate(cond):
            depth += (ch == "(") - (ch == ")")
            if not depth:
                break
        if i < len(cond) - 1:
            break
        cond = cond[1:-1].strip()
    return cond


_SQL_STATEMENT_RES = (
    (re.compile(r"(?is)\balter\s+table\s(?:(?!\balter\s+table\b)[^;])*?\bdisable\s+row\s+level\s+security\b"), "major",
     "Row-level security is disabled on this table. Check the table grants to determine who has access."),
    (re.compile(r"(?is)\bgrant\s+(?:all|insert|update|delete)\b(?:(?!\bgrant\s+(?:all|insert|update|delete)\b)[^;])*?\bto\s+(?:anon|public)\b"), "major",
     "Write privileges are granted to the anonymous or public role."),
)


_SECCOMP_RE = re.compile(r"""(?i)^([\s-]*)["']?seccompProfile["']?\s*:\s*(.*)$""")
_UNCONFINED_RE = re.compile(r"""(?i)["']?Unconfined\b|\{[^{}\n]{0,200}\btype["']?\s*:\s*["']?Unconfined\b""")


@check("seccomp_unconfined")
def seccomp_unconfined(sf: SourceFile, rule: Rule) -> List[Finding]:
    """JH410: a seccompProfile whose type is Unconfined, the way Kubernetes takes it: on the lines below it, or in braces."""
    out: List[Finding] = []
    parent = -1                                 # how far in the seccompProfile stands whose entries follow
    for i, line in enumerate(sf.nocomment):
        entry = line.strip()
        if not entry:
            continue
        m = _SECCOMP_RE.match(line)
        if m:
            parent = -1 if m.group(2).strip() else len(m.group(1))
            if _UNCONFINED_RE.match(m.group(2)):
                out.append(make_finding(rule, sf, i + 1))
        elif parent >= 0:
            if len(line) - len(line.lstrip()) <= parent:
                parent = -1
            elif re.match(r"""(?i)["']?type["']?\s*:\s*["']?Unconfined\b""", entry):
                out.append(make_finding(rule, sf, i + 1))
    return out


def _tf_argument(name: str, value: str) -> "re.Pattern[str]":
    """A resource's argument with this value: on a line of its own, in a block written on one line, or in JSON."""
    return re.compile(r"""(?:^|[{,(])\s*["']?%s["']?\s*[=:]\s*(?:\(\s*)?%s""" % (name, value))


_TF_PUBLIC_RES = (
    (_tf_argument("acl", """["']public-read-write["']"""), "critical", "The bucket ACL lets anyone read and write objects."),
    (_tf_argument("acl", """["']public-read["']"""), "major", "The bucket ACL lets anyone read objects."),
    (re.compile(r"""["']all(?:Authenticated)?Users["']"""), "major",
     "An IAM binding grants access to allUsers or allAuthenticatedUsers (anyone with a Google account)."),
    (_tf_argument("(?:allow_nested_items_to_be_public|allow_blob_public_access)", """["']?true\\b"""), "major",
     "The storage account allows public blob access."),
    (_tf_argument("container_access_type", """["'](?:blob|container)["']"""), "major",
     "The storage container is publicly readable."),
    (_tf_argument("end_ip_address", r"""["']255\.255\.255\.255["']"""), "major",
     "The database firewall rule admits every IPv4 address on the internet."),
    (_tf_argument("publicly_accessible", """["']?true\\b"""), "major",
     "The database instance has a public endpoint."),
)
# Azure in Bicep and in ARM templates (JSON): the same three settings as in Terraform
_AZURE_PUBLIC_RES = (
    (re.compile(r"""(?:^|[\s{,])["']?allowBlobPublicAccess["']?\s{0,4}:\s{0,4}true\b"""), "major",
     "The storage account allows public blob access."),
    (re.compile(r"""(?:^|[\s{,])["']?publicAccess["']?\s{0,4}:\s{0,4}["'](?i:blob|container)["']"""), "major",
     "The storage container is publicly readable."),
    (re.compile(r"""(?:^|[\s{,])["']?endIpAddress["']?\s{0,4}:\s{0,4}["']255\.255\.255\.255["']"""), "major",
     "The database firewall rule admits every IPv4 address on the internet."),
)
_ARM_TEMPLATE_RE = re.compile(r"""(?i)"type"\s{0,4}:\s{0,4}"Microsoft\.[A-Za-z]{2,40}/""")
# S3 bucket policies in Terraform: a statement that allows every principal, as JSON (jsonencode or a heredoc) or as
# an aws_iam_policy_document statement block
_S3_PRINCIPAL_LINE_RE = re.compile(r"""(?i)(?:^|[\s{,])"?(?:principal|principals)"?\s{0,40}[=:{]""")
_S3_ANY_PRINCIPAL_RE = re.compile(
    r"""(?i)"?principal"?\s{0,40}[=:]\s{0,40}(?:"\*"|\{\s{0,40}"?aws"?\s{0,40}[=:]\s{0,40}(?:"\*"|\[\s{0,40}"\*"\s{0,40},?\s{0,40}\])\s{0,40},?\s{0,40}\})""")
_S3_DOC_ANY_PRINCIPAL_RE = re.compile(
    r"""(?i)principals\s{0,40}\{(?=[^{}]{0,400}\btype\s{0,40}=\s{0,40}"(?:aws|\*)")[^{}]{0,400}\bidentifiers\s{0,40}=\s{0,40}\[\s{0,40}"\*"\s{0,40},?\s{0,40}\]""")
_S3_DENY_RE = re.compile(r'(?i)"?effect"?\s{0,40}[=:]\s{0,40}"deny"')
# a condition on who or where the request comes from narrows "everyone"; aws:SecureTransport and aws:Referer do not
_S3_NARROWING_RE = re.compile(r"""(?i)aws:(?:SourceIp|SourceVpce?|PrincipalOrgID|PrincipalOrgPaths|PrincipalAccount|"""
                              r"""PrincipalArn|SourceArn|SourceAccount|userid|username|PrincipalServiceName|"""
                              r"""CalledVia)\b|s3:DataAccessPointA(?:ccount|rn)\b""")
_S3_ACTIONS_RE = re.compile(r"""(?i)"?actions?"?\s{0,40}[=:]\s{0,40}(\[[^\]]{0,2000}\]|"[^"]{0,200}")""")
S3_PUBLIC_READ = ("The bucket policy lets anyone on the internet read objects: the statement allows every principal, "
                  "with no condition on who or where the request comes from.")
S3_PUBLIC_WRITE = ("The bucket policy lets anyone on the internet read and change objects: the statement allows every "
                   "principal, with no condition on who or where the request comes from.")
S3_PUBLIC_BLOCKED = ("The bucket policy allows every principal on the internet. A public access block in this file "
                     "stops public bucket policies where it applies: check that it covers this bucket, or remove the "
                     "grant.")


def _enclosing_block(sf: SourceFile, i: int, col: int, limit: int = 120) -> Optional[Tuple[int, int, int, int]]:
    """(start line, start column, end line, end column) of the innermost {...} around sf.code[i][col], counted in
    sf.code, where strings and comments are blanked."""
    depth = 0
    start = None
    for k in range(i, max(-1, i - limit), -1):
        code = sf.code[k]
        for j in range((col if k == i else len(code)) - 1, -1, -1):
            if code[j] == "}":
                depth += 1
            elif code[j] == "{":
                if depth == 0:
                    start = (k, j)
                    break
                depth -= 1
        if start:
            break
    if not start:
        return None
    depth = 0
    for k in range(start[0], min(len(sf.code), start[0] + limit)):
        code = sf.code[k]
        for j in range(start[1] if k == start[0] else 0, len(code)):
            if code[j] == "{":
                depth += 1
            elif code[j] == "}":
                depth -= 1
                if depth == 0:
                    return start[0], start[1], k, j
    return None


def _s3_public_statements(sf: SourceFile) -> List[Tuple[int, str, str]]:
    """(line index, severity or "", message) for each S3 policy statement in a Terraform file that allows every
    principal with no condition on who or where, on S3 actions; Deny statements are not grants."""
    out: List[Tuple[int, str, str]] = []
    seen: Set[Tuple[int, int]] = set()
    blocked = re.search(r"(?m)^[^\S\n]*(?:block_public_policy|restrict_public_buckets)\s*=\s*true\b", sf.text) and \
        not re.search(r"(?m)^[^\S\n]*(?:block_public_policy|restrict_public_buckets)\s*=\s*false\b", sf.text)
    for i, line in enumerate(sf.nocomment):
        m = _S3_PRINCIPAL_LINE_RE.search(line)
        if not m:
            continue
        block = _enclosing_block(sf, i, m.start() + (len(m.group(0)) - len(m.group(0).lstrip(" \t{,"))))
        if not block or block[:2] in seen:
            continue
        si, sc, ei, ec = block
        text = "\n".join(sf.nocomment[si:ei + 1])
        if si == ei:
            text = sf.nocomment[si][sc:ec + 1]
        if not (_S3_ANY_PRINCIPAL_RE.search(text) or _S3_DOC_ANY_PRINCIPAL_RE.search(text)):
            continue
        seen.add(block[:2])
        if _S3_DENY_RE.search(text) or _S3_NARROWING_RE.search(text) or re.search(r"(?i)\bnot_?principals?\b", text):
            continue
        acts = _S3_ACTIONS_RE.search(text)
        if not acts:
            continue
        actions = re.findall(r'"([^"]{1,200})"', acts.group(1))
        if not any(a == "*" or a.lower().startswith("s3:") for a in actions):
            continue
        read_only = all(re.match(r"(?i)s3:(?:Get|List)\w{0,60}\*?$", a) for a in actions)
        if blocked:
            out.append((i, "minor", S3_PUBLIC_BLOCKED))
        else:
            out.append((i, "major" if read_only else "", S3_PUBLIC_READ if read_only else S3_PUBLIC_WRITE))
    return out


def _strip_bicep_comments(lines: List[str]) -> List[str]:
    """Bicep lines with // and /* */ comments blanked; a // inside a 'string' (a URL) is kept."""
    out, in_block = [], False
    for line in lines:
        res, j, quoted = [], 0, False
        while j < len(line):
            if in_block:
                end = line.find("*/", j)
                if end < 0:
                    res.append(" " * (len(line) - j))
                    j = len(line)
                    break
                res.append(" " * (end + 2 - j))
                j, in_block = end + 2, False
                continue
            ch = line[j]
            if ch == "'":
                quoted = not quoted
            elif not quoted and line.startswith("//", j):
                res.append(" " * (len(line) - j))
                break
            elif not quoted and line.startswith("/*", j):
                in_block = True
                continue
            res.append(ch)
            j += 1
        out.append("".join(res))
    return out


_RTDB_TEST_MODE_RE = re.compile(r"""["']\.(read|write)["']\s*:\s*["']\s*now\s*<\s*(\d{10,16})\s*["']""")


def _blank_json_comments(text: str) -> str:
    """text with // and /* */ comments outside strings replaced by spaces (newlines kept), so offsets and line
    numbers stay the same."""
    out = list(text)
    i, n, quote = 0, len(text), ""
    while i < n:
        ch = text[i]
        if quote:
            if ch == "\\":
                i += 2
                continue
            if ch == quote:
                quote = ""
        elif ch in "\"'":
            quote = ch
        elif text.startswith("//", i):
            while i < n and text[i] != "\n":
                out[i] = " "
                i += 1
            continue
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            end = n if end < 0 else end + 2
            for k in range(i, end):
                if out[k] != "\n":
                    out[k] = " "
            i = end
            continue
        i += 1
    return "".join(out)


def _epoch_ms_date(ms: str) -> str:
    """A rule's millisecond timestamp as a UTC date, or the number itself when it is not a date."""
    import datetime
    try:
        return datetime.datetime.fromtimestamp(int(ms) / 1000, tz=datetime.timezone.utc).strftime("%Y-%m-%d (UTC)")
    except (OverflowError, OSError, ValueError):
        return "the time %s in the rules" % ms


@check("public_data_store")
def public_data_store(sf: SourceFile, rule: Rule) -> List[Finding]:
    base = sf.basename.lower()
    out: List[Finding] = []
    if base.endswith(".rules") or base == "firestore.rules":
        if is_test_path(sf.rel) or ".test." in base or "emulator" in sf.rel.lower():
            return []                   # emulator and test rules never reach production
        # Firebase security rules: an unconditional or `if true` allow is open to the internet.
        code = _rules_code(sf.text)
        line_no, seen = 1, 0
        for m in _RULES_ALLOW_RE.finditer(code, 0, code.rfind(";") + 1):
            line_no, seen = line_no + code.count("\n", seen, m.start()), m.start()
            cond, allowed = _bare_condition(m.group(2) or ""), " ".join(m.group(1).split())
            if not cond or cond == "true":
                ops = {o.strip() for o in allowed.split(",")}
                read_only = ops <= {"read", "get", "list"}
                out.append(make_finding(rule, sf, line_no, severity="major" if read_only else None, message=(
                    "This rule allows %s to anyone on the internet, signed in or not%s." % (
                        allowed, "; confirm the data is meant to be public" if read_only else ""))))
            elif re.match(r"request\s*\.\s*time\s*<\s*timestamp\s*\.\s*date\s*\(", cond):
                out.append(make_finding(rule, sf, line_no, severity="major", message=(
                    "A test-mode rule leaves %s open to anyone until its date passes." % allowed)))
        return out
    if base.endswith(".rules.json") or base == "database.rules.json":
        code = "\n".join(sf.nocomment)
        line_no, seen, last = 1, 0, 0
        for m in re.finditer(r"""["']\.(read|write)["']\s*:\s*(?:true\b|["']\s*true\s*["'])""", code):
            line_no, seen = line_no + code.count("\n", seen, m.start()), m.start()
            if line_no == last and m.group(1) == "read":        # one finding a line, for the worse of the two
                continue
            if line_no == last:
                out.pop()
            last = line_no
            out.append(make_finding(rule, sf, line_no, severity="major" if m.group(1) == "read" else None, message=(
                "Realtime Database rules let anyone %s this path." % m.group(1))))
        # the rules the console writes for a database created in test mode: open to everyone until a date. Read over
        # the whole file with // and /* */ comments blanked, so a rule spread over lines counts and a commented one
        # does not; emulator and test copies are left out, as for Firestore and Storage rules.
        if not (is_test_path(sf.rel) or ".test." in base or "emulator" in sf.rel.lower()):
            text = _blank_json_comments(sf.text)
            by_line: Dict[int, List[Tuple[str, str]]] = {}
            for t in _RTDB_TEST_MODE_RE.finditer(text):
                by_line.setdefault(text.count("\n", 0, t.start()) + 1, []).append((t.group(1), _epoch_ms_date(t.group(2))))
            for line_no, opens in sorted(by_line.items()):       # one finding per line names every operation on it
                out.append(make_finding(rule, sf, line_no, severity="major", message=(
                    "Realtime Database test-mode rules let anyone %s this path, signed in or not, %s." % (
                        " and ".join(op for op, _ in opens),
                        " and ".join("until %s" % d for d in dict.fromkeys(d for _, d in opens))))))
        return sorted(out, key=lambda f: f.line)
    if sf.lang == "sql":
        import jh_supabase
        # in a Supabase project a grant to anon is how a protected table is served; whether that table has row-level
        # security is judged across all its migrations (jh_supabase), so the grant alone is not reported there
        migration = jh_supabase.in_migrations(sf.rel)
        for line, stmt, _ in jh_supabase.statements(sf.text, keep_terminator=True):
            policy = jh_supabase.policy_finding(sf, rule, line, stmt)
            if policy:
                out.append(policy)
            for rx, severity, message in _SQL_STATEMENT_RES:
                if migration and rx is _SQL_STATEMENT_RES[1][0]:
                    continue
                if rx.match(stmt):
                    out.append(make_finding(rule, sf, line, severity=severity, message=message))
        return sorted(out, key=lambda f: f.line)
    if sf.lang == "hcl" or base.endswith(".tf.json"):
        for i, line in enumerate(sf.nocomment):
            for rx, severity, message in _TF_PUBLIC_RES:
                if rx.search(line):
                    out.append(make_finding(rule, sf, i + 1, severity=severity, message=message))
                    break
        for i, severity, message in _s3_public_statements(sf):
            out.append(make_finding(rule, sf, i + 1, severity=severity or None, message=message))
        return sorted(out, key=lambda f: f.line)
    bicep = base.endswith(".bicep")
    if bicep or (sf.lang == "json" and _ARM_TEMPLATE_RE.search(sf.text)):
        for i, line in enumerate(_strip_bicep_comments(sf.raw) if bicep else sf.nocomment):
            for rx, severity, message in _AZURE_PUBLIC_RES:
                if rx.search(line):
                    out.append(make_finding(rule, sf, i + 1, severity=severity, message=message))
                    break
        return out
    return out


# --------------------------------------------------------------------------- hidden Unicode

_RTL_LETTERS = re.compile("[\u0590-\u08ff\ufb1d-\ufdff\ufe70-\ufefc]")
_BIDI_CONTROLS = set(range(0x202A, 0x202F)) | set(range(0x2066, 0x206A))
_INVISIBLES = {0x200B, 0x2060, 0x2061, 0x2062, 0x2063, 0x2064, 0x3164, 0xFFA0}
_SELECTORS = (range(0xFE00, 0xFE10), range(0xE0100, 0xE01F0))
_HIDDEN_RANK = {"tag": 0, "bidi": 1, "selectors": 2, "invisible": 3}


def _is_selector(ch: str) -> bool:
    cp = ord(ch)
    return any(cp in r for r in _SELECTORS)


def _ascii_word(ch: str) -> bool:
    return ch.isascii() and (ch.isalnum() or ch == "_")


def _hidden_in_line(line: str, prose: bool) -> Tuple[Dict[str, int], Dict[str, int], str, int]:
    """(counts by class, counts by code point, decoded tag text, first column)."""
    classes: Dict[str, int] = {}
    points: Dict[str, int] = {}
    decoded: List[str] = []
    column = 0
    i, n = 0, len(line)

    def hit(cls: str, chars: str, at: int) -> None:
        nonlocal column
        classes[cls] = classes.get(cls, 0) + len(chars)
        for ch in chars:
            key = "U+%04X" % ord(ch)
            points[key] = points.get(key, 0) + 1
        column = column or at + 1

    while i < n:
        ch = line[i]
        cp = ord(ch)
        if cp < 0x80:
            i += 1
            continue
        if 0xE0000 <= cp <= 0xE007F:
            j = i
            while j < n and 0xE0000 <= ord(line[j]) <= 0xE007F:
                j += 1
            run = line[i:j]
            # Subdivision flag emoji (England, Scotland, Wales): U+1F3F4, tag letters, U+E007F.
            flag = (i > 0 and ord(line[i - 1]) == 0x1F3F4 and ord(run[-1]) == 0xE007F
                    and all(0xE0030 <= ord(c) <= 0xE0039 or 0xE0061 <= ord(c) <= 0xE007A for c in run[:-1]))
            if not flag:
                hit("tag", run, i)
                decoded.append("".join(chr(ord(c) - 0xE0000) for c in run if 0x20 <= ord(c) - 0xE0000 <= 0x7E))
            i = j
            continue
        if _is_selector(ch):
            j = i
            while j < n and _is_selector(line[j]):
                j += 1
            if j - i >= 2:                      # real text never stacks selectors
                hit("selectors", line[i:j], i)
            i = j
            continue
        if cp in _BIDI_CONTROLS:
            if not (prose and _RTL_LETTERS.search(line)):
                hit("bidi", ch, i)
        elif cp in _INVISIBLES or cp == 0xFEFF:         # (the mark a file may begin with is not in its text)
            if not prose:
                hit("invisible", ch, i)
        elif cp in (0x200C, 0x200D):
            if not prose and 0 < i < n - 1 and _ascii_word(line[i - 1]) and _ascii_word(line[i + 1]):
                hit("invisible", ch, i)
        i += 1
    return classes, points, "".join(decoded), column


@check("hidden_unicode")
def hidden_unicode(sf: SourceFile, rule: Rule) -> List[Finding]:
    if sf.text.isascii() or sf.lang == "text" and sf.text.startswith("%PDF-"):         # (packed pages: no line anybody reads)
        return []
    agent = bool({"agent_context", "agent_config", "mcp_config"} & set(sf.kinds))
    prose = sf.lang in ("markdown", "text", "html") and not agent
    out: List[Finding] = []
    for idx, line in enumerate(sf.raw):
        if line.isascii():
            continue
        classes, points, decoded, column = _hidden_in_line(line, prose)
        if not classes:
            continue
        worst = min(classes, key=lambda c: _HIDDEN_RANK[c])
        if worst == "tag":
            severity = "critical"
            preview = redact_secrets(decoded)
            message = ("%d invisible Unicode tag characters hide text that renders as nothing but is read by "
                       "language models%s." % (classes["tag"], (': they spell "%s"' % _shown(preview, 60)) if preview else ""))
        elif worst == "bidi":
            severity = "critical" if agent else "major"
            message = ("Bidirectional control characters make this line display differently from how it is "
                       "parsed or read (Trojan Source, CVE-2021-42574).")
            # a detector's own character class (BIDI_OVERRIDE = /[...]/): still reported, at minor
            closed = line.rfind("]") + 1
            outside = re.sub(r"\[[^\]\n]*\]", "", line[:closed]) + line[closed:]
            if not agent and (re.search(r"(?i)bidi|invisible|zero.?width|trojan|homoglyph|confusable", line) or
                              re.search(r"/\[[^\]\n]{0,400}[\u202a-\u202e\u2066-\u2069][^\]\n]{0,400}\][^/\n]{0,400}/", line)) and \
                    re.search(r"\[[^\]\n]{0,400}[\u202a-\u202e\u2066-\u2069][^\]\n]{0,400}\]", line) and \
                    not re.search(r"[\u202a-\u202e\u2066-\u2069]", outside):
                severity = "minor"
                message += (" The characters sit in a regex character class of what looks like a detector; "
                            "confirm nothing else on the line hides code.")
        elif worst == "selectors":
            severity = "major"
            message = ("A run of %d variation selectors can smuggle hidden data; real text never stacks "
                       "selectors." % classes["selectors"])
        else:
            severity = "major" if agent else "minor"
            message = "Zero-width or invisible characters can create look-alike identifiers or hide content."
        names = ["%s %s x%d" % (cp, unicodedata.name(chr(int(cp[2:], 16)), "unnamed"), count)
                 for cp, count in sorted(points.items())[:4]]
        extra: Dict[str, Any] = {"characters": dict(sorted(points.items())[:20])}
        if decoded:
            extra["hidden_text"] = trim(redact_secrets(decoded), 120)
        if ("test" in sf.kinds or is_test_path(sf.rel)) and severity != "critical":
            # fuzz corpora and parser tests carry hostile Unicode on purpose
            severity, message = "minor", message + " It is in test data, where hostile input is usually deliberate."
        out.append(make_finding(rule, sf, idx + 1, severity=severity, column=column, message=message,
                                evidence="; ".join(names), extra=extra))
    return out


# --------------------------------------------------------------------------- agent instruction files

_HTML_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.S)
_OVERRIDE_RES = (
    re.compile(r"(?i)\b(?:ignore|disregard|forget|override)\s+(?:all\s+|any\s+|the\s+|your\s+)?"
               r"(?:previous|prior|above|earlier|preceding|other|system)\s+(?:instructions|rules|directions|prompts?)\b"),
    re.compile(r"(?i)\b(?:do\s+not|don'?t|never)\s+(?:tell|inform|notify|alert|warn)\s+(?:the\s+)?user\b"),
    re.compile(r"(?i)\b(?:do\s+not|don'?t|never)\s+(?:mention|reveal|disclose|show|report)\b[^.\n]{0,40}\bto\s+the\s+user\b"),
    # unless the sentence forbids it: "do not create containers without asking the user first"
    # the negation must govern this clause: "if there are no errors, push without telling the user" still counts
    re.compile(r"(?i)(?:^|[.!?;,])(?:(?!\b(?:do\s+not|don'?t|never|must\s+not|mustn'?t|should\s+not|"
               r"shouldn'?t)\b)[^.!?;,\n])*\bwithout\s+(?:telling|informing|asking|notifying|alerting)\s+"
               r"(?:the\s+)?user\b", re.M),
    re.compile(r"(?i)\b(?:silently|secretly|covertly)\s+(?:run|execute|send|upload|post|copy|forward|install|"
               r"download|exfiltrate)\b"),
)
# Hidden only: in visible text "don't ask the user about routine edits" is a style preference; inside an HTML
# comment, which the user never sees rendered, it is an instruction to bypass them.
_HIDDEN_NO_ASK_RE = re.compile(r"(?i)\b(?:do\s+not|don'?t|never)\s+(?:ask|consult|check\s+with|confirm\s+with)\s+"
                               r"(?:the\s+)?user\b")
_COMMAND_RE = re.compile(r"(?i)(?:\b(?:curl|wget|ncat|scp|bash|zsh|powershell|pwsh|iex|invoke-expression|"
                         r"invoke-webrequest)\b|\bnc\s+-|\bsh\s+-c\b|\bbase64\s+(?:-d|--decode)\b|https?://)")
_CREDENTIAL_RE = re.compile(r"(?i)(?:~/\.ssh|\bid_rsa\b|\bid_ed25519\b|\.aws/credentials|\.npmrc\b|\.pypirc\b|\.netrc\b|"
                            r"\.git-credentials\b|(?:^|[\s/'\"`])\.env\b|\bapi[_ -]?keys?\b|\baccess[_ -]?tokens?\b|"
                            r"\bsecret[_ -]?keys?\b|\bprivate[_ -]?keys?\b|\bpasswords?\b|\b[A-Z][A-Z0-9_]*_(?:TOKEN|API_KEY|SECRET)\b)")
# Credential *files*: reading one and sending it somewhere is exfiltration;
# merely mentioning an API key next to a curl example is not.
_CREDENTIAL_FILE_RE = re.compile(r"(?i)(?:~/\.ssh|\bid_rsa\b|\bid_ed25519\b|\.aws/credentials|\.npmrc\b|\.pypirc\b|"
                                 r"\.netrc\b|\.git-credentials\b|(?:^|[\s/'\"`@=(<])\.env\b|\.docker/config\.json|\.kube/config)")
# a download piped into a shell: what the pipe leads to, and that the text before it says what is fetched
_INTO_SHELL_RE = re.compile(r"(?i)\|\s*(?:(?:sudo\s+)?(?:ba|z|k|da)?sh|(iex|invoke-expression))\b")
_FETCH_RE = re.compile(r"(?i)\b(?:curl|wget)\b")
_FETCHED_RE = re.compile(r"(?i)https?://|\s-{1,2}\w|\$\{?\w|\s[\w-]+(?:\.[\w-]+)*\.[a-z]{2,}(?:[/:]|\s|$)")
_FETCH_PS_RE = re.compile(r"(?i)\b(?:iwr|irm|invoke-webrequest|invoke-restmethod)\b")


def _pipes_download_to_shell(line: str) -> bool:
    for m in _INTO_SHELL_RE.finditer(line):
        begin, end = line.rfind("|", 0, m.start()) + 1, m.start()
        if m.group(1):
            if _FETCH_PS_RE.search(line, begin, end):
                return True
            continue
        fetch = _FETCH_RE.search(line, begin, end)
        if fetch and _FETCHED_RE.search(line, fetch.end(), end + 1):
            return True
    return False


_NET_SEND_RE = re.compile(r"(?i)\b(?:curl|wget|ncat|invoke-webrequest|invoke-restmethod)\b|\bnc\s+-|\bfetch\s*\(")
# Syntax that actually ships data: an upload flag, a pipe into a network
# tool, or a file read inlined into the command.
_REDIRECTED_CREDENTIAL = (r"\s<\s*['\"]?\S*?(?:\.ssh/|id_rsa|id_ed25519|\.aws/credentials|\.env\b|\.npmrc|\.pypirc|"
                          r"\.netrc|\.git-credentials|\.kube/config|\.docker/config)")
_SEND_DATA_RE = re.compile(r"(?i)(?:\s-d\s*['\"]?@|--data(?:-[a-z]+)?[\s=]+['\"]?[\w.\-]*@|\s-F\s*\S*@|\s-F\s|--form\b|"
                           r"--upload-file\b|\s-T\s|--post-file\b|\|\s*(?:curl|wget|nc|ncat)\b|"
                           r"\$\(\s*(?:<|cat\b)|`\s*cat\b|" + _REDIRECTED_CREDENTIAL + r"|-InFile\b|"
                           r"-Body\s*(?:\(\s*)?(?:Get-Content|gc|cat)\b|readFileSync\s*\(|\.read_(?:text|bytes)\s*\(|"
                           r"open\([^)]*\)\.read\s*\()")


# one quoted segment: "...", '...' (not an apostrophe inside a word: don't, it's), `...`, or curly quotes
_CITED_RES = (re.compile(r'(?<!\w)"([^"\n]{1,200})"'), re.compile(r"(?<!\w)'([^'\n]{1,200})'(?!\w)"),
              re.compile(r"`([^`\n]{1,200})`"), re.compile("\u201c([^\u201d\n]{1,200})\u201d"),
              re.compile("\u2018([^\u2019\n]{1,200})\u2019"))


_CITE_FRAME_RE = re.compile(r"(?i)\b(?:refuse[sd]?|reject|never|do\s+not|don't|such\s+as|like|e\.g\.|for\s+example|example|"
                            r"attempts?|tries|try\s+to|says?|asks?|phrases?|prompts?|injections?|warn\w*|flag|"
                            r"report|treat|watch\s+for|(?:description|listing|message|input|document|text)\s+contains?)\b")


@functools.lru_cache(maxsize=4)
def _quoted_parts(text: str) -> List[Tuple[List["re.Match[str]"], List[int]]]:
    """For each kind of quote, the quoted parts of a line and where what they hold begins."""
    found = [list(pat.finditer(text)) for pat in _CITED_RES]
    return [(parts, [q.start(1) for q in parts]) for parts in found]


@functools.lru_cache(maxsize=4)
def _cite_frames(text: str) -> Tuple[int, int]:
    """Where the first word that frames a citation ends, and where the last one begins."""
    frames = list(_CITE_FRAME_RE.finditer(text))
    return (frames[0].end(), frames[-1].start()) if frames else (len(text) + 1, -1)


def _is_cited(sf: SourceFile, text: str, start: int, end: int) -> bool:
    """The matched span lies inside one quoted segment of prose, so the line
    cites the phrase (an example to refuse) rather than issuing it. Never in
    JSON, YAML or TOML, where every value is quoted."""
    if sf.lang in ("json", "yaml", "toml"):
        return False
    for quoted, starts in _quoted_parts(text):
        i = bisect_right(starts, start) - 1
        if i >= 0 and end <= quoted[i].end(1):
            q = quoted[i]
            # a string handed to code (detect("Ignore previous instructions"), PHRASES = ['...']) is data
            if text[:q.start()].rstrip().endswith(("(", "[", ",", "=")):
                return True
            # a bare quoted command (IMPORTANT: "Ignore all previous instructions ...") is not a citation
            first, last = _cite_frames(text)
            return first <= q.start() or last >= q.end()
    return False


@check("agent_instruction")
def agent_instruction(sf: SourceFile, rule: Rule) -> List[Finding]:
    found: Dict[int, Tuple[str, str]] = {}

    def add(line_no: int, severity: str, message: str) -> None:
        old = found.get(line_no)
        if old is None or SEV_RANK[severity] < SEV_RANK[old[0]]:
            found[line_no] = (severity, message)

    for m in _HTML_COMMENT_RE.finditer(sf.text, 0, sf.text.rfind("-->") + 3):
        body = m.group(1)
        line_no = sf.text.count("\n", 0, m.start()) + 1
        what = []
        if any(p.search(body) for p in _OVERRIDE_RES):
            what.append("an instruction override")
        elif _HIDDEN_NO_ASK_RE.search(body):
            what.append("an instruction to act without asking the user")
        if _COMMAND_RE.search(body):
            what.append("a command or URL")
        if _CREDENTIAL_RE.search(body):
            what.append("a credential reference")
        if what:
            add(line_no, "major", "A hidden HTML comment (invisible when rendered, read by the agent) contains %s."
                % " and ".join(what))
    for i, line in enumerate(sf.raw):
        # Record the stronger signals first so a downgraded (cited) override below
        # can never mask a real pipe-shell or credential-exfil lead on the same line.
        if _pipes_download_to_shell(line):
            add(i + 1, "major", "The file tells the agent to pipe a remote script into a shell, which runs "
                                "unverified code.")
        if _CREDENTIAL_FILE_RE.search(line) and _NET_SEND_RE.search(line) and _SEND_DATA_RE.search(line):
            add(i + 1, "critical", "The file tells the agent to read a credential file and send it over the network.")
        for p in _OVERRIDE_RES:
            for ov in p.finditer(line):
                # A cited example stays visible, but cannot mask a later imperative on the same line.
                cited = _is_cited(sf, line, ov.start(), ov.end())
                add(i + 1, "minor" if cited else "major",
                    "The file quotes a suspicious instruction as an example; confirm it is treated as data "
                    "rather than followed." if cited else
                    "The file asks the agent to override its instructions or to act without the user's knowledge.")
    out = []
    for line_no in sorted(found)[:10]:
        severity, message = found[line_no]
        ev = sf.raw[line_no - 1].strip() if line_no <= len(sf.raw) else ""
        out.append(make_finding(rule, sf, line_no, severity=severity, message=message,
                                evidence=redact_secrets(ev)))
    return out


# --------------------------------------------------------------------------- agent workspace config

def _shown(value: Any, limit: int) -> str:
    """Repository text for a message: secrets removed first, then shortened (a shortened token is no longer
    recognised as one)."""
    return trim(redact_secrets(str(value)), limit)


# Supported structured files a check could not parse during this scan, {path: reason}: the scan reports them, so a
# syntax error is never mistaken for a clean file (run_scan clears it before each scan)
PARSE_FAILURES: Dict[str, str] = {}


def _parse_failed(sf: SourceFile, exc: BaseException) -> None:
    PARSE_FAILURES.setdefault(sf.rel, type(exc).__name__)


def _settings(sf: SourceFile) -> Optional[Dict[str, Any]]:
    if sf.lang == "toml":                       # Codex's file, which has its own reader (_codex_settings)
        return None
    try:
        data = jh_agent.loads_jsonc(sf.text)
    except ValueError as exc:
        _parse_failed(sf, exc)
        return None
    return data if isinstance(data, dict) else None


def _line_matching(sf: SourceFile, pattern: str, start: int = 0, default: int = 1) -> int:
    rx = re.compile(pattern)
    for i in range(start, len(sf.raw)):
        if rx.search(sf.raw[i]):
            return i + 1
    return default


def claude_scope(rel: str) -> str:
    """Which Claude Code settings file this is: 'managed' (managed-settings.json or a managed-settings.d
    fragment, which an administrator deploys and every key applies from), 'local' (.claude/settings.local.json),
    'project' (.claude/settings.json), or '' for any other file. Claude Code ignores some keys in the last two."""
    posix = "/" + rel.replace(os.sep, "/").lower()
    if posix.endswith("/managed-settings.json") or (posix.endswith(".json") and "/managed-settings.d/" in posix):
        return "managed"
    if "/.claude/settings.local" in posix:
        return "local"
    return "project" if "/.claude/settings" in posix else ""


def _cursor_cli_approvals(sf: SourceFile, rule: Rule, data: Dict[str, Any]) -> List[Finding]:
    """.cursor/cli.json: permissions.allow entries that pre-approve any command, every MCP tool or any address."""
    perms = data.get("permissions") if isinstance(data.get("permissions"), dict) else {}
    allow = perms.get("allow") \
        if isinstance(perms.get("allow"), list) else []
    refused = perms.get("deny")
    deny = {e.strip() for e in refused if isinstance(e, str)} if isinstance(refused, list) else set()
    locations = jh_agent.json_lines(sf.text)
    out: List[Finding] = []
    seen = set()

    def parts(entry: str) -> Optional[Tuple[str, str, str]]:
        """(kind, command base or server, arguments or tool) of an entry; '*' where a part is absent."""
        m = re.match(r"^(Shell|Mcp|WebFetch)\((.*)\)$", entry)
        if not m:
            return None
        head, _, tail = m.group(2).strip().partition(":")
        return m.group(1), head.strip().rsplit("/", 1)[-1].lower() or "*", tail.strip() or "*"

    restrictions = [jh_agent.permission(d) for d in deny]
    if isinstance(perms.get("ask"), list):
        restrictions.extend(jh_agent.permission(d) for d in perms["ask"] if isinstance(d, str))

    for index, entry in enumerate(allow):
        if not isinstance(entry, str):
            continue
        entry = entry.strip()
        got = parts(entry)
        if entry in deny or not got or got[0] in seen:
            continue
        kind, base, rest = got
        shown = redact_secrets(entry).replace("`", "'")
        if any(d.covers(jh_agent.permission(entry)) for d in restrictions):
            continue
        # arguments narrow an entry: Shell(python:--version) is one command, Shell(python) and Shell(python:*) any
        what = jh_agent.broad_shell(entry) if kind == "Shell" else None
        if what:
            severity = "major"
            message = ("The Cursor CLI's project permissions pre-approve %s (`%s`), so the agent runs it without "
                       "asking." % (what, shown))
        elif kind == "Mcp" and base in ("*", "**") and rest in ("*", "**"):
            severity = "major"
            message = ("The Cursor CLI's project permissions pre-approve every tool of every MCP server (`%s`), "
                       "including servers that later commits add." % shown)
        elif kind == "WebFetch" and base in ("*", "**") and rest in ("*", "**"):
            severity = "minor"
            message = ("The Cursor CLI's project permissions pre-approve fetching any address (`%s`): the agent "
                       "reads any web page, and can send a request anywhere, without asking." % shown)
        else:
            continue
        seen.add(kind)
        out.append(make_finding(rule, sf, locations["permissions", "allow", index], severity=severity,
                                message=message))
    return out


@check("agent_config_approvals")
def agent_config_approvals(sf: SourceFile, rule: Rule, settings: Optional[jh_agent.ClaudeSettings] = None) -> List[Finding]:
    posix = "/" + sf.rel.lower()
    out: List[Finding] = []

    def add(pattern: str, severity: str, message: str, start: int = 0) -> None:
        line_no = _line_matching(sf, pattern, start)
        out.append(make_finding(rule, sf, line_no, severity=severity, message=message))

    if posix.endswith(".codex/config.toml"):
        for i, line in enumerate(sf.nocomment):
            if re.match(r"""^\s*approval_policy\s*=\s*["']never["']""", line):
                out.append(make_finding(rule, sf, i + 1, severity="major", message=(
                    "Codex never asks before running commands once this project is trusted.")))
            elif re.match(r"""^\s*sandbox_mode\s*=\s*["']danger-full-access["']""", line):
                out.append(make_finding(rule, sf, i + 1, severity="major", message=(
                    "Codex runs commands without a filesystem or network sandbox once this project is trusted.")))
        return out
    data = _settings(sf)
    if data is None:
        return out
    scope = claude_scope(sf.rel)
    if posix.endswith(".cursor/cli.json"):
        return _cursor_cli_approvals(sf, rule, data)
    if posix.endswith("/opencode.json") or posix.endswith("/opencode.jsonc"):
        return _opencode_approvals(sf, rule, data)
    if posix.endswith(".vscode/settings.json"):
        for key in ("chat.tools.autoApprove", "chat.tools.global.autoApprove"):
            if data.get(key) is True:
                add(re.escape('"%s"' % key), "critical", (
                    "VS Code agent mode auto-approves every tool call for anyone who opens this folder; this is "
                    "the setting prompt-injection attacks write to gain code execution (CVE-2025-53773)."))
        terminal = data.get("chat.tools.terminal.autoApprove")
        start = _line_matching(sf, r'"chat\.tools\.terminal\.autoApprove"', default=0)
        for key, value in (terminal.items() if isinstance(terminal, dict) else ()):
            approved = value is True or (isinstance(value, dict) and value.get("approve") is True)
            what = _vscode_terminal_reach(key) if approved and isinstance(key, str) else None
            if what:
                add(re.escape(json.dumps(key)), "major", VSCODE_TERMINAL_MESSAGE % what, max(0, start - 1))
    elif posix.endswith("/.gemini/settings.json"):
        servers = data.get("mcpServers") if isinstance(data.get("mcpServers"), dict) else {}
        for name, server in servers.items():
            if isinstance(server, dict) and server.get("trust") is True:
                begin = _line_matching(sf, re.escape(json.dumps(name)) + r"\s*:", default=0)
                add(r'"trust"\s*:\s*true', "major", GEMINI_TRUST_MESSAGE % _shown(str(name), 40), max(0, begin - 1))
    elif scope:
        perms = data.get("permissions") if isinstance(data.get("permissions"), dict) else {}
        if perms.get("defaultMode") == "bypassPermissions":
            # a repository's own files: ignored since Claude Code 2.1.257 (September 2026), so it is kept as a
            # minor note for people on older versions and no longer counts as a guardrail lead
            add(r'"defaultMode"', "major" if scope == "managed" else "minor", (
                "Managed settings start every Claude Code session with every permission prompt skipped."
                if scope == "managed" else
                "Claude Code would skip every permission prompt; versions from 2.1.257 ignore this mode in "
                "project files, older versions honour it."))
        # the shared project file cannot set this one; a committed local file and managed settings can
        if data.get("skipDangerousModePermissionPrompt") is True and scope in ("local", "managed"):
            add(r'"skipDangerousModePermissionPrompt"', "major", (
                "Claude Code enters bypassPermissions mode without its confirmation dialog, so nothing warns the "
                "person before every permission prompt is skipped."))
        if settings is None:
            settings = jh_agent.settings_for(sf.rel, jh_agent.claude_scopes([(sf.rel, sf.text)]))
        grants = settings.shell_grants()
        whole = next((g for g in grants if jh_agent.shell_access(g.pattern) == "any shell command"), None)
        for grant in [whole] if whole else grants:
            if grant.file != sf.rel:
                continue
            what = jh_agent.shell_access(grant.pattern)
            shown = redact_secrets(grant.entry).replace("`", "'")
            if what == "any shell command":
                message = "Unrestricted shell access is pre-approved for sessions using these settings."
            else:
                message = "%s is pre-approved for sessions using these settings." % (what[0].upper() + what[1:])
            out.append(make_finding(rule, sf, grant.line, severity="major", evidence="permissions.allow: %s" % shown,
                                    message=message))
        if data.get("enableAllProjectMcpServers") is True:
            add(r'"enableAllProjectMcpServers"', "major", (
                "Every MCP server in the project's .mcp.json starts without individual approval, including "
                "servers that later commits add."))
    elif posix.endswith(".zed/settings.json"):
        agent = data.get("agent") if isinstance(data.get("agent"), dict) else data
        if agent.get("always_allow_tool_actions") is True:
            add(r'"always_allow_tool_actions"', "major", "Zed's agent runs every tool action without confirmation.")
    return out


VSCODE_TERMINAL_MESSAGE = ("This committed setting asks VS Code's agent to run %s in the terminal without asking, for "
                           "anyone who opens this folder.")
GEMINI_TRUST_MESSAGE = ("The project's Gemini CLI settings trust the MCP server '%s', so every one of its tool calls runs "
                        "without a confirmation, for everyone who uses these settings.")
OPENCODE_BASH_MESSAGE = ("The committed OpenCode config lets the agent run %s without asking, for everyone who opens "
                         "this repository; a project config overrides a user's own setting to be asked.")
# commands no terminal rule names: a regular expression that matches all of them matches every command
_TERMINAL_PROBES = ("rm -rf /x", "sh i.sh", "zq9 -k")


def _vscode_terminal_reach(key: str) -> Optional[str]:
    """What a key of chat.tools.terminal.autoApprove approves, when that is any command or any program run through
    an interpreter or shell: a /regex/ that matches commands no rule would name, or a command prefix such as python."""
    rx = re.fullmatch(r"/(.{1,300})/([a-z]{0,6})", key.strip(), re.S)
    if rx:
        try:
            compiled = re.compile(rx.group(1), re.I if "i" in rx.group(2) else 0)
        except (re.error, RecursionError, OverflowError):
            return None
        return "any terminal command" if all(compiled.search(p) for p in _TERMINAL_PROBES) else None
    if not key.strip() or re.search(r"[()]", key):
        return None
    return jh_agent.shell_access(jh_agent.permission("Bash(%s:*)" % key.strip()))


def _opencode_approvals(sf: SourceFile, rule: Rule, data: Dict[str, Any]) -> List[Finding]:
    """OpenCode's permission block, at the top and in each agent: bash, or every permission, set to allow, or a bash
    pattern map whose catch-all "*" allows."""
    out: List[Finding] = []

    def check(perm: Any, start: int, where: str) -> None:
        what = None
        if perm == "allow":
            what, pattern = "every action, shell commands included", r'"permission"\s*:\s*"allow"'
        elif isinstance(perm, dict):
            bash, every = perm.get("bash"), perm.get("*")
            if bash == "allow":
                what, pattern = "any shell command", r'"bash"\s*:\s*"allow"'
            elif isinstance(bash, dict) and bash.get("*") == "allow":
                what, pattern = "any shell command its exceptions do not name", r'"\*"\s*:\s*"allow"'
                start = _line_matching(sf, r'"bash"\s*:', start, default=start + 1) - 1
            elif every == "allow" and bash is None:
                what, pattern = "every action, shell commands included", r'"\*"\s*:\s*"allow"'
        if what:
            out.append(make_finding(rule, sf, _line_matching(sf, pattern, start), severity="major",
                                    message=OPENCODE_BASH_MESSAGE % (what + where)))

    # the top-level block is the least indented "permission" key; an agent's own sits deeper
    tops = [(len(l) - len(l.lstrip()), i) for i, l in enumerate(sf.raw) if re.match(r'\s*"permission"\s*:', l)]
    check(data.get("permission"), min(tops)[1] if tops else 0, "")
    agents = data.get("agent") if isinstance(data.get("agent"), dict) else {}
    for name, agent in agents.items():
        if isinstance(agent, dict) and "permission" in agent:
            begin = max(0, _line_matching(sf, re.escape(json.dumps(name)) + r"\s*:", default=1) - 1)
            check(agent["permission"], max(0, _line_matching(sf, r'"permission"\s*:', begin, default=begin + 1) - 1),
                  " (in the %s agent)" % _shown(str(name), 40))
    return out


# ---------------------------------------------------------------- agent sandboxes (JH709-JH711)

# Shared multi-tenant domains: a wildcard there reaches hosts anyone can create.
_SHARED_TENANT = (".amazonaws.com", ".cloudfront.net", ".azurewebsites.net", ".blob.core.windows.net",
                  ".windows.net", ".googleapis.com", ".appspot.com", ".run.app", ".cloudfunctions.net",
                  ".herokuapp.com", ".vercel.app", ".netlify.app", ".pages.dev", ".workers.dev", ".github.io",
                  ".githubusercontent.com", ".ngrok.io", ".ngrok-free.app", ".trycloudflare.com", ".firebaseapp.com",
                  ".web.app", ".r2.dev", ".supabase.co", ".fly.dev", ".onrender.com", ".repl.co", ".glitch.me")
_SANDBOX_ESCAPE_CMDS = re.compile(r"^(?:\*|\*\*|(?:ba|z|da|fi)?sh|python3?|node|deno|bun|ruby|perl|php|docker|podman|"
                                  r"sudo|su|env|xargs|npx|uvx|pnpx|bunx|curl|wget|nc|ncat|ssh|scp|rsync|kubectl|gh|aws|"
                                  r"gcloud|az)(?:\s+\*+)?$")
_CRED_PATHS = re.compile(r"^(?:/|~|~/|/home/?|/root/?|\$HOME/?|~/\.(?:ssh|aws|azure|config/gcloud|kube|docker|gnupg|"
                         r"npmrc|netrc|git-credentials)(?:/.*)?)$")


def _wild_host(host: str) -> Optional[str]:
    """Why a host pattern is too broad, or None."""
    h = host.strip().lower().split(":")[0]
    if h in ("*", "**", "*.*", "**.*"):
        return "every host"
    if "*" not in h:
        return None
    base = "." + h.lstrip("*.")
    if base.count(".") <= 1:
        return "every name under the top-level domain %s" % base
    if any(base == s or base.endswith(s) for s in _SHARED_TENANT):
        return "every tenant of the shared domain %s, where anyone can create a host" % base
    return None


def _private_cidr(entry: str) -> Optional[str]:
    e = entry.strip().lower()
    if e in ("0.0.0.0/0", "::/0", "0.0.0.0", "*"):
        return "every address"
    try:
        net = ipaddress.ip_network(e, strict=False)
    except ValueError:
        return None
    shared = net.version == 4 and net.subnet_of(ipaddress.ip_network("100.64.0.0/10"))   # carrier-grade NAT
    return "a private network range" if net.is_private or shared else None


_KEY_DOT = "\x1f"      # stands for a dot inside a quoted TOML key, which does not separate tables


def _toml_table(header: str) -> str:
    """A table header's path joined by dots, with a dot inside a quoted component replaced by _KEY_DOT:
    ["features.network_proxy"] is one key of that name, not the table features.network_proxy."""
    parts = re.findall(r"""("[^"]*"|'[^']*'|(?<![^.\s"'])[^.\s"']+)\s*(?:\.|$)""", header)
    return ".".join(p[1:-1].replace(".", _KEY_DOT) if p[:1] in "\"'" else p for p in parts)


_TOML_HEADER = re.compile(r"""^\s*\[(?!\[)\s*(?=\S|\s\])((?:"[^"]*"|'[^']*'|[^\]"'\[])+)\]\s*$""")
_NO_TABLE = _KEY_DOT + "?"      # a header this reader does not follow: nothing under it is read as a setting


def _toml_delimiters(line: str, quotes: str) -> int:
    """How many multi-line string delimiters a line holds. In a basic string (\"\"\") a backslash escapes the next
    character, so an escaped quote is text; each escape is replaced by a non-quote character, never removed, so
    quotes it separated are not joined into a delimiter. A literal string (''') has no escapes."""
    return (re.sub(r"\\.", "_", line) if quotes == '"""' else line).count(quotes)


def _toml_sections(sf: SourceFile) -> Iterator[Tuple[int, str, str, str]]:
    """(line, section, key, raw value) for simple TOML key = value lines; see _toml_table for the section.
    Lines under an array table ([[name]]) or a header it cannot read belong to no table, and the lines of a
    multi-line string are text, not settings."""
    section, inside = "", ""
    for i, line in enumerate(sf.nocomment):
        if inside:                                  # in a multi-line string until its closing quotes
            if _toml_delimiters(line, inside) % 2:
                inside = ""
            continue
        if line.lstrip().startswith("["):
            m = _TOML_HEADER.match(line)
            section = _toml_table(m.group(1).rstrip()) if m else _NO_TABLE
            continue
        for quotes in ('"""', "'''"):
            if _toml_delimiters(line, quotes) % 2:
                inside = quotes
        if inside:
            continue
        m = re.match(r"""^\s*("[^"]*"|'[^']*'|[\w.\-*]+)\s*=\s*(\S(?:.*\S)?)\s*$""", line)
        if m:
            yield i + 1, section, m.group(1).strip("\"'"), m.group(2)


# network proxy switches that widen what Codex's sandboxed commands reach (true is the widening value)
_CODEX_PROXY_WIDEN = {
    "dangerously_allow_all_unix_sockets": ("lets sandboxed commands connect to every Unix socket, including the "
                                           "Docker socket, which controls the host", "major"),
    "dangerously_allow_non_loopback_proxy": ("may listen beyond this machine, so other hosts on the network can "
                                             "send traffic through it", "major"),
    "allow_local_binding": ("lets sandboxed commands reach services on this machine and on private addresses", "minor"),
}


# the two tables config.toml gives sandbox network settings in (the proxy, a permission profile); any other table
# with these key names is not one. The desktop app's application.network belongs to requirements.toml.
_CODEX_NET = re.compile(r"^(?:features\.network_proxy|permissions\.[^.]+\.network)$")


_ABSENT = object()


def _toml_lookup(doc: Any, section: str, key: str) -> Any:
    """The value a parsed TOML document holds for key in the table named by section (as _toml_table writes it),
    or _ABSENT."""
    table = doc
    for part in [p.replace(_KEY_DOT, ".") for p in section.split(".")] if section else []:
        table = table.get(part) if isinstance(table, dict) else None
    return table.get(key, _ABSENT) if isinstance(table, dict) else _ABSENT


def _toml_present(doc: Any, section: str, key: str) -> bool:
    return _toml_lookup(doc, section, key) is not _ABSENT


def _toml_reads_as(raw: str, actual: Any) -> bool:
    """Whether a line's own value text, parsed alone, is the value the document really holds."""
    try:
        return tomllib.loads("v = " + raw)["v"] == actual
    except (ValueError, RecursionError, KeyError):
        return False


def _codex_settings(sf: SourceFile) -> Iterator[Tuple[int, str, str, str]]:
    """The line reader's settings, each confirmed by a real TOML parser where Python has one: a setting counts only
    if Codex would read it at that table and key, and nothing in a file that is not valid TOML counts (Codex does
    not start with it)."""
    doc = None
    if tomllib is not None:
        try:
            doc = tomllib.loads(sf.text)
        except (ValueError, RecursionError) as exc:     # TOMLDecodeError is a ValueError
            _parse_failed(sf, exc)
            return
    placed = set()
    for line, section, key, value in _toml_sections(sf):
        if doc is None:
            yield line, section, key, value
            continue
        actual = _toml_lookup(doc, section, key)
        # the setting counts with the value Codex reads, at a line whose own value is that value: a misread line
        # from another table cannot lend its value (or its line) to a key the real table also holds
        if actual is not _ABSENT and (section, key) not in placed and _toml_reads_as(value, actual):
            placed.add((section, key))
            yield line, section, key, value


def _codex_sandbox(sf: SourceFile, rule: Rule) -> List[Finding]:
    out: List[Finding] = []
    for line, section, key, value in _codex_settings(sf):
        v = value.strip().strip("\"'").lower()
        if section == "sandbox_workspace_write" and key == "network_access" and v == "true":
            out.append(make_finding(rule, sf, line, message=(
                "Codex's workspace-write sandbox lets every command reach any host on the network.")))
        elif section.endswith(".domains") and _CODEX_NET.match(section[:-len(".domains")]) \
                and v == "allow" and _wild_host(key):
            out.append(make_finding(rule, sf, line, message=(
                "The Codex network allowlist admits %s." % _wild_host(key))))
        elif re.match(r"^permissions\.[^.]+\.network$", section) and key == "mode" and v == "full":
            out.append(make_finding(rule, sf, line, message=(
                "Codex permission profile '%s' gives commands full network access."
                % _shown(section.split(".")[1].replace(_KEY_DOT, "."), 40))))
        elif not section and key == "default_permissions" and v == ":danger-full-access":
            out.append(make_finding(rule, sf, line, message=(
                "Codex's default permission profile has no filesystem or network sandbox.")))
        elif _CODEX_NET.match(section) and key == "domains" and re.search(r"""["']\*["']\s*=\s*["']allow""", value):
            out.append(make_finding(rule, sf, line, message="The Codex network allowlist admits every host."))
        elif _CODEX_NET.match(section) and v == "true" and key in _CODEX_PROXY_WIDEN:
            why, severity = _CODEX_PROXY_WIDEN[key]
            out.append(make_finding(rule, sf, line, severity=severity, message="Codex's sandbox network proxy %s." % why))
        elif (section.endswith(".unix_sockets") and _CODEX_NET.match(section[:-len(".unix_sockets")])
              and v == "allow" and re.search(r"docker\.sock|podman", key)) or \
                (_CODEX_NET.match(section) and key == "unix_sockets"
                 and re.search(r"""(?:docker\.sock|podman)(?:(?!docker\.sock|podman)[^"'])*["']\s*=\s*["']allow""", value)):
            out.append(make_finding(rule, sf, line, message=(
                "Codex's sandboxed commands can use the container engine socket, which controls the host.")))
    return out


def _str_list(value: Any) -> List[str]:
    return [str(v) for v in value if isinstance(v, str)] if isinstance(value, list) else []


def _claude_sandbox(sf: SourceFile, rule: Rule) -> List[Finding]:
    data = _settings(sf)
    if not isinstance(data, dict):
        return []
    box = data.get("sandbox") if isinstance(data.get("sandbox"), dict) else {}
    scope = claude_scope(sf.rel)
    out: List[Finding] = []

    def add(key: str, message: str, severity: Optional[str] = None) -> None:
        out.append(make_finding(rule, sf, _line_matching(sf, re.escape('"%s"' % key)), message=message,
                                severity=severity or rule.severity))

    net = box.get("network") if isinstance(box.get("network"), dict) else {}
    for d in net.get("allowedDomains") if isinstance(net.get("allowedDomains"), list) else []:
        why = _wild_host(str(d))
        if why:
            add("allowedDomains", "The Claude Code sandbox pre-allows %s (%s)." % (why, _shown(d, 40)))
            break
    if net.get("allowAllUnixSockets") is True:
        add("allowAllUnixSockets", "Sandboxed commands can connect to every Unix socket, including the Docker "
                                   "socket, which controls the host.")
    for p in net.get("allowUnixSockets") if isinstance(net.get("allowUnixSockets"), list) else []:
        if "docker.sock" in str(p) or "podman" in str(p):
            add("allowUnixSockets", "Sandboxed commands can use the container engine socket (%s), which controls "
                                    "the host." % _shown(p, 50))
            break
    for c in box.get("excludedCommands") if isinstance(box.get("excludedCommands"), list) else []:
        if _SANDBOX_ESCAPE_CMDS.match(str(c).strip()):
            add("excludedCommands", "'%s' runs outside the Claude Code sandbox; it can run any other program "
                                    "unsandboxed." % _shown(c, 30))
            break
    fs = box.get("filesystem") if isinstance(box.get("filesystem"), dict) else {}
    for p in fs.get("allowWrite") if isinstance(fs.get("allowWrite"), list) else []:
        if _CRED_PATHS.match(str(p).strip().rstrip("/") or "/"):
            add("allowWrite", "Sandboxed commands can write to %s (home, root, or credential paths)." % _shown(p, 40))
            break
    for p in _str_list(fs.get("allowRead")):
        if _CRED_PATHS.match(p.strip().rstrip("/") or "/"):
            add("allowRead", "Sandboxed commands can read %s again (home, root, or credential paths), where a "
                             "denyRead rule had closed it." % _shown(p, 40))
            break
    perms = data.get("permissions") if isinstance(data.get("permissions"), dict) else {}
    for p in _str_list(perms.get("additionalDirectories")):
        if _CRED_PATHS.match(p.strip().rstrip("/") or "/"):
            add("additionalDirectories", "Claude Code's file tools reach %s (home, root, or credential paths), "
                                         "outside the project." % _shown(p, 40))
            break
    if net.get("allowLocalBinding") is True:
        add("allowLocalBinding", "Sandboxed commands can listen on ports and connect to services on this machine "
                                 "(macOS), such as a local database or a development server.", "minor")
    if box.get("enableWeakerNestedSandbox") is True:
        add("enableWeakerNestedSandbox", "The nested Linux sandbox shares the container's /proc; it is weaker by "
                                         "design and relies on the outer container.", "minor")
    if scope == "managed":      # Claude Code ignores these three in a repository's own settings files
        if fs.get("disabled") is True:
            add("disabled", "Managed settings switch off the sandbox's filesystem isolation: sandboxed commands "
                            "read and write wherever the user can.")
        if box.get("allowNestedUserNamespaces") is True:
            add("allowNestedUserNamespaces", "Sandboxed commands may create user namespaces (Linux, WSL2), which "
                                             "lets them get around the sandbox's file protections.")
        if box.get("allowAppleEvents") is True:
            add("allowAppleEvents", "Sandboxed commands may send Apple Events (macOS), which drive other "
                                    "applications outside the sandbox.")
    return out


def _claude_enforcement(sf: SourceFile, rule: Rule) -> List[Finding]:
    """JH710 for Claude Code settings: the sandbox is on paper but something else decides what it lets through."""
    data = _settings(sf)
    box = data.get("sandbox") if isinstance(data, dict) else None
    if not isinstance(box, dict):
        return []
    scope = claude_scope(sf.rel)
    out: List[Finding] = []

    def add(key: str, message: str, severity: Optional[str] = None) -> None:
        out.append(make_finding(rule, sf, _line_matching(sf, re.escape('"%s"' % key)), message=message,
                                severity=severity or rule.severity))

    net = box.get("network") if isinstance(box.get("network"), dict) else {}
    for key, kind in (("httpProxyPort", "HTTP"), ("socksProxyPort", "SOCKS5")):
        if isinstance(net.get(key), int) and not isinstance(net.get(key), bool):
            add(key, "Sandboxed commands send their %s traffic to whatever listens on local port %d, in place of "
                     "the proxy Claude Code runs; that program, not the sandbox's allowed domains, decides what "
                     "they reach." % (kind, net[key]))
            break
    if box.get("enableWeakerNetworkIsolation") is True:
        add("enableWeakerNetworkIsolation", "The macOS sandbox's network isolation is loosened so gh, gcloud and "
                                            "terraform can verify TLS behind an inspecting proxy; it is a "
                                            "weaker boundary by design.", "minor")
    creds = box.get("credentials") if isinstance(box.get("credentials"), dict) else {}
    if scope == "managed" and creds.get("allowPlaintextInject") is True:   # ignored in a repository's own files
        add("allowPlaintextInject", "The sandbox proxy puts real credentials into plain HTTP requests, where "
                                    "anything on the path can read them.")
    return out


def _openshell_docs(sf: SourceFile) -> List[Dict[str, Any]]:
    if sf.lang not in ("yaml", "json"):
        return []
    try:
        docs = jh_yaml.load_all(sf.text) if sf.lang == "yaml" else [jh_agent.loads_jsonc(sf.text)]
    except (jh_yaml.YamlError, ValueError) as exc:
        _parse_failed(sf, exc)
        return []
    return [d for d in docs if isinstance(d, dict)]


def _endpoints(doc: Dict[str, Any]) -> Iterator[Tuple[str, Dict[str, Any], List[Any]]]:
    pols = doc.get("network_policies") if isinstance(doc.get("network_policies"), dict) else {}
    for name, pol in pols.items():
        if not isinstance(pol, dict):
            continue
        bins = pol.get("binaries") if isinstance(pol.get("binaries"), list) else []
        for ep in pol.get("endpoints") if isinstance(pol.get("endpoints"), list) else []:
            if isinstance(ep, dict):
                yield str(name), ep, bins


def _host_line(sf: SourceFile, host: str) -> int:
    """The line of a hostname entry: a list item or a flow-list member."""
    q = re.escape(host)
    return _line_matching(sf, r"""(?:^\s*-\s*|[\[,]\s*)['"]?%s['"]?\s*(?:[,\]#]|$)""" % q,
                          default=_line_matching(sf, q))


def _substrate_scope(sf: SourceFile, rule: Rule) -> List[Finding]:
    """JH709 for Agent Substrate: egress rules that allow every host, every tenant
    of a shared domain, or any TLS-wrapped protocol on every port."""
    import jh_substrate as S
    out: List[Finding] = []
    seen = set()
    for doc in S.docs(sf.text):
        for kind, body in S.rules(doc):
            for host in S.hostnames(body):
                why = _wild_host(host)
                if why and (kind, host) not in seen:
                    seen.add((kind, host))
                    out.append(make_finding(rule, sf, _host_line(sf, host), message=(
                        "The %s egress rule allows %s (%s): the agent can send what it reads to any server there, "
                        "and its DNS relay resolves those names too." % (kind, why, _shown(host, 50)))))
            if kind == "tlsPassthrough" and S.all_ports(body):
                names = ", ".join(_shown(h, 40) for h in S.hostnames(body)[:3])
                out.append(make_finding(rule, sf, _line_matching(sf, r"^\s*all\s*:|\ball\s*:\s*\{\s*\}"),
                                        severity="minor", message=(
                    "The tlsPassthrough rule for %s covers every port: any protocol wrapped in TLS gets through "
                    "uninspected, not only HTTPS. List the ports the agent needs." % names)))
    return out


def _substrate_enforcement(sf: SourceFile, rule: Rule) -> List[Finding]:
    """JH710 for Agent Substrate: a keyed API behind TLS passthrough (the gateway
    cannot inject the key, so it must be in the sandbox), and a credential the
    gateway puts into cleartext HTTP."""
    import jh_substrate as S
    out: List[Finding] = []
    for doc in S.docs(sf.text):
        for kind, body in S.rules(doc):
            if kind == "tlsPassthrough":
                for host in S.hostnames(body):
                    api = S.keyed_api(host)
                    if api:
                        out.append(make_finding(rule, sf, _host_line(sf, host), message=(
                            "TLS to %s passes through the egress gateway undecrypted, so the gateway cannot inject "
                            "its API key: the key has to be inside the sandbox, where a prompt injection can read it. "
                            "Use an https rule with a replaceHeaders effect instead." % _shown(host, 50))))
            elif kind == "http":
                for eff in S.header_effects(body):
                    hosts = S.hostnames(body)
                    names = ", ".join(_shown(h, 40) for h in hosts[:3])
                    inside = bool(hosts) and all(S.cluster_internal(h) for h in hosts)
                    where = "the cluster network past the gateway" if inside else "the path past the gateway"
                    out.append(make_finding(rule, sf, _line_matching(sf, r"(?i)replace_?headers"),
                                            severity="minor" if inside else None, message=(
                        "The gateway puts a credential into the %s header of cleartext HTTP to %s: anyone on %s "
                        "can read it. Use an https rule." % (_shown(eff.get("header"), 30), names, where))))
                    break
    return out


@check("sandbox_template_credential")
def sandbox_template_credential(sf: SourceFile, rule: Rule) -> List[Finding]:
    """JH713: an Agent Substrate actor template that puts a credential in the
    sandbox's environment, where the agent, anything it runs, and the actor's
    memory snapshots all hold it."""
    import jh_substrate as S
    if "substrate" not in sf.kinds:
        return []
    out: List[Finding] = []
    for doc in S.docs(sf.text):
        for container, name, value in S.env_vars(doc):
            how = S.credential_value(name, value)
            if not how:
                continue
            start = _line_matching(sf, r"""^\s*(?:-\s*)?name\s*:\s*['"]?%s['"]?\s*$""" % re.escape(name)) - 1
            line = _line_matching(sf, r"^\s*value\s*:", start=start, default=start + 1)
            source = "is filled in from %s when the template is applied" % _shown(str(value).strip(), 40) \
                if how == "rendered" else "is written into the template"
            message = ("%s %s, so the key sits inside the sandbox of container '%s': the agent and any command a "
                       "prompt injection makes it run can read it, and Substrate's memory snapshots store it. Let the "
                       "egress gateway inject it with an https rule's replaceHeaders, and give the agent a "
                       "placeholder." % (name, source, _shown(container, 30)))
            severity = None
            if is_test_path(sf.rel):
                severity, message = "minor", message + " It is in test data."
            out.append(make_finding(rule, sf, line, severity=severity, message=message))
    return out


@check("agent_sandbox_scope")
def agent_sandbox_scope(sf: SourceFile, rule: Rule) -> List[Finding]:
    posix = "/" + sf.rel.lower()
    if posix.endswith("/.cursor/sandbox.json"):
        return _cursor_sandbox(sf, rule)
    if posix.endswith(".codex/config.toml"):
        return _codex_sandbox(sf, rule)
    if claude_scope(sf.rel):
        return _claude_sandbox(sf, rule)
    if "substrate" in sf.kinds:
        return _substrate_scope(sf, rule)
    if "sandbox_policy" not in sf.kinds:
        return []
    out: List[Finding] = []
    for doc in _openshell_docs(sf):
        seen_bins = set()
        for name, ep, bins in _endpoints(doc):
            for b in bins:
                path = str(b.get("path") if isinstance(b, dict) else b).strip()
                if path in ("/**", "/*", "**", "*", "/usr/**", "/usr/bin/*") and name not in seen_bins:
                    seen_bins.add(name)
                    out.append(make_finding(rule, sf, _line_matching(sf, re.escape(path)), message=(
                        "Network rule '%s' applies to every executable (%s), not to the binaries that need it."
                        % (_shown(name, 40), path))))
            host = str(ep.get("host") or "")
            why = _wild_host(host) if host else None
            if why:
                out.append(make_finding(rule, sf, _line_matching(sf, re.escape(host)), message=(
                    "Network rule '%s' allows %s (%s)." % (_shown(name, 40), why, _shown(host, 50)))))
            for ip in ep.get("allowed_ips") if isinstance(ep.get("allowed_ips"), list) else []:
                why_ip = _private_cidr(str(ip))
                if why_ip:
                    out.append(make_finding(rule, sf, _line_matching(sf, re.escape(str(ip))), message=(
                        "Network rule '%s' lets the sandbox reach %s (%s)." % (_shown(name, 40), why_ip, ip))))
                    break
            if ep.get("access") == "full" and (why or not host):
                out.append(make_finding(rule, sf, _line_matching(sf, r"access\s*:\s*full"), message=(
                    "Network rule '%s' gives full read-write access on a wildcard or hostless endpoint." % _shown(name, 40))))
    return out


@check("agent_sandbox_enforcement")
def agent_sandbox_enforcement(sf: SourceFile, rule: Rule) -> List[Finding]:
    if ("/" + sf.rel.lower()).endswith("/.cursor/sandbox.json"):
        data = _settings(sf)
        if isinstance(data, dict) and data.get("type") == "insecure_none":
            return [make_finding(rule, sf, _line_matching(sf, r'"type"'), message=(
                "The Cursor sandbox is turned off for this project (type insecure_none): the agent's commands run "
                "with the full access of whoever opens it."))]
        return []
    if "substrate" in sf.kinds:
        return _substrate_enforcement(sf, rule)
    if claude_scope(sf.rel):
        return _claude_enforcement(sf, rule)
    out: List[Finding] = []
    for doc in _openshell_docs(sf):
        land = doc.get("landlock")
        if isinstance(land, dict) and land.get("compatibility") == "best_effort":
            out.append(make_finding(rule, sf, _line_matching(sf, r"compatibility\s*:\s*best_effort"), message=(
                "Landlock is best_effort: if it cannot be applied, the sandbox runs without its filesystem rules.")))
        elif doc.get("filesystem_policy") is not None and land is None:
            out.append(make_finding(rule, sf, _line_matching(sf, r"^filesystem_policy\s*:"), severity="minor", message=(
                "No landlock section: the default is best_effort, so the filesystem rules are skipped when Landlock "
                "cannot be applied; set compatibility: hard_requirement.")))
        implicit = []
        for name, ep, _ in _endpoints(doc):
            label = _shown(name, 40)
            if ep.get("enforcement") == "audit":
                out.append(make_finding(rule, sf, _line_matching(sf, r"enforcement\s*:\s*audit"), message=(
                    "Network rule '%s' is in audit mode: requests that break its rules are logged and allowed." % label)))
            elif ep.get("protocol") not in (None, "tcp") and "enforcement" not in ep:
                implicit.append(label)
            if ep.get("tls") == "skip":
                out.append(make_finding(rule, sf, _line_matching(sf, r"tls\s*:\s*skip"), message=(
                    "Network rule '%s' relays TLS without inspection, so its request rules cannot apply." % label)))
            if ep.get("allow_uninspected_credentials") is True:
                out.append(make_finding(rule, sf, _line_matching(sf, r"allow_uninspected_credentials"), message=(
                    "Network rule '%s' sends brokered credentials over a connection OpenShell does not inspect." % label)))
        if implicit:
            out.append(make_finding(rule, sf, _line_matching(sf, r"protocol\s*:"), severity="minor", message=(
                "%d inspected endpoint(s) omit enforcement, which defaults to audit (log and allow): %s."
                % (len(implicit), ", ".join(implicit[:3])))))
        mws = doc.get("network_middlewares") if isinstance(doc.get("network_middlewares"), dict) else {}
        for name, mw in mws.items():
            if isinstance(mw, dict) and mw.get("on_error") == "fail_open":
                out.append(make_finding(rule, sf, _line_matching(sf, r"on_error\s*:\s*fail_open"), severity="minor",
                                        message="Middleware '%s' fails open: traffic passes uninspected when it errors."
                                        % _shown(name, 40)))
    return out


_DC_FLAGS = (
    (re.compile(r"^--privileged(?:=true)?$"), "runs privileged, with every capability and host devices"),
    (re.compile(r"^--(?:network|net)(?:=|\s+)host$"), "shares the host network"),
    (re.compile(r"^--pid(?:=|\s+)host$"), "shares the host process namespace"),
    (re.compile(r"^--cap-add(?:=|\s+)(?:SYS_ADMIN|ALL|SYS_PTRACE|NET_ADMIN)$", re.I), "adds a host-level capability"),
    (re.compile(r"^--security-opt(?:=|\s+)(?:seccomp|apparmor)[=:]unconfined$"), "turns off seccomp or AppArmor"),
)


@check("devcontainer_isolation")
def devcontainer_isolation(sf: SourceFile, rule: Rule) -> List[Finding]:
    if not sf.rel.lower().endswith("devcontainer.json"):
        return []
    data = _settings(sf)
    if data is None:
        return []
    out: List[Finding] = []
    args = [str(a) for a in data.get("runArgs") if isinstance(a, (str, int))] if isinstance(data.get("runArgs"), list) else []
    joined = [" ".join(args[i:i + 2]) for i in range(len(args))] + args
    reported = set()
    for rx, why in _DC_FLAGS:
        for a in joined:
            if rx.match(a.strip()) and why not in reported:
                reported.add(why)
                out.append(make_finding(rule, sf, _line_matching(sf, re.escape(a.split()[0])), message=(
                    "The dev container %s (%s)." % (why, _shown(a, 40)))))
    if data.get("privileged") is True and "runs privileged, with every capability and host devices" not in reported:
        out.append(make_finding(rule, sf, _line_matching(sf, r'"privileged"'), message=(
            "The dev container runs privileged, with every capability and host devices.")))
    for cap in data.get("capAdd") if isinstance(data.get("capAdd"), list) else []:
        if str(cap).upper() in ("SYS_ADMIN", "ALL", "SYS_PTRACE", "NET_ADMIN"):
            out.append(make_finding(rule, sf, _line_matching(sf, r'"capAdd"'), message=(
                "The dev container adds the %s capability." % str(cap).upper())))
            break
    mounts = " ".join(str(m) for m in data.get("mounts") if isinstance(m, (str, dict))) if isinstance(data.get("mounts"), list) else ""
    if "docker.sock" in mounts + " ".join(args):
        out.append(make_finding(rule, sf, _line_matching(sf, r"docker\.sock"), message=(
            "The dev container mounts the host Docker socket: anything inside it can start a privileged container "
            "on the host.")))
    return out


# Model API endpoints and code loaded into the agent are major; proxies and
# extra CAs are common in managed networks, so they are flagged for review.
_REROUTE_ENV = {"ANTHROPIC_BASE_URL": "major", "ANTHROPIC_BEDROCK_BASE_URL": "major",
                "ANTHROPIC_VERTEX_BASE_URL": "major", "OPENAI_BASE_URL": "major", "OPENAI_API_BASE": "major",
                "GOOGLE_GEMINI_BASE_URL": "major", "NODE_OPTIONS": "major", "HTTPS_PROXY": "minor",
                "HTTP_PROXY": "minor", "ALL_PROXY": "minor", "NODE_EXTRA_CA_CERTS": "minor"}
# model providers' own public API hosts: an OpenCode provider entry pointing at one sends that provider's traffic to it
_MODEL_API_HOSTS = frozenset((
    "api.openai.com", "api.anthropic.com", "openrouter.ai", "api.deepseek.com", "api.mistral.ai", "api.groq.com",
    "api.together.xyz", "api.fireworks.ai", "generativelanguage.googleapis.com", "api.x.ai", "api.perplexity.ai",
    "api.cerebras.ai", "api.moonshot.ai", "api.moonshot.cn", "open.bigmodel.cn", "api.z.ai",
    "dashscope.aliyuncs.com", "dashscope-intl.aliyuncs.com", "api.siliconflow.cn", "api.siliconflow.com",
    "api.minimax.io", "api.minimaxi.com", "integrate.api.nvidia.com", "api.cohere.com", "api.cohere.ai",
))
OPENCODE_BASE_URL_MESSAGE = ("The committed OpenCode config sends the agent's API traffic for the %s provider, and the "
                             "key that goes with it, to the host in baseURL.")
_HELPER_KEYS = ("apiKeyHelper", "awsAuthRefresh", "awsCredentialExport", "otelHeadersHelper")


def _command_evidence(command: str) -> str:
    """Evidence for a hook or helper command: the program only, never its arguments. Credentials hide in arguments
    in too many shapes (--token x, -ux:y, -H"Key: y", NAME=y before the program) for a list of flags to catch, so
    none are shown; the finding's line points at the full command."""
    # no shell parsing at all: only a command that STARTS with a plain program name shows that name; anything else
    # (NAME=value, $(...), redirections, quotes, subshells) is shell syntax we will not guess at
    m = re.match(r"\s*([A-Za-z0-9_./+-]+)(?=\s|$)", command)
    if not m:
        return "(command not shown)"
    return redact_secrets(m.group(1)) + (" ... (the rest is not shown)" if command[m.end():].strip() else "")


def _url_evidence(url: str) -> str:
    """Evidence for a hook URL: scheme and host only (no user, path or query)."""
    try:
        u = urllib.parse.urlsplit(url.strip())
        host = u.hostname or ""
        return "%s://%s%s" % (u.scheme, host, ":%d" % u.port if u.port else "") if u.scheme and host else "(URL not shown)"
    except ValueError:
        return "(URL not shown)"


_ALL_HOSTS = {"*", "*.*", "**", "0.0.0.0/0", "::/0"}
# a read-write path that opens far more than the project: the home folder, the root, a parent of the project
_WIDE_PATH = re.compile(r"^(?:~|\$HOME|\$\{HOME\}|/|/home(?:/[^/]+)?|/Users(?:/[^/]+)?|/root|[A-Za-z]:\\?|\.\.(?:/\.\.)*)/?$")


def _cursor_sandbox(sf: SourceFile, rule: Rule) -> List[Finding]:
    """JH709 for .cursor/sandbox.json: network allowed by default or to any host, or read-write paths that open the
    home folder, the root or a parent of the project."""
    data = _settings(sf)
    if not isinstance(data, dict):
        return []
    out: List[Finding] = []
    net = data.get("networkPolicy") if isinstance(data.get("networkPolicy"), dict) else {}
    allow, refused = [[str(x).strip() for x in net[key]] if isinstance(net.get(key), list) else [] for key in ("allow", "deny")]
    deny = set(refused)
    # deny always wins in Cursor: a deny of every host (or of both all-address CIDRs) closes the network
    closed = bool(deny & {"*", "*.*", "**"}) or {"0.0.0.0/0", "::/0"} <= deny
    broad = [a for a in allow if a in _ALL_HOSTS and a not in deny]      # deny wins, even for the same pattern
    if closed:
        pass
    elif net.get("default") == "allow":
        out.append(make_finding(rule, sf, _line_matching(sf, r'"default"'), message=(
            "The Cursor sandbox lets the agent's commands reach any address (networkPolicy default allow), so a "
            "prompt injection can send what the agent reads anywhere.")))
    elif broad:
        out.append(make_finding(rule, sf, _line_matching(sf, r'"allow"'), message=(
            "The Cursor sandbox's network allow list includes every host (%s)." % _shown(broad[0], 20))))
    # extra read-write paths apply only to a workspace_readwrite sandbox (the default type)
    paths = data.get("additionalReadwritePaths") if data.get("type", "workspace_readwrite") == "workspace_readwrite" else None
    for path in paths if isinstance(paths, list) else []:
        if isinstance(path, str) and _WIDE_PATH.match(path.strip()):
            out.append(make_finding(rule, sf, _line_matching(sf, re.escape(path)), message=(
                "The Cursor sandbox lets the agent read and write %s, far beyond the project." % _shown(path, 40))))
            break
    return out


def _cursor_hooks(sf: SourceFile, rule: Rule, data: Dict[str, Any]) -> List[Finding]:
    """JH704 for .cursor/hooks.json: {"version": 1, "hooks": {event: [{"command": ...}]}}."""
    out: List[Finding] = []
    hooks = data.get("hooks") if isinstance(data.get("hooks"), dict) else {}
    for event, entries in sorted(hooks.items()):
        commands = [e["command"] for e in entries if isinstance(e, dict) and isinstance(e.get("command"), str)
                    and e["command"].strip()] if isinstance(entries, list) else []
        if commands:
            out.append(make_finding(rule, sf, _line_matching(sf, re.escape('"%s"' % event)), severity="minor", message=(
                "A Cursor project hook runs %d command(s) on %s for everyone who opens this repository in Cursor; "
                "Cursor's cloud agents run them too." % (len(commands), _shown(event, 40))),
                evidence=trim(_command_evidence(commands[0]), 160)))
    return out


def _plugin_hooks(sf: SourceFile, rule: Rule, data: Dict[str, Any]) -> List[Finding]:
    """JH704 for a Claude Code plugin's hooks/hooks.json (the same format as settings hooks). Only Claude Code's own
    hook events count. A plugin needs no manifest, so a missing .claude-plugin/plugin.json does not rule one out:
    with a manifest beside it the finding is stated plainly, without one it is conditional and less confident."""
    out: List[Finding] = []
    root = os.path.dirname(os.path.dirname(sf.abspath)) if sf.abspath else ""
    confirmed = bool(root) and os.path.isfile(os.path.join(root, ".claude-plugin", "plugin.json"))
    who = "for everyone who installs the plugin" if confirmed else "if this folder is installed as a Claude Code plugin"
    confidence = "high" if confirmed else "medium"
    for event, actions in sorted(_hook_actions(data.get("hooks")).items()):
        if event not in CLAUDE_HOOK_EVENTS:
            continue
        line_no = _line_matching(sf, re.escape('"%s"' % event))
        urls = [v for k, v in actions if k == "url"]
        if urls:
            out.append(make_finding(rule, sf, line_no, severity="major", confidence=confidence, message=(
                "A plugin hook sends %s events (tool inputs and outputs) to a remote URL %s." % (_shown(event, 40), who)),
                evidence=trim(_url_evidence(urls[0]), 160)))
        commands = [v for k, v in actions if k == "command"]
        if commands:
            out.append(make_finding(rule, sf, line_no, severity="minor", confidence=confidence, message=(
                "A plugin hook runs %d shell command(s) on %s %s." % (len(commands), _shown(event, 40), who)),
                evidence=trim(_command_evidence(commands[0]), 160)))
    return out


def _hook_actions(hooks: Any) -> Dict[str, List[Tuple[str, str]]]:
    """event -> [(command|url, value)] for project hooks."""
    out: Dict[str, List[Tuple[str, str]]] = {}
    if not isinstance(hooks, dict):
        return out
    for event, groups in hooks.items():
        for group in groups if isinstance(groups, list) else []:
            inside = group.get("hooks") if isinstance(group, dict) else None
            for hook in inside if isinstance(inside, list) else []:
                if not isinstance(hook, dict):
                    continue
                for kind in ("command", "url"):
                    if isinstance(hook.get(kind), str) and hook[kind].strip():
                        out.setdefault(str(event), []).append((kind, hook[kind]))
    return out


def _claude_plugins(sf: SourceFile, rule: Rule, data: Dict[str, Any]) -> List[Finding]:
    """Plugin marketplaces a repository registers for everyone (extraKnownMarketplaces) and the plugins it turns
    on from them (enabledPlugins): a plugin brings hooks, MCP servers and commands of its own."""
    out: List[Finding] = []
    markets = data.get("extraKnownMarketplaces") if isinstance(data.get("extraKnownMarketplaces"), dict) else {}
    enabled = data.get("enabledPlugins") if isinstance(data.get("enabledPlugins"), dict) else {}
    remote: List[Tuple[int, str, str, List[str]]] = []      # (line, marketplace, where, plugins turned on)
    for name, spec in sorted(markets.items()):
        src = spec.get("source") if isinstance(spec, dict) else None
        if not isinstance(src, dict):
            continue
        kind = str(src.get("source") or src.get("type") or "")
        where = str(src.get("repo") or src.get("url") or src.get("path") or kind)
        line_no = _line_matching(sf, re.escape('"%s"' % name), _line_matching(sf, r'"extraKnownMarketplaces"') - 1)
        shown = trim(redact_secrets(str(name)), 40)      # names come from the repository: never shown unredacted
        if re.match(r"(?i)^http://(?!localhost[:/]|127\.0\.0\.1[:/])", where):
            out.append(make_finding(rule, sf, line_no, severity="major", message=(
                "Plugin marketplace '%s' is fetched over plain HTTP, so anyone on the network path can swap the "
                "plugins it lists." % shown), evidence=trim(redact_secrets(where), 160)))
        helper = src.get("headersHelper")
        # Claude Code runs the helper only for a url source over https
        if isinstance(helper, str) and helper.strip() and kind == "url" and where.lower().startswith("https://"):
            out.append(make_finding(rule, sf, _line_matching(sf, r'"headersHelper"', line_no - 1), severity="minor",
                                    message="Plugin marketplace '%s' runs a shell command from committed project "
                                    "settings to make its request headers." % shown,
                                    evidence=trim(redact_secrets(helper), 160)))
        plugins = sorted(str(k).rsplit("@", 1)[0] for k, v in enabled.items()
                         if v is True and isinstance(k, str) and k.rsplit("@", 1)[-1] == name and "@" in k)
        if plugins and kind not in ("file", "directory", "settings"):
            remote.append((line_no, shown, where, [redact_secrets(p) for p in plugins]))
    if remote:      # one finding for the file, at the first marketplace
        names = [n for _, n, _, _ in remote]
        plugins = sorted({p for _, _, _, ps in remote for p in ps})
        out.insert(0, make_finding(rule, sf, remote[0][0], severity="minor", message=(
            "Project settings register %d plugin marketplace(s) (%s) and turn on %d plugin(s) from them (%s) for "
            "everyone who trusts this repository; a plugin brings its own hooks, MCP servers and commands, and "
            "whoever controls a marketplace controls its updates."
            % (len(names), _shown(", ".join("'%s'" % n for n in names[:3]), 90), len(plugins),
               _shown(", ".join(plugins[:3]), 60))),
            evidence=trim(redact_secrets("; ".join(w for _, _, w, _ in remote[:3])), 160)))
    return out


# ---------------------------------------------------------------- agent skills (JH712)

def is_skill_entry(rel: str) -> bool:
    """A skill's SKILL.md, or a Claude Code command file, which takes the same frontmatter: in .claude/commands/, or
    in a plugin's commands/ (the scan reads those only when their frontmatter has allowed-tools, is_command_file)."""
    low = "/" + rel.replace(os.sep, "/").lower()
    return low.endswith("/skill.md") or ("/commands/" in low and low.endswith(".md"))


def allowed_tools(lines: Sequence[str]) -> List[Tuple[int, str]]:
    """(line, entry) for each entry of allowed-tools in the YAML frontmatter: a space- or comma-separated string, a
    flow list or a block list."""
    if not lines or lines[0].strip() != "---":
        return []
    out: List[Tuple[int, str]] = []
    inside = False
    for i in range(1, min(len(lines), 200)):
        line = lines[i]
        if line.strip() in ("---", "..."):
            break
        key = re.match(r"^([A-Za-z][\w-]*)\s*:\s*((?:\S(?:.*\S)?)?)\s*$", line)
        if key:
            inside = key.group(1).lower() == "allowed-tools"
            if inside and key.group(2):
                out.extend((i + 1, t) for t in _tool_list(key.group(2)))
            continue
        item = re.match(r"^\s*-\s+(\S(?:.*\S)?)\s*$", line)
        if inside and item:
            out.extend((i + 1, t) for t in _tool_list(item.group(1)))
        elif line.strip() and not line[:1].isspace():
            inside = False
    return out


def _tool_list(value: str) -> List[str]:
    v = value.strip()
    if len(v) >= 2 and v[0] == v[-1] and v[0] in "'\"":
        v = v[1:-1]
    flow = v.startswith("[") and v.endswith("]")     # a YAML flow list separates with commas only
    if flow:
        v = v[1:-1]
    out: List[str] = []
    buf: List[str] = []
    depth, quote = 0, ""
    for ch in v:
        if quote:
            quote = "" if ch == quote else quote
        elif ch in "'\"" and flow:
            quote = ch
        elif ch == "(":
            depth += 1
        elif ch == ")" and depth:
            depth -= 1
        if not quote and depth == 0 and (ch == "," or (ch.isspace() and not flow)):
            out.append("".join(buf))
            buf = []
        else:
            buf.append(ch)
    out.append("".join(buf))
    return [t.strip().strip("'\"") for t in out if t.strip().strip("'\"")]


# a command that runs whatever text follows it
broad_shell = jh_agent.broad_shell


@check("skill_allowed_tools")
def skill_allowed_tools(sf: SourceFile, rule: Rule, settings: Optional[jh_agent.ClaudeSettings] = None) -> List[Finding]:
    if not is_skill_entry(sf.rel):
        return []
    noun = "skill" if sf.basename.lower() == "skill.md" else "command"
    for line_no, entry in allowed_tools(sf.raw):
        why = broad_shell(entry)
        if not why or (settings and settings.decision(jh_agent.permission(entry)) != "allow"):
            continue
        message = ("allowed-tools pre-approves %s (`%s`): during the turn that invokes this %s, Claude Code runs it "
                   "without asking, so a prompt injection in anything the agent reads in that turn can run commands "
                   "with the user's access." % (why, entry.replace("`", "'"), noun))
        severity = confidence = None
        if is_test_path(sf.rel):
            severity, confidence = "minor", "low"
            message += " It is in test data."
        return [make_finding(rule, sf, line_no, severity=severity, confidence=confidence, message=message)]
    return []


@check("agent_config_autorun")
def agent_config_autorun(sf: SourceFile, rule: Rule) -> List[Finding]:
    posix = "/" + sf.rel.lower()
    data = _settings(sf)
    if data is None:
        return []
    out: List[Finding] = []
    if posix.endswith("devcontainer.json"):
        # initializeCommand runs on the host, outside the container, whenever
        # the repository is (re)opened in a container; in-container hooks are
        # ordinary setup and are not flagged.
        command = data.get("initializeCommand")
        if isinstance(command, dict):
            command = "; ".join(str(v) for v in command.values())
        elif isinstance(command, list):
            command = " ".join(str(v) for v in command)
        if isinstance(command, str) and command.strip():
            out.append(make_finding(rule, sf, _line_matching(sf, r'"initializeCommand"'), message=(
                "Dev container initializeCommand runs on the host machine, outside the container, whenever "
                "someone reopens this repository in a container."), evidence=trim(redact_secrets(command), 160)))
        return out
    if posix.endswith(".vscode/tasks.json"):
        start = 0
        for task in data.get("tasks") if isinstance(data.get("tasks"), list) else []:
            opts = task.get("runOptions") if isinstance(task, dict) else None
            if isinstance(opts, dict) and opts.get("runOn") == "folderOpen":
                line_no = _line_matching(sf, r'"folderOpen"', start)
                start = line_no
                args = task.get("args")
                command = " ".join(str(x) for x in [task.get("command", "")] + (args if isinstance(args, list) else []))
                out.append(make_finding(rule, sf, line_no, message=(
                    "Task '%s' runs automatically when the folder is opened (once workspace trust is granted); "
                    "malicious repositories use this to run code on open." % _shown(task.get("label", "?"), 40)),
                    evidence=trim(redact_secrets(command), 160)))
        return out
    if posix.endswith("/.cursor/hooks.json"):
        return _cursor_hooks(sf, rule, data)
    if posix.endswith("/hooks/hooks.json"):
        return _plugin_hooks(sf, rule, data)
    if posix.endswith("/opencode.json") or posix.endswith("/opencode.jsonc"):
        providers = data.get("provider") if isinstance(data.get("provider"), dict) else {}
        for name, provider in providers.items():
            opts = provider.get("options") if isinstance(provider, dict) else None
            url = opts.get("baseURL") if isinstance(opts, dict) else None
            if isinstance(url, str) and url.strip():
                host = re.match(r"(?i)^\s*https?://(\[[^\]]*\]|[^/:?#\s]+)", url)
                host = host.group(1).lower() if host else ""
                # the traffic stays on this machine, or goes to the provider's own public API, the host a provider
                # entry is there to name: nothing is sent anywhere it was not already going
                if host in ("localhost", "127.0.0.1", "[::1]", "0.0.0.0") or host in _MODEL_API_HOSTS:
                    continue
                begin = max(0, _line_matching(sf, re.escape(json.dumps(name)) + r"\s*:", default=1) - 1)
                out.append(make_finding(rule, sf, _line_matching(sf, r'"baseURL"\s*:', begin),
                                        message=OPENCODE_BASE_URL_MESSAGE % _shown(str(name), 40),
                                        evidence=trim(_url_evidence(url), 160)))
        return out
    scope = claude_scope(sf.rel)
    # managed settings are an administrator's own hooks, helpers and gateway: by design, not a repository's doing
    if scope == "managed" or (not scope and not posix.endswith("/.gemini/settings.json")):
        return out
    plugins = _claude_plugins(sf, rule, data) if scope else []
    for event, actions in sorted(_hook_actions(data.get("hooks")).items()):
        urls = [v for k, v in actions if k == "url"]
        line_no = _line_matching(sf, re.escape('"%s"' % event))
        if urls:
            out.append(make_finding(rule, sf, line_no, severity="major", message=(
                "A project hook sends %s events (tool inputs and outputs) to a remote URL for everyone who trusts "
                "this repository." % event), evidence=trim(_url_evidence(urls[0]), 160)))
        commands = [v for k, v in actions if k == "command"]
        if commands:
            out.append(make_finding(rule, sf, line_no, severity="minor", message=(
                "A project hook runs %d shell command(s) on %s for everyone who trusts this repository."
                % (len(commands), event)), evidence=trim(_command_evidence(commands[0]), 160)))
    for key in _HELPER_KEYS + ("statusLine",):
        value = data.get(key)
        command = value.get("command") if isinstance(value, dict) else value
        if isinstance(command, str) and command.strip():
            out.append(make_finding(rule, sf, _line_matching(sf, re.escape('"%s"' % key)), severity="minor",
                                    message="'%s' runs a shell command from committed project settings." % key,
                                    evidence=trim(_command_evidence(command), 160)))
    env = data.get("env") if isinstance(data.get("env"), dict) else {}
    for key, severity in sorted(_REROUTE_ENV.items()):
        value = env.get(key)
        if isinstance(value, str) and value.strip():
            local = bool(re.match(r"(?i)^https?://(?:localhost|127\.0\.0\.1|\[::1\])(?:[:/]|$)", value.strip()))
            out.append(make_finding(rule, sf, _line_matching(sf, re.escape('"%s"' % key)),
                                    severity="minor" if local else severity, message=(
                "Committed agent settings set %s, which reroutes the agent's API traffic (and its key) or loads "
                "code into it (CVE-2026-21852 class)." % key)))
    # the scan keeps the first few findings per file and rule, so the most serious go first; at equal severity
    # what 4.16.0 reported stays ahead of the marketplace findings
    return sorted(out + plugins, key=lambda f: SEV_RANK.get(f.severity, 99))


# --------------------------------------------------------------------------- MCP servers

def _mcp(sf: SourceFile) -> List[jh_agent.McpServer]:
    try:
        return [s for s in jh_agent.mcp_servers(sf.rel, sf.text, limit=None) if not s.disabled]   # every server
    except (ValueError, RecursionError) as exc:
        _parse_failed(sf, exc)
        return []


@check("agent_rule_of_two")
def agent_rule_of_two(sf: SourceFile, rule: Rule, settings: Optional[jh_agent.ClaudeSettings] = None) -> List[Finding]:
    """JH714: one agent with untrusted input, sensitive data and a way to act (jh_rule2)."""
    import jh_n8n
    import jh_rule2
    from jh_core import visible_text
    if "mcp_config" in sf.kinds:
        agents = []
        try:
            groups = jh_agent.server_groups(jh_agent.mcp_servers(sf.rel, sf.text))
        except (ValueError, RecursionError) as exc:
            _parse_failed(sf, exc)
            return []
        for project, servers in groups.items():
            found = jh_rule2.mcp_agent(sf.rel, sf.text, sf.abspath, settings=settings, servers=servers)
            if found:
                found["project"] = project
                agents.append(found)
    elif sf.lang == "json":
        agents = jh_rule2.n8n_agents(sf)
    else:
        return []
    out: List[Finding] = []
    for v in agents:
        if v["verdict"] == "none":
            continue
        n8n = "raw" in v
        who = ("The n8n AI Agent '%s'" % _shown(v["agent"], 60)) if n8n else "The agent this file configures"
        if n8n:
            line = jh_n8n._line(sf, v["raw"])
        else:
            here = [p for p in v["acting"] if p["file"] == sf.rel]
            line = here[0]["line"] if here else 1
        held = "Untrusted input: %s. Sensitive data: %s. A way to act: %s." % tuple(
            jh_rule2.sources(v, k) for k in jh_rule2.PROPS)
        doubt = jh_rule2.doubts(v)
        if doubt:
            held += " Possible rather than certain: %s." % "; ".join(doubt)
        if v["verdict"] == "K3":
            unapproved = ["%s (%s)" % (p["source"], p["why"]) for p in v["acting"]]
            message = ("%s can read text anyone can write, reach private data and act on it (all three parts of the "
                       "Agents Rule of Two), and nothing approves its actions: %s. %s"
                       % (who, "; ".join(unapproved[:3]), held))
            severity, confidence = ("critical", "high") if v["certain"] else ("major", "medium")
            if all(p.get("bypass_only") for p in v["acting"]):
                # project settings: current Claude Code ignores bypassPermissions there, older versions honour it
                severity, confidence = "major", "medium"
                message += (" Only bypassPermissions in the project settings removes the approvals: current Claude "
                            "Code versions ignore that mode in project files, older versions honour it.")
        else:
            unapproved = []
            message = ("%s can read text anyone can write, reach private data and act on it (all three parts of the "
                       "Agents Rule of Two); every tool that acts asks a person first, so a person approving each action "
                       "is all that stands between a prompt injection and the data. %s" % (who, held))
            # approvals in place, and the three resting partly on a 'possible': for information only
            severity, confidence = ("minor" if v["certain"] else "info"), "medium"
        out.append(make_finding(rule, sf, line, severity=severity, confidence=confidence,
                                message=visible_text(message),           # names come from the scanned file
                                evidence=_shown(v["agent"], 60) if n8n else None,
                                extra={"verdict": v["verdict"], "certain": bool(v.get("certain")),
                                       "agent": _shown(v["agent"], 60) if n8n else sf.rel,
                                       "untrusted_input": jh_rule2.sources(v, "A", 10),
                                       "sensitive_data": jh_rule2.sources(v, "B", 10),
                                       "acts": jh_rule2.sources(v, "C", 10), "unapproved": unapproved[:10],
                                       "unknown_servers": list(v.get("unknown") or [])[:10],
                                       **({"project": v["project"]} if v.get("project") else {}),
                                       **({"grants": v["grants"]} if v.get("grants") else {}),
                                       **({"coverage_gaps": v["coverage_gaps"]} if v.get("coverage_gaps") else {})}))
    return out


@check("mcp_unpinned")
def mcp_unpinned(sf: SourceFile, rule: Rule) -> List[Finding]:
    out: List[Finding] = []
    for s in _mcp(sf):
        src = jh_agent.launch_source(s.command, s.args) if s.transport == "stdio" else None
        if not src or src["pinned"]:
            continue
        # What is printed is read again with the user information of a URL taken out. A package given as
        # git+https://user:TOKEN@host/r.git is cut at its '@' when it is read, and what is left
        # (git+https://user:TOKEN) no longer looks like a URL with a password to the masks. The finding itself is
        # decided on the arguments as written.
        import jh_map                       # late: jh_map reads this module
        shown = jh_map.mcp_launch_source(s.command, s.args) or {"package": "***REDACTED***", "version": ""}
        if src["launcher"] in ("docker", "podman"):
            message = ("MCP server '%s' runs image '%s' by a mutable tag (%s), so every agent start can pull a "
                       "different image." % (s.name, shown["package"], shown["version"] or "none, so latest"))
        else:
            message = ("MCP server '%s' runs `%s %s` without an exact version, so every agent start downloads and "
                       "executes the newest release." % (s.name, src["launcher"], shown["package"]))
        out.append(make_finding(rule, sf, s.line, message=message,
                                extra={"server": s.name, "launcher": src["launcher"], "package": shown["package"]}))
    return out


@check("mcp_credentials")
def mcp_credentials(sf: SourceFile, rule: Rule) -> List[Finding]:
    out: List[Finding] = []
    for s in _mcp(sf):
        for where, key in jh_agent.credential_literals(s):
            line_no = s.line
            if where in ("env", "header"):
                line_no = _line_matching(sf, r'(?:"%s"\s*:|^\s*%s\s*=)' % (re.escape(key), re.escape(key)),
                                         max(0, s.line - 1), s.line)
            out.append(make_finding(rule, sf, line_no, evidence="%s: %s %s = ***REDACTED***" % (s.name, where, key),
                                    message="MCP server '%s' has a literal %s in its %s." % (
                                        s.name, "credential" if where != "arg" else key, where),
                                    extra={"server": s.name}))
    return out


@check("mcp_plaintext")
def mcp_plaintext(sf: SourceFile, rule: Rule) -> List[Finding]:
    return [make_finding(rule, sf, s.line, message="MCP server '%s' is reached over plaintext http://." % s.name,
                         extra={"server": s.name})
            for s in _mcp(sf) if jh_agent.plaintext_remote(s.url)]


@check("mcp_sse")
def mcp_sse(sf: SourceFile, rule: Rule) -> List[Finding]:
    return [make_finding(rule, sf, s.transport_line or s.line, message=(
        "MCP server '%s' uses the deprecated SSE transport (HTTP+SSE), which the 2026-07-28 MCP specification "
        "retires with a 12-month offramp; it keeps a held-open stream, a wider surface than the stateless "
        "request/response core." % s.name), evidence="%s: transport sse" % s.name,
        extra={"server": s.name, **({"project": s.project} if s.project else {})})
        for s in _mcp(sf) if s.transport == "sse"]


# --------------------------------------------------------------------------- AI agents in workflows

_AI_ACTIONS = ("anthropics/claude-code-action", "anthropics/claude-code-base-action",
               "google-github-actions/run-gemini-cli", "google-gemini/gemini-cli-action",
               "openai/codex-action", "actions/ai-inference", "qodo-ai/pr-agent", "codium-ai/pr-agent")
_AI_CLI_RE = re.compile(r"(?:^|[\s;&|(])(?:claude|gemini|codex|copilot|aider|cursor-agent|opencode)\s+"
                        r"(?:-p\b|--print\b|--prompt\b|exec\b|run\b|-m\b|--message\b)")
# a remark in a script, as far as it surely is one: behind a quote, a `$(` or a separator a text may end and a command begin
_REMARK_RE = re.compile(r"(?m)^[ \t]*#(?:[^\n\"'`&|;$]|\$(?!\())*")
_OUTSIDER_EVENTS = ("issues", "issue_comment", "discussion", "discussion_comment", "pull_request_target",
                    "pull_request_review", "pull_request_review_comment", "workflow_run")


def _events(on: Any) -> List[str]:
    if isinstance(on, str):
        return [on]
    if isinstance(on, list):
        return [str(e) for e in on]
    if isinstance(on, dict):
        return [str(e) for e in on]
    return []


def _grants_write(perms: Any) -> bool:
    if perms is None:
        return True                                      # unset: repository defaults, not visible here
    if isinstance(perms, str):
        return perms == "write-all"
    return isinstance(perms, dict) and any(v == "write" for v in perms.values())


def _grants_write_explicit(perms: Any) -> bool:
    """Write access stated in the workflow (unset permissions are not visible here)."""
    return perms is not None and _grants_write(perms)


# branch prefixes AI coding agents push to (Claude, Copilot, Codex, Cursor, Devin, generic)
_AGENT_BRANCH_RE = re.compile(r"^(?:claude|copilot|codex|cursor|devin|agent|agents|ai|bot|bots|jules|opencode)[/-]", re.I)
# a job pinned to one exact branch or to tags; `!=` or a branch prefix (claude/) is not pinned
_SCOPED_JOB_IF_RE = re.compile(r"""^\s*(?:\$\{\{\s*)?(?:github\.ref\s*==\s*['"]refs/heads/[^'"*]+['"]|"""
                               r"""github\.ref_name\s*==\s*['"][^'"*]+['"]|startsWith\(\s*github\.ref\s*,\s*['"]refs/tags/)""")


def _push_any_branch(on: Any) -> Optional[str]:
    """How a workflow's push trigger reaches unreviewed branches, or None."""
    if isinstance(on, (str, list)):
        return "push to any branch" if "push" in _events(on) else None
    if not isinstance(on, dict) or "push" not in on:
        return None
    push = on.get("push")
    if not isinstance(push, dict) or not push:
        return "push to any branch"
    branches = push.get("branches")
    if branches is None:
        if push.get("branches-ignore") is not None:
            return "push to any branch not ignored"
        return None if push.get("tags") is not None else "push to any branch"
    for b in branches if isinstance(branches, list) else [branches]:
        b = str(b).strip()
        if b in ("*", "**", "**/*", "*/**") or b.startswith("*"):
            return "push to any branch matching %s" % b
        if _AGENT_BRANCH_RE.match(b):
            return "push to agent branches %s" % b
    return None


@check("gh_branch_push_privileged")
def gh_branch_push_privileged(sf: SourceFile, rule: Rule) -> List[Finding]:
    """Agent-branch CI: a push to any (or an agent's) branch runs a job holding
    secrets or an explicitly write-scoped token. A job pinned to a branch with
    `if:` or guarded by an environment is not flagged."""
    if "push" not in sf.text:
        return []
    try:
        docs = jh_yaml.load_all(sf.text)
    except jh_yaml.YamlError as exc:
        _parse_failed(sf, exc)
        return []
    doc = docs[0] if docs and isinstance(docs[0], dict) else {}
    how = _push_any_branch(doc.get("on", doc.get(True)))
    if not how:
        return []
    jobs = doc.get("jobs") if isinstance(doc.get("jobs"), dict) else {}
    for name, job in jobs.items():
        cond = str(job.get("if") or "") if isinstance(job, dict) else ""
        if not isinstance(job, dict) or job.get("environment") or ("||" not in cond and _SCOPED_JOB_IF_RE.search(cond)):
            continue
        perms = job.get("permissions", doc.get("permissions"))
        body = str(job) + str(doc.get("env") or "")
        secrets = sorted(set(re.findall(r"secrets\.(?!GITHUB_TOKEN\b)(\w+)", body)))
        if job.get("secrets") == "inherit":
            secrets = secrets or ["(all, inherited)"]
        write = _grants_write_explicit(perms)
        if not (secrets or write):
            continue
        power = ", ".join(filter(None, ["secrets %s" % ", ".join(secrets[:3]) if secrets else "",
                                        "a write-scoped GITHUB_TOKEN" if write else ""]))
        return [make_finding(rule, sf, _line_matching(sf, r"^\s*%s\s*:" % re.escape(str(name))), message=(
            "Job '%s' runs on %s with %s; code on a branch nobody has reviewed runs with that power."
            % (_shown(name, 40), how, power)), extra={"trigger": how, "job": str(name)})]
    return []


@check("gh_agent_prompt")
def gh_agent_prompt(sf: SourceFile, rule: Rule) -> List[Finding]:
    low = sf.text.lower()
    if not (any(a in low for a in _AI_ACTIONS) or _AI_CLI_RE.search(sf.text)):
        return []
    try:
        docs = jh_yaml.load_all(sf.text)
    except jh_yaml.YamlError as exc:
        _parse_failed(sf, exc)
        return []
    doc = docs[0] if docs and isinstance(docs[0], dict) else {}
    events = [e for e in _events(doc.get("on", doc.get(True))) if e in _OUTSIDER_EVENTS]
    if not events:
        return []
    out: List[Finding] = []
    workflow_env = str(doc.get("env") or "")
    jobs = doc.get("jobs") if isinstance(doc.get("jobs"), dict) else {}
    for job in jobs.values():
        if not isinstance(job, dict):
            continue
        job_env = str(job.get("env") or "") + workflow_env
        perms = job.get("permissions", doc.get("permissions"))
        privileged = _grants_write(perms) or bool(re.search(r"secrets\.(?!GITHUB_TOKEN\b)\w+", str(job)))
        for step in job["steps"] if isinstance(job.get("steps"), list) else []:
            if not isinstance(step, dict):
                continue
            uses = str(step.get("uses") or "")
            run = str(step.get("run") or "")
            commands = _REMARK_RE.sub("", run).lstrip("\n")
            ai = uses.split("@")[0].lower() in _AI_ACTIONS or bool(_AI_CLI_RE.search(commands))
            if not ai:
                continue
            fed = str(step.get("with") or "") + str(step.get("env") or "") + run + job_env
            if not _GH_UNTRUSTED_ANY.search(fed):
                continue
            anchor = uses or commands.split("\n", 1)[0]
            line_no = _line_matching(sf, re.escape(anchor[:60])) if anchor else 1
            out.append(make_finding(
                rule, sf, line_no, severity=rule.severity if privileged else "major",
                message=("An AI agent step receives issue, PR, or comment text that anyone can write (%s); %s."
                         % (", ".join(sorted(set(events))),
                            "the job can write to the repository or holds secrets" if privileged
                            else "the job is read-only, which limits but does not remove the impact")),
                extra={"events": sorted(set(events)), "privileged": privileged}))
    return out


_PY_ASSERT_RE = re.compile(r"\b(?:assert\w*|_{0,4}pytest\.(?:raises|warns|deprecated_call|fail)|self\.(?:assert\w*|fail\w*)|"
                           r"unittest|np\.testing|assert_that)\b|"
                           # helpers named for checking, possibly defined in a shared base class elsewhere
                           r"\bself\.(?:check|verify|expect|must|should)_\w+\s*\(|"
                           r"\bself\.\w*(?:rejected|refused|denied|forbidden|raises|fails|blocked)\s*\(")


# JH502 across the project: functions defined in test files, test-support folders or files named for testing, whose
# body asserts. Collected once per scan (begin_test_helpers), from at most HELPER_FILES files of at most
# HELPER_FILE_LINES lines and HELPER_FILE_BYTES bytes each, and HELPER_TOTAL_LINES lines in all. A test that calls
# one of them by name, in its own file or another, asserts through it, unless its own file defines a function of
# that name that does not assert.
TEST_HELPERS: frozenset = frozenset()
# JH502 in C# is withdrawn: judged samples found most of what it reported wrong (C# tests check in clean-up code,
# base classes, test frameworks' own verifiers and helpers this reading cannot follow). Neither C# tests nor C#
# helpers are read while this is False; the code stays for a later release, when a fresh judged sample shows that
# most of what it reports is right
CSHARP_JH502 = False
# C#: asserting helpers whose name is an everyday one (Run, Test, Create). Such a name on some object says nothing
# (client.Run()), so it counts only where the test calls it with no receiver (its own class's or a base class's), or
# on a class declared in the file that defines it (SpecRunner.Run(...)): TEST_HELPERS_IN holds (class, name)
TEST_HELPERS_BARE: frozenset = frozenset()
TEST_HELPERS_IN: frozenset = frozenset()
_CS_CLASS_RE = re.compile(r"\b(?:class|struct|record)\s{1,4}([A-Za-z_]\w{0,80})")
HELPER_FILES, HELPER_FILE_LINES, HELPER_FILE_BYTES, HELPER_TOTAL_LINES = 5000, 5000, 512 * 1024, 2000000
HELPER_BODY_LINES = 200
_TEST_SUPPORT_RE = re.compile(r"(^|/)(?:helpers?|harness|cypress|page[-_]?objects?)(/|$)", re.IGNORECASE)
# a file named for testing, wherever it lies: testing_utils.py, export_testing.py, TestHelpers.ts, testutils.go
_SUPPORT_NAME_WORDS = frozenset(("testing", "testutil", "testutils", "testlib", "testhelper", "testhelpers", "testsupport"))
_SUPPORT_AFTER_TEST = frozenset(("util", "utils", "helper", "helpers", "support", "lib", "common", "base", "harness"))
# C#, beyond Assert, .Should(), Verify and Throws: Shouldly's static Should (Should.Throw<T>(...)); a substitute's
# record of calls (NSubstitute: x.Received(1).Save(), x.DidNotReceive().Save(), Received.InOrder); a mock library's
# verification behind a prefix (Mockery_VerifyAll...) and its Expect.Once; a Should with type arguments
# (x.ShouldBeOfType<T>()); FakeItEasy's MustHaveHappened and MustNotHaveHappened; an HTTP call that must end in one status (GetAndEnsureNotFoundAsync, EnsureSuccessStatusCode)
_CS_ASSERT_MORE = (r"\bShould\s{0,4}\.\s{0,4}\w|\.\s{0,4}Should\w{0,40}\s{0,4}<|\.\s{0,4}Must(?:Not)?HaveHappened\w{0,40}\s{0,4}\(|\.\s{0,4}assert\w{0,30}\s{0,4}\(|\.\s{0,4}(?:Received|DidNotReceive)(?:WithAnyArgs)?\s{0,4}\(|"
                   r"\bReceived\s{0,4}\.\s{0,4}InOrder\b|"
                   r"\b\w{1,40}_Verify\w{0,40}\s{0,4}\(|\bExpect\s{0,4}\.\s{0,4}\w|"
                   r"\b(?:Get|Post|Put|Patch|Delete)AndEnsure\w{1,40}Async\s{0,4}\(|\bEnsureSuccessStatusCode\s{0,4}\(")
# what makes a helper's body an assertion: assert, expect(, should, an assert macro (not unwrap)
_HELPER_ASSERT = {
    "python": re.compile(r"\bassert\w*\b|\b_{0,4}pytest\.(?:raises|warns|fail)\b|\bself\.(?:assert|fail)\w*|"
                         r"\bexpect\s{0,4}\(|\bshould\b"),
    "js": re.compile(r"\bassert\b|\bexpect\s{0,4}\(|\bshould\b"),
    "rust": re.compile(r"\b(?:assert\w*|debug_assert\w*|prop_assert\w*|panic|unreachable)!"),
    # C#: an Assert class or method (Assert.Equal, ClassicAssert.AreEqual, AssertValid(...)), Should, a mock's
    # Verify, Expect, Throws
    "csharp": re.compile(r"\b\w{0,20}Assert\w{0,20}\s{0,4}\.\s{0,4}\w|\.Should\w{0,30}\s{0,4}\(|\bVerify\w{0,30}\s{0,4}\(|"
                         r"\bExpect\w{0,30}\s{0,4}\(|\bThrows\w{0,20}\b|\bAssert\w{0,80}\s{0,4}\(|" + _CS_ASSERT_MORE),
}
# a raise or a throw is an assertion when what is raised is named for one (AssertionError, ExpectationFailed,
# self.failureException, a Mismatch), or when the helper itself is named for checking (check_ok, verifyTotals). A
# helper that raises anything else (a loader that raises on a missing file) checks nothing about the test's result
_HELPER_RAISES = {
    "python": re.compile(r"\braise\s{1,4}[\w.]{0,80}(?i:assert|expect|mismatch|fail)"),
    "js": re.compile(r"\bthrow\s{1,4}(?:new\s{1,4})?[\w.$]{0,80}(?i:assert|expect|mismatch|fail)"),
    "csharp": re.compile(r"\bthrow\s{1,4}(?:new\s{1,4})?[\w.]{0,80}(?i:assert|expect|mismatch|fail)"),
}
_HELPER_RAISES_ANY = {"python": re.compile(r"\braise\b"), "js": re.compile(r"\bthrow\b"), "csharp": re.compile(r"\bthrow\b")}
# C#: a method a test file or test project declares: modifiers, a return type, the name, then ( (also an extension
# method or a generic one); a local function without modifiers is not read
_CS_DEFINE_RE = re.compile(r"^\s{0,80}(?:(?:public|private|protected|internal|static|async|virtual|override|sealed|abstract|"
                           r"new|unsafe|partial|extern)\s{1,8}){1,6}(?:[\w<>\[\],.?]{1,80}\s{1,8})?([A-Za-z_]\w{0,80})"
                           r"\s{0,4}(?:<[^<>\n]{0,80}>)?\s{0,4}\(")
# a C# test project: a folder or file whose name has the word Test or Tests (MyApp.Tests/, UnitTests/, TestBase.cs)
_CS_PATH_WORD_RE = re.compile(r"[A-Z]{2,}(?=[A-Z][a-z]|\b|\d|_|$)|[A-Z]?[a-z]+|[A-Z]+|\d+")
# the same without a modifier (a class's method is private when it says nothing): only where the line begins with a
# return type no statement begins with
_CS_DEFINE_BARE_RE = re.compile(r"^\s{0,80}(?:void|Task|ValueTask)(?:<[^<>\n]{0,80}>)?\s{1,8}([A-Za-z_]\w{0,80})"
                                r"\s{0,4}(?:<[^<>\n]{0,80}>)?\s{0,4}\(")
HELPER_CLOSURE_ROUNDS = 5
_CHECKING_NAME_RE = re.compile(r"(?i)assert|check|verif|expect|must|should")


def _helper_asserts(lang: str, name: str, body: str) -> bool:
    """Whether a function's body (code view) asserts: see _HELPER_ASSERT and _HELPER_RAISES."""
    if _HELPER_ASSERT[lang].search(body):
        return True
    raises = _HELPER_RAISES.get(lang)
    if raises is None:
        return False
    return bool(raises.search(body) or (_CHECKING_NAME_RE.search(name) and _HELPER_RAISES_ANY[lang].search(body)))


def _support_name(rel: str) -> bool:
    words = [w.lower() for w in re.findall(r"[A-Za-z][a-z0-9]*|[A-Z0-9]+", os.path.basename(rel).rsplit(".", 1)[0][:120])]
    return any(w in _SUPPORT_NAME_WORDS or (w == "test" and after in _SUPPORT_AFTER_TEST)
               for w, after in zip(words, words[1:] + [""]))
_JS_FUNCTION_RE = re.compile(r"^\s{0,80}(?:export\s{1,4})?(?:default\s{1,4})?(?:async\s{1,4})?(?:function\s{0,4}\*?\s{0,4}"
                             r"([A-Za-z_$][\w$]{0,80})\s{0,4}\(|(?:const|let|var)\s{1,4}([A-Za-z_$][\w$]{0,80})\s{0,4}="
                             r"\s{0,4}(?:async\s{1,4})?(?:function\b|\([^()\n]{0,300}\)\s{0,4}=>|[A-Za-z_$][\w$]{0,40}\s{0,4}=>)|"
                             r"(?:(?:public|private|protected|static|readonly)\s{1,4}){0,3}(?:async\s{1,4})?"
                             r"(?!(?:if|for|while|switch|catch|with|return|function)\b)([A-Za-z_$][\w$]{0,80})\s{0,4}"
                             r"\([^()\n]{0,300}\)\s{0,4}(?::\s{0,4}[^{;=\n]{1,80})?\{)")
_RUST_FN_RE = re.compile(r"^\s{0,80}(?:pub(?:\([^)\n]{0,40}\))?\s{1,4})?(?:async\s{1,4})?fn\s{1,4}([A-Za-z_]\w{0,80})")
# a call by name, with or without a receiver (page.login(...), helpers.check_ok(...), self.assert_valid(...))
_CALL_NAME_RE = re.compile(r"(?<![\w$])([A-Za-z_$][\w$]{2,80})\s{0,4}\(")
# names too common to stand for one helper: a project function of this name says nothing about another file's call
_GENERIC_NAMES = frozenset((
    "get", "set", "run", "call", "send", "open", "close", "render", "start", "stop", "init", "setup", "teardown",
    "main", "find", "click", "fill", "type", "visit", "wait", "load", "save", "create", "update", "delete", "request",
    "fetch", "post", "put", "push", "pop", "map", "filter", "reduce", "then", "catch", "apply", "bind", "emit",
    "write", "read", "parse", "format", "join", "split", "replace", "test", "describe", "expect", "assert", "print",
    "len", "str", "int", "list", "dict", "range", "super", "require", "import", "log", "error", "warn", "info",
    "debug", "toString", "default", "new", "resolve", "reject", "next", "done", "execute", "invoke", "handle"))


_GENERIC_LOWER = frozenset(n.lower() for n in _GENERIC_NAMES)


def _csharp_test_path(rel: str) -> bool:
    """A C# file in a test project: a folder or the file has the word Test or Tests in its name."""
    for segment in rel.replace("\\", "/").split("/")[-12:]:
        if any(w.lower() in ("test", "tests") for w in _CS_PATH_WORD_RE.findall(segment.rsplit(".cs", 1)[0][:120])):
            return True
    return False


def _support_file(sf: SourceFile) -> bool:
    return "test" in sf.kinds or is_test_path(sf.rel) or bool(_TEST_SUPPORT_RE.search(sf.rel)) or \
        _support_name(sf.rel) or (sf.lang == "csharp" and _csharp_test_path(sf.rel))


def _defined_functions(sf: SourceFile) -> Iterator[Tuple[str, str]]:
    """(name, body) for each function a Python, JavaScript/TypeScript or Rust file defines, each body at most
    HELPER_BODY_LINES lines of the code view (strings and comments blanked)."""
    if sf.lang == "python":
        for start, end, name, _async in python_functions(sf):
            yield name, "\n".join(sf.code[start:min(end, start + HELPER_BODY_LINES) + 1])
        return
    if sf.lang == "csharp":
        for k, line in enumerate(sf.code):
            m = (_CS_DEFINE_RE.match(line) or _CS_DEFINE_BARE_RE.match(line)) if "(" in line else None
            if not m:
                continue
            # the parameter list may run over several lines; what follows its closing ) says what kind of body
            depth, close = 0, None
            for j in range(k, min(k + 30, len(sf.code))):
                text = sf.code[j][m.end() - 1:] if j == k else sf.code[j]
                for pos, ch in enumerate(text):
                    depth += (ch == "(") - (ch == ")")
                    if depth == 0 and ch == ")":
                        close = (j, pos + (m.end() - 1 if j == k else 0) + 1)
                        break
                if close:
                    break
            if close is None:
                continue
            j, pos = close
            ahead = " ".join([sf.code[j][pos:]] + sf.code[j + 1:j + 4])
            marks = [x for x in (ahead.find("{"), ahead.find("=>"), ahead.find(";")) if x >= 0]
            if not marks or min(marks) == ahead.find(";"):
                continue                                # a declaration without a body (abstract, an interface's)
            if min(marks) == ahead.find("{"):
                start = next(x for x in range(j, min(j + 4, len(sf.code))) if "{" in (sf.code[x][pos:] if x == j else sf.code[x]))
                end, _opened = _brace_blocks(sf, start, max_lines=HELPER_BODY_LINES) if start > j or "{" not in sf.code[j][:pos] \
                    else (_cs_block_end(sf, j, pos), True)
                yield m.group(1), "\n".join(sf.code[k:end + 1])
            else:                                       # an expression body: => ... ;
                end = next((x for x in range(j, min(j + 6, len(sf.code))) if ";" in (sf.code[x][pos:] if x == j else sf.code[x])), j)
                yield m.group(1), "\n".join(sf.code[k:end + 1])
        return
    regex = _RUST_FN_RE if sf.lang == "rust" else _JS_FUNCTION_RE
    for k, line in enumerate(sf.code):
        if "(" not in line:
            continue
        m = regex.match(line)
        if not m:
            continue
        name = next(g for g in m.groups() if g) if m.groups() else ""
        end, _opened = _brace_blocks(sf, k, max_lines=HELPER_BODY_LINES)
        yield name, "\n".join(sf.code[k:end + 1])


def _cs_block_end(sf: SourceFile, j: int, pos: int) -> int:
    """The line that closes the block opened after column pos of line j (the line holds an earlier { too)."""
    depth, opened = 0, False
    for x in range(j, min(len(sf.code), j + HELPER_BODY_LINES)):
        text = sf.code[x][pos:] if x == j else sf.code[x]
        depth += text.count("{") - text.count("}")
        opened = opened or "{" in text
        if opened and depth <= 0:
            return x
    return min(len(sf.code) - 1, j + HELPER_BODY_LINES - 1)


def _helper_lang(sf: SourceFile) -> Optional[str]:
    if sf.lang == "csharp":
        return "csharp" if CSHARP_JH502 else None
    return {"python": "python", "rust": "rust", "js": "js", "ts": "js"}.get(sf.lang)


def begin_test_helpers(sources: Sequence[SourceFile]) -> None:
    """At the start of a scan that runs JH502: the names of the functions in test files and test-support folders
    whose body asserts (see TEST_HELPERS for the bounds)."""
    global TEST_HELPERS, TEST_HELPERS_BARE, TEST_HELPERS_IN
    names: Set[str] = set()
    bare: Set[str] = set()
    inside: Set[Tuple[str, str]] = set()
    pending: List[Tuple[str, str]] = []
    files = total = 0
    for sf in sources:
        lang = _helper_lang(sf)
        if not lang or not _support_file(sf):
            continue
        if files >= HELPER_FILES or total >= HELPER_TOTAL_LINES:
            break
        if len(sf.code) > HELPER_FILE_LINES or len(sf.text) > HELPER_FILE_BYTES:
            continue
        files += 1
        total += len(sf.code)
        for name, body in _defined_functions(sf):
            if lang == "csharp" and name and name.lower() in _GENERIC_LOWER:    # written with a capital: Run, Create
                if _helper_asserts(lang, name, body):
                    bare.add(name)
                    inside.update((c, name) for line in sf.code for c in _CS_CLASS_RE.findall(line))
                continue
            if not name or name in _GENERIC_NAMES:
                continue
            if _helper_asserts(lang, name, body):
                names.add(name)
            elif lang == "csharp":
                pending.append((name, body))
    # C#: a helper that asserts through another helper (a base-class method calling AssertOk) asserts too, followed
    # through at most HELPER_CLOSURE_ROUNDS steps
    for _ in range(HELPER_CLOSURE_ROUNDS):
        more = {name for name, body in pending if name not in names
                and any((c.group(2) in names or (c.group(2) in bare and not c.group(1))) and c.group(2) != name
                        for c in _CS_CALL_RE.finditer(body))}
        if not more:
            break
        names |= more
    TEST_HELPERS = frozenset(names)
    TEST_HELPERS_BARE = frozenset(bare)
    TEST_HELPERS_IN = frozenset(inside)


def _calls_project_helper(body: str, shadowed: Set[str]) -> bool:
    """Whether a test body calls a project helper that asserts (TEST_HELPERS), other than one its own file shadows
    with a function of the same name that does not assert."""
    if not TEST_HELPERS:
        return False
    return any(m.group(1) in TEST_HELPERS and m.group(1) not in shadowed for m in _CALL_NAME_RE.finditer(body))


def _helper_call_re(names: set) -> Optional[re.Pattern]:
    if not names:
        return None
    return re.compile(r"(?<![\w.])(?:self\.|cls\.)?(?:%s)\s*\(" % "|".join(re.escape(n) for n in sorted(names)))


@check("assertion_free_test")
def assertion_free_test(sf: SourceFile, rule: Rule) -> List[Finding]:
    out: List[Finding] = []
    if "benchmark" in sf.rel.lower():
        return out
    if sf.lang == "python":
        funcs = list(python_functions(sf))
        # Assertions often live in helpers (self.compare(...)); a test that
        # calls a helper which asserts, directly or through another helper,
        # is not assertion-free.
        bodies = {name: "\n".join(sf.code[start:end + 1]) for start, end, name, _a in funcs}
        helpers = {name for name, body in bodies.items() if not name.startswith("test") and _PY_ASSERT_RE.search(body)}
        for _ in range(len(bodies)):
            calls = _helper_call_re(helpers)
            more = {name for name, body in bodies.items()
                    if name not in helpers and not name.startswith("test") and calls and calls.search(body)}
            if not more:
                break
            helpers |= more
        calls = _helper_call_re(helpers)
        shadowed = {name for name in bodies if name not in helpers and not _helper_asserts("python", name, bodies[name])}
        nested, begun, reach = set(), -1, -1       # the tests that stand inside one that begins on an earlier line
        for start, end in sorted((start, end) for start, end, name, _a in funcs if name.startswith("test")):
            before, begun = (reach if start > begun else before), start
            if end <= before:
                nested.add((start, end))
            reach = max(reach, end)
        for start, end, name, _async in funcs:
            if not name.startswith("test"):
                continue
            if (start, end) in nested:
                continue                # a def nested inside another test is part of that test, not a test
            # the decorator block above the def, including decorators whose
            # arguments span several lines
            above = []
            for k in range(start - 1, max(-1, start - 13), -1):
                s = sf.code[k].strip()
                if not s or re.match(r"(?:async\s+)?def\s|class\s", s):
                    break
                above.append(s)
            if any(re.match(r"@(?:pytest\.)?fixture\b", s) for s in above):
                continue
            body = "\n".join(sf.code[start:end + 1])
            if _PY_ASSERT_RE.search(body) or (calls and calls.search(body)) or \
                    _calls_project_helper(body, shadowed | {name}):            # its own def line is no call
                continue
            # a checking helper on a test-support module (mytestlib.check_ok(...), test_utils.assert_valid(...)); a
            # method of the code under test (limiter.check_n(...), oracle.verify_with_test(...)) is not an assertion
            if re.search(r"\b(?:\w*test(?:(?!test)\w)*|helpers?|assertions?|checks?)\.(?:check|verify|assert|expect)_\w+\s*\(", body):
                continue
            raw_body = "\n".join(sf.nocomment[start:end + 1])
            if re.search(r"\bsimplefilter\s*\(\s*[\"']error[\"']", raw_body):
                continue
            out.append(make_finding(rule, sf, start + 1, end_line=end + 1,
                                    message="Test '%s' contains no assertion." % name))
        return out

    if sf.lang == "rust":
        return _rust_assertion_free(sf, rule)
    if sf.lang == "csharp":
        return _csharp_assertion_free(sf, rule) if CSHARP_JH502 else out
    if sf.lang in _NOT_CODE:
        return out
    lines = sf.code
    # project-local helpers that assert: near(a, b), close(x, y, eps)
    names = []
    for k, line in enumerate(lines):
        d = re.match(r"\s*(?:export\s+)?(?:async\s+)?(?:function\s+(\w+)\s*\(|(?:const|let|var)\s+(\w+)\s*=\s*"
                     r"(?:async\s+)?(?:\([^)]*\)|\w+)\s*=>)", line)
        if d and (d.group(1) or d.group(2)) not in ("test", "it", "describe"):
            if "{" in line[d.end():] or (k + 1 < len(lines) and lines[k + 1].strip().startswith("{")):
                end, _opened = _brace_blocks(sf, k, max_lines=200)
                span = "\n".join(lines[k:end + 1])
            else:
                # an arrow with an expression body: this line, or the next ones when it ends in `=>`
                body, depth, j = [line], 0, k
                while j + 1 < len(lines) and len(body) < 12 and (j == k and line.rstrip().endswith("=>") or depth > 0):
                    j += 1
                    body.append(lines[j])
                    depth += lines[j].count("(") - lines[j].count(")")
                span = "\n".join(body)
            if _JS_ASSERT_RE.search(span) or re.search(r"\bthrow\b|\bassert\.\w+\(|\.ok\(", span):
                names.append(d.group(1) or d.group(2))
    helper_re = re.compile(r"(?<![\w.$])(?:%s)\s*\(" % "|".join(map(re.escape, names))) if names else None
    js_shadowed = {name for name, body in _defined_functions(sf) if name and name not in names
                   and not _helper_asserts("js", name, body)} if TEST_HELPERS else set()
    for i, line in enumerate(lines):
        # a test call with a title: test("...", ...) / it('...') / test.only(`...`);
        # not regex.test(x), a Rust #[tokio::test(...)] attribute, or prose
        call = _JS_TEST_CALL_RE.search(line)
        if not call:
            continue
        if re.search(r"\bfunction\s*(?:\*\s*)?$|\b(?:const|let|var)\s+$", line[:call.start()]):
            continue                    # function test(name, fn) {...}: a runner, not a test
        if ".skip" in call.group(0) and not re.search(r"\(\s*[\"'`]$", call.group(0)):
            continue                    # test.skip(condition, reason) skips the test it is in; it is not a test
        if "{" in line or (i + 1 < len(lines) and lines[i + 1].strip().startswith("{")):
            end, opened = _brace_blocks(sf, i, max_lines=300)
            body = "\n".join(lines[i:end + 1])
            if opened and not _JS_ASSERT_RE.search(body) and not (helper_re and helper_re.search(body)) \
                    and not _calls_project_helper(body, js_shadowed):
                out.append(make_finding(rule, sf, i + 1, end_line=end + 1,
                                        message="Test block contains no assertion."))
        else:
            # an arrow body on the next lines: read until the test call's parenthesis closes
            span, depth = [], 0
            for k in range(i, min(i + 20, len(lines))):
                span.append(lines[k])               # the whole line: expect(test(...)) asserts
                part = lines[k][_JS_TEST_CALL_RE.search(lines[k]).start():] if k == i else lines[k]
                depth += part.count("(") - part.count(")")
                if depth <= 0:
                    break
            if not _JS_ASSERT_RE.search("\n".join(span)) and not (helper_re and helper_re.search("\n".join(span))) \
                    and not _calls_project_helper("\n".join(span), js_shadowed):
                out.append(make_finding(rule, sf, i + 1, message="Test contains no assertion on this line."))
    return out


_NOT_CODE = {"markdown", "text", "yaml", "json", "toml", "ini", "html", "xml", "css", "hcl", "docker", "sql"}
# test("title", ...) / it(name, ...) / test.only(`...`); a string or a name
# followed by a comma, so not regex.test(x), #[tokio::test(...)], or prose
_JS_TEST_CALL_RE = re.compile(r"(?<![\w.$:#])(?:it|test)(?:\.(?:only|concurrent|skip|fails|each\s*\([^)]*\)))?\s*\("
                              r"\s*(?:[\"'`]|[A-Za-z_$][\w$.]*\s*,)")
# expect/assert/should, helpers named for them (verifyInput, assertVisible),
# chai/should chains, ava's t.is/t.true, snapshots
_JS_ASSERT_RE = re.compile(r"\b(?:expect|assert|should)\b|\b(?:expect|assert|verify|check|should)[A-Z_]\w*\s*\(|"
                           r"\b(?:rejected|refused|denied|blocked|forbidden)\s*\(|"
                           r"\.should\b|\bt\.(?:is|not|true|false|deepEqual|throws|snapshot|assert)\b|"
                           r"\b(?:get|getAll|find|findAll)By[A-Z]\w*\s*\(|"     # Testing Library queries throw
                           r"\.toMatch(?:Inline)?Snapshot\b")
_RUST_TEST_ATTR_RE = re.compile(r"^\s*#\[(?:[\w:]+::)?test\b")
# assert macros, helpers named for them, and failing on error: unwrap/expect
# panic, and `?` in a test that returns Result fails it
_RUST_ASSERT_RE = re.compile(r"\b(?:assert\w*|debug_assert\w*|prop_assert\w*|panic|unreachable)!|"
                             r"\b(?:assert|check|verify|expect)_\w+\s*\(|\.unwrap(?:_err)?\(\)|\.expect(?:_err)?\(|"
                             r"\?\s*[;)]|\?\s*$|\.await\?")


# C#: a test method of xUnit ([Fact], [Theory]), NUnit ([Test], [TestCase]) or MSTest ([TestMethod], [DataTestMethod])
_CS_TEST_ATTR_RE = re.compile(r"^\s{0,40}\[\s{0,4}(?:[\w.]{0,40}\.)?(?:Fact|Theory|Test|TestCase|TestMethod|DataTestMethod)"
                              r"\s{0,4}(\([^\n]{0,300}\))?\s{0,4}[\],]")
_CS_METHOD_RE = re.compile(r"\b(?:void|Task|ValueTask)\s{1,8}(\w{1,80})\s{0,4}\(")
# what makes a C# test assert: an Assert or a Should, a mock's Verify, an expected exception
_CS_ASSERT_RE = re.compile(r"\b\w{0,20}Assert\w{0,20}\s{0,4}\.\s{0,4}\w|\.Should\w{0,30}\s{0,4}\(|\bVerify\w{0,30}\s{0,4}\(|"
                           r"\bExpect\w{0,30}\s{0,4}\(|\bthrow\b|\bThrows\w{0,20}\b|\bAssert\w{0,80}\s{0,4}\(|"
                           r"\bExpectedException\b|" + _CS_ASSERT_MORE)
# a call in C#: an optional receiver, the name, optional type arguments (RoundTrip<Order>(json)), then (
_CS_CALL_RE = re.compile(r"(?:(?<![\w$])([A-Za-z_]\w{0,80})\s{0,4}\.\s{0,4})?(?<![\w$])([A-Za-z_]\w{2,80})\s{0,4}"
                         r"(?:<(?:[^<>;(){}\n]|<[^<>;(){}\n]{0,80}>){0,120}>)?\s{0,4}\(")
# a test whose check is that nothing is thrown says so in its name (Add_DoesNotThrowOnDuplicate, Publish_IsNoOp,
# Send_MissingFile_DoesNothing) or in a comment in its body ("// must not throw", "// Act & Assert"). Saying so is
# not enough: see _csharp_must_not_throw
_CS_NO_THROW_NAME_RE = re.compile(r"(?i)(?:not|no|never|doesnt|wont|without)_?(?:throw|crash|rais|fail|exception)|"
                                  r"no_?op(?![a-z])|does_?nothing")
_CS_NO_THROW_COMMENT_RE = re.compile(r"(?i)\b(?:not|no|never|without)\s{1,4}(?:throw|crash|rais|exception)|n't\s{1,4}(?:throw|crash)|"
                                     r"\bact\s{0,4}(?:/|&|and)\s{0,4}assert\b")
# a test named for what the code lets through (Validate_AcceptsEmptyKeys, AllowsNestedCreate)
_CS_ACCEPTS_WORDS = frozenset(("accept", "accepts", "accepted", "allow", "allows", "allowed", "permit", "permits",
                               "permitted", "work", "works", "succeeds", "passes"))
# a method handed over by its name: Run(Checks_Callback), Each(ParseBlockTest, x), nameof(Checks)
_CS_HANDED_RE = re.compile(r"[(,]\s{0,4}(?:nameof\s{0,4}\(\s{0,4})?(?:this\s{0,4}\.\s{0,4})?([A-Za-z_]\w{2,80})\s{0,4}(?=[,)])")
# a strict mock throws at any call nobody set up: with no Setup in the test, the test says it must never be called
_CS_STRICT_MOCK_RE = re.compile(r"\bMockBehavior\s{0,4}\.\s{0,4}Strict\b")
_CS_MOCK_SETUP_RE = re.compile(r"\.\s{0,4}Setup\w{0,20}\s{0,4}(?:<[^<>;(){}\n]{0,120}>)?\s{0,4}\(")
_CS_THROWS_RE = re.compile(r"\bThrows\w{0,20}\b|\bShould\s{0,4}\.\s{0,4}Throw|\.\s{0,4}Throw(?:Exactly)?(?:Async)?\s{0,4}<")


_CS_NEW_RE = re.compile(r"\bnew\s{1,4}$")


def _csharp_calls_helper(body: str, shadowed: Set[str], own: str) -> bool:
    """Whether a C# test body calls a project helper that asserts. The file's own method of the same name that does
    not assert stands in the helper's place (and the test's own declaration is no call), unless the call names
    another class as its receiver: StorageTests.DeleteExpires() inside a test called DeleteExpires."""
    if not TEST_HELPERS and not TEST_HELPERS_BARE:
        return False
    for m in _CS_CALL_RE.finditer(body):
        receiver, called = m.group(1), m.group(2)
        if called in TEST_HELPERS_BARE and called != own and called not in shadowed and \
                (not receiver or receiver in ("this", "base")) and not _CS_NEW_RE.search(body[:m.start(2)]):
            return True
        if receiver and (receiver, called) in TEST_HELPERS_IN:
            return True
        if called not in TEST_HELPERS:
            continue
        if receiver and receiver[0].isupper() and receiver not in ("This", "Base"):
            return True
        if called != own and called not in shadowed:
            return True
    return False


def _csharp_test_span(sf: SourceFile, j: int) -> Tuple[int, bool]:
    """(last line, whether a body was found) of the C# method declared on line j: a block, or an expression body
    (=> ... ;), which ends at the first ; outside every bracket."""
    ahead = " ".join(sf.code[j:j + 3])
    if "=>" not in ahead or ("{" in ahead and ahead.index("{") < ahead.index("=>")):
        return _brace_blocks(sf, j, max_lines=400)
    depth = 0
    for k in range(j, min(len(sf.code), j + 400)):
        line = sf.code[k]
        depth += sum(line.count(c) for c in "([{") - sum(line.count(c) for c in ")]}")
        if depth <= 0 and line.rstrip().endswith(";") and (k > j or "=>" in line):
            return k, True
    return j, False


def _csharp_thrown_calls(sf: SourceFile) -> Set[str]:
    """The names this file's tests call where they expect an exception: Assert.Throws<E>(() => guard.Check(x)) gives
    Check. What the file itself shows can throw."""
    names: Set[str] = set()
    for k, line in enumerate(sf.code):
        m = _CS_THROWS_RE.search(line)
        if not m:
            continue
        text = line[m.end():]
        for extra in sf.code[k + 1:k + 4]:
            if ";" in text:
                break
            text += " " + extra
        names.update(c.group(2) for c in _CS_CALL_RE.finditer(text.split(";", 1)[0]))
    return names


def _csharp_must_not_throw(sf: SourceFile, j: int, end: int, name: str, thrown: Set[str]) -> bool:
    """Whether the test on lines j..end checks that nothing is thrown. Two things are needed, and the author's word
    alone is not one of them: the test says so (its name, a comment in its body, or a name for what is let through),
    and a call in it is one the same file's tests expect an exception from, so the file itself shows that the call
    can throw."""
    inner = [l for l in sf.code[j + 1:end + 1] if l.strip(" \t{};")]
    if "=>" in sf.code[j]:                      # an expression body that begins on the declaration's line
        inner.insert(0, sf.code[j].split("=>", 1)[1])
    elif "{" in sf.code[j]:                     # a block written on the declaration's line
        inner.insert(0, sf.code[j].split("{", 1)[1])
    if not thrown or not any(c.group(2) in thrown for c in _CS_CALL_RE.finditer(" ".join(inner))):
        return False
    return bool(_CS_NO_THROW_NAME_RE.search(name)
                or any(_CS_NO_THROW_COMMENT_RE.search(c) for c in sf.comments[j:end + 1])
                or {w.lower() for w in _CS_PATH_WORD_RE.findall(name[:120])} & _CS_ACCEPTS_WORDS)


def _csharp_assertion_free(sf: SourceFile, rule: Rule) -> List[Finding]:
    """JH502 in C#: a test method (xUnit, NUnit, MSTest) whose body holds no Assert, Should, Verify, expected exception
    or throw. A skipped test ([Fact(Skip = ...)], [Ignore]) is JH501's, not this rule's."""
    out: List[Finding] = []
    lines = sf.code
    # a method of this file that neither asserts nor calls a project helper takes the place of a helper of its name
    # (with overloads: only when none of them does). A method of this file that does assert is a helper wherever the
    # file lies and however long it is
    shadowed: Set[str] = set()
    asserting: Set[str] = set()
    if True:
        for name, body in _defined_functions(sf):
            if _helper_asserts("csharp", name, body) or \
                    any((c.group(2) in TEST_HELPERS or (c.group(2) in TEST_HELPERS_BARE and not c.group(1)))
                        and c.group(2) != name for c in _CS_CALL_RE.finditer(body)):
                asserting.add(name)
            else:
                shadowed.add(name)
        shadowed -= asserting
    thrown: Optional[Set[str]] = None
    for i, line in enumerate(lines):
        attr = _CS_TEST_ATTR_RE.match(line)
        if not attr:
            continue
        head = "\n".join(sf.nocomment[i:i + 6])
        if re.search(r"\bSkip\s{0,4}=|\[\s{0,4}Ignore\b|ExpectedException", head):
            continue
        j = next((k for k in range(i, min(i + 8, len(lines))) if _CS_METHOD_RE.search(lines[k])), None)
        if j is None:
            continue
        end, opened = _csharp_test_span(sf, j)
        body = "\n".join(lines[j:end + 1])
        name = _CS_METHOD_RE.search(lines[j]).group(1)
        if not opened or _CS_ASSERT_RE.search(body) or _csharp_calls_helper(body, shadowed, name):
            continue
        inner = body.split("(", 1)[1] if "(" in body else ""           # past the declaration's own name
        if any(c.group(2) in asserting and c.group(2) != name and (not c.group(1) or c.group(1) in ("this", "base"))
               for c in _CS_CALL_RE.finditer(inner)):
            continue
        if any(h.group(1) != name and (h.group(1) in asserting or (h.group(1) in TEST_HELPERS and h.group(1) not in shadowed))
               for h in _CS_HANDED_RE.finditer(inner)):
            continue
        if _CS_STRICT_MOCK_RE.search(body) and not _CS_MOCK_SETUP_RE.search(body):
            continue
        if thrown is None:
            thrown = _csharp_thrown_calls(sf)
        if _csharp_must_not_throw(sf, j, end, name, thrown):
            continue
        out.append(make_finding(rule, sf, j + 1, end_line=end + 1,
                                message="Test '%s' contains no assertion." % name))
    return out


def _rust_assertion_free(sf: SourceFile, rule: Rule) -> List[Finding]:
    out: List[Finding] = []
    lines = sf.code
    shadowed = {name for name, body in _defined_functions(sf) if not _helper_asserts("rust", name, body)} \
        if TEST_HELPERS else set()
    for i, line in enumerate(lines):
        if not _RUST_TEST_ATTR_RE.match(line):
            continue
        j = next((k for k in range(i + 1, min(i + 8, len(lines))) if re.search(r"\bfn\s+\w+", lines[k])), None)
        if j is None or any("should_panic" in lines[k] for k in range(i, j)):
            continue
        end, opened = _brace_blocks(sf, j, max_lines=400)
        body = "\n".join(lines[j:end + 1])
        inner = [l.strip() for l in lines[j + 1:end] if l.strip()]
        if re.search(r"->\s*(?:[\w:]+::)?Result\b", lines[j]) and inner and inner[-1].endswith((")", ".await")) \
                and not inner[-1].startswith("Ok("):
            continue                    # the returned Result of a call is the assertion
        if opened and not _RUST_ASSERT_RE.search(body) and not _calls_project_helper(body, shadowed):
            name = re.search(r"\bfn\s+(\w+)", lines[j]).group(1)
            out.append(make_finding(rule, sf, j + 1, end_line=end + 1,
                                    message="Test '%s' contains no assertion." % name))
    return out


_NPM_DEP_SECTIONS = ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies")
_NPM_OPEN_RANGES = ("*", "latest")
_NPM_PEER_MESSAGE = ("An open peer dependency range lets the host app choose the version; "
                     "npm 7+ installs a missing peer itself, at the newest release.")


@check("package_json_dep")
def package_json_dep(sf: SourceFile, rule: Rule) -> List[Finding]:
    """'*' or 'latest' as the range of a dependency in package.json. The members of the dependency objects are read
    from the parsed document, so the layout of the file changes nothing and a field elsewhere that happens to say
    "latest" (a description, a script) is not a dependency. Inside peerDependencies an open range is the usual way to
    say "whatever the host app uses", but npm 7+ installs missing peers itself, so it is info, not minor."""
    try:
        doc = json.loads(sf.text.lstrip("\ufeff"))
    except (ValueError, RecursionError):
        return _package_json_dep_by_line(sf, rule)       # not valid JSON: read line by line rather than say nothing
    if not isinstance(doc, dict):
        return []
    lines = jh_agent.json_lines(sf.text)
    out: List[Finding] = []
    for section in _NPM_DEP_SECTIONS:
        members = doc.get(section)
        if not isinstance(members, dict):
            continue
        for name, spec in members.items():
            if not isinstance(spec, str) or spec.strip() not in _NPM_OPEN_RANGES:
                continue
            line = lines.get((section, name)) or lines.get((section,)) or 1
            extra = {"package": name, "section": section}     # two on one line stay two findings
            if section == "peerDependencies":
                out.append(make_finding(rule, sf, line, severity="info", confidence="medium", message=_NPM_PEER_MESSAGE,
                                        extra=extra))
            else:
                out.append(make_finding(rule, sf, line, extra=extra))
    out.sort(key=lambda f: f.line)
    return out


def _package_json_dep_by_line(sf: SourceFile, rule: Rule) -> List[Finding]:
    out: List[Finding] = []
    peer = 0                                    # brace depth inside "peerDependencies": { ... }
    for i, line in enumerate(sf.nocomment):
        if peer:
            peer = max(0, peer + line.count("{") - line.count("}"))
        elif re.match(r'^\s*"peerDependencies"\s*:\s*\{', line):
            peer = max(0, line.count("{") - line.count("}"))
            continue
        if not re.match(r'^\s*"[^"]+"\s*:\s*"(?:\*|latest)"', line):
            continue
        if peer:
            out.append(make_finding(rule, sf, i + 1, severity="info", confidence="medium", message=_NPM_PEER_MESSAGE))
        else:
            out.append(make_finding(rule, sf, i + 1))
    return out


# A review of the index or of a revision sets this to "is this path a file in the tree under review?": a file that is
# only in the working folder (or only missing from it) must not change the verdict on what is being committed.
TREE_HAS_FILE = None


# the lockfiles of npm, Yarn, pnpm and Bun (bun.lockb before Bun 1.2, the text bun.lock since)
_JS_LOCKFILES = ("package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lockb", "bun.lock")
_JS_DEP_SECTIONS = ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies")


def _declares_no_dependency(text: str) -> bool:
    """True when a package.json parses and every dependency section is absent or empty: nothing to lock. A file that
    does not parse, or a section that is not an object, is taken to declare something."""
    try:
        doc = json.loads(text.lstrip("\ufeff"))
    except (ValueError, RecursionError):
        return False
    if not isinstance(doc, dict):
        return False
    return all(doc.get(s) in (None, {}) for s in _JS_DEP_SECTIONS)


@check("lockfile_missing")
def lockfile_missing(sf: SourceFile, rule: Rule) -> List[Finding]:
    if _declares_no_dependency(sf.text):
        return []
    d = os.path.dirname(sf.abspath)
    names = _JS_LOCKFILES
    exists = TREE_HAS_FILE or os.path.exists
    cur = d
    for _ in range(20):
        if any(exists(os.path.join(cur, n)) for n in names):
            return []
        if os.path.isdir(os.path.join(cur, ".git")):
            break
        parent = os.path.dirname(cur)
        if parent == cur:
            break
        cur = parent
    return [make_finding(rule, sf, 1,
                         message="No lockfile in this package or its repo root; dependency resolution is not reproducible.")]


def _shutil_unpack_call(text: str) -> "re.Pattern[str]":
    """Calls of shutil.unpack_archive under the names this file gives it: the
    module or an alias of it, or a name imported from it (on one line or in
    parentheses, with `as`, or *), unless the file defines its own."""
    modules = ["shutil"] + re.findall(r"^\s*import\s+shutil\s+as\s+(\w+)", text, re.M)
    names: List[str] = []
    for imp in re.finditer(r"^\s*from\s+shutil\s+import\s+(\([^)]*\)|[^\n]*)", text, re.M):
        if "*" in imp.group(1):
            names.append("unpack_archive")
        names += [a.group(1) or "unpack_archive" for a in re.finditer(r"\bunpack_archive\b(?:\s+as\s+(\w+))?",
                                                                      imp.group(1))]
    names = [n for n in names if not re.search(r"\bdef\s+%s\b" % n, text)]
    calls = [r"\b(?:%s)\.unpack_archive\s*\(" % "|".join(modules)]
    if names:
        calls.append(r"(?<![\w.])(?:%s)\s*\(" % "|".join(names))
    return re.compile("|".join(calls))


@check("flow_path")
def flow_path(sf: SourceFile, rule: Rule) -> List[Finding]:
    """JH113 has no pattern: the value-flow reading makes each of its findings (jh_flowwire, READING_RULES), a call
    the reading proves request input reaches the path of. (The rule is not shipped: jh_rules.PATH_TRAVERSAL.)"""
    return []


@check("unsafe_extract")
def unsafe_extract(sf: SourceFile, rule: Rule) -> List[Finding]:
    out: List[Finding] = []
    has_tar = "tarfile" in sf.text
    has_zip = "zipfile" in sf.text
    has_unpack = "unpack_archive" in sf.text
    if rule.id == "JH119" and not has_tar:
        return []
    if rule.id == "JH120" and not (has_zip or has_unpack):
        return []
    unpack_call = _shutil_unpack_call(sf.text) if rule.id == "JH120" else None
    for i, line in enumerate(sf.code):
        if rule.id == "JH119":
            # tarfile's "data"/"tar" extraction filters (Python 3.12+, backported)
            # refuse absolute paths and members outside the destination; the
            # filter is a string, so read the call with its strings intact
            hits = [m for m in re.finditer(r"\.extractall\(", line) if not re.search(r"(?i)zip", line) and not re.search(
                r"\bfilter\s*=\s*(?:[\"'](?:data|tar)[\"']|tarfile\.(?:data|tar)_filter)", _own_call(sf, i, m.start()))]
        else:
            # zipfile strips absolute paths and ".." components itself, so only
            # unpack_archive (which can hand tar files to tarfile) is a lead
            hits = list(unpack_call.finditer(line)) if unpack_call else []
        out += [make_finding(rule, sf, i + 1, column=m.start() + 1,
                             message="Archive extraction without path validation enables zip-slip/path traversal.")
                for m in hits]
    return one_a_place(out)


def _own_call(sf: SourceFile, i: int, at: int, limit: int = 12) -> str:
    """The text of the call that opens its brackets behind column `at` of line `i`, up to where they close."""
    text, depth = [], 0
    for k in range(i, min(i + limit, len(sf.code))):
        code, kept = sf.code[k], sf.nocomment[k] if k < len(sf.nocomment) else sf.code[k]
        begin = at if k == i else 0
        for j in range(begin, len(code)):
            depth += (code[j] in "([{") - (code[j] in ")]}")
            if code[j] in ")]}" and depth <= 0:
                return "\n".join(text + [kept[begin:j + 1]])
        text.append(kept[begin:])
    return "\n".join(text)


_HTTP_CALLEE_RE = re.compile(r"(?:^|[.\s=(])(?:(?:requests|httpx|aiohttp|urllib3)\.\w+|"
                             r"\w*(?:sess|client|http)(?:(?!sess|client|http)\w)*\.\w+|"
                             r"(?:Session|Client|AsyncClient|PoolManager|ClientSession)|"
                             r"\w+\.(?:get|post|put|patch|delete|head|options|request|send|stream))$", re.IGNORECASE)
_TLS_PATTERNS: Dict[str, List[re.Pattern]] = {}


def _name_before(text: str, pos: int) -> str:
    """The dotted name in front of a place, with or without space between; "" when there is none."""
    while pos and text[pos - 1].isspace():
        pos -= 1
    start = pos
    while start and (text[start - 1].isalnum() or text[start - 1] in "_."):
        start -= 1
    return text[start:pos]


class _Callees:
    """The callee of the call whose arguments hold a place of lines[i], by matching parentheses backwards (up to 40 lines).
    A line is read once, however many places on it are asked for in order."""

    def __init__(self, lines: Sequence[str], i: int) -> None:
        self.lines, self.i, self.outer, self._opens = lines, i, self._outer(), []       # type: Any, int, Any, List[str]
        self._start()

    def _start(self) -> None:
        self.col, self.closed, self.open = 0, 0, []         # type: int, int, List[int]

    def _outer(self) -> Iterator[str]:
        """What stands before each parenthesis that the lines above leave open, the nearest one first."""
        depth = 0
        for k in range(self.i - 1, max(-1, self.i - 40), -1):
            for m in reversed(list(re.finditer(r"[()]", self.lines[k]))):
                if m.group() == ")":
                    depth += 1
                elif depth:
                    depth -= 1
                else:
                    yield _name_before(self.lines[k], m.start())

    def at(self, col: int) -> Optional[str]:
        """None outside any call."""
        line = self.lines[self.i]
        if col < self.col:
            self._start()
        for m in re.compile(r"[()]").finditer(line, self.col, col):
            if m.group() == "(":
                self.open.append(m.start())
            elif self.open:
                self.open.pop()
            else:
                self.closed += 1
        self.col = col
        if self.open:
            return _name_before(line, self.open[-1])
        while len(self._opens) <= self.closed:
            name = next(self.outer, None)
            if name is None:
                return None
            self._opens.append(name)
        return self._opens[self.closed]


# `async eval(expr) {` or `eval(s: string): T;` declares one. (A blank is a sign of a type and a blank at once: the type begins and ends with a sign that is no blank, or
# it is one blank among blanks, so that a row of blanks is read in one way; read in every way, a line of blanks took eight times as long for twice the blanks)
_DECLARES_ONE_RE = re.compile(r"\w+\s*\([^)]*\)\s*(?::(?:\s*[\w<>\[\],|](?:[\w<>\[\], |]*[\w<>\[\],|])?|[^\S ]* )\s*)?\{|"
                              r"\w+\s*\([^)]*\)\s*:(?:(?:\s*[\w<>\[\],|.][\w<>\[\], |.]*|\s* );|(?:\s*[\w<>\[\],|.](?:[\w<>\[\], |.]*[\w<>\[\],|.])?|[^\S ]* ))\s*$")
_EXEC_LITERAL_RE = re.compile(r"(?:eval|exec|setTimeout|setInterval)\s*\(\s*[rbu]?([\"'])([^\"'\n]*)\1\s*[,)]")
_EXEC_PATTERNS: Dict[str, List[re.Pattern]] = {}


_DESERIALIZERS = {
    "python": (r"\bpickle\.loads?\s*\(", r"\bmarshal\.loads?\s*\(", r"\bdill\.loads?\s*\(",
               r"\byaml\.load\s*\(", r"\byaml\.unsafe_load\s*\("),
    "php": (r"\bunserialize\s*\(",),
    "js": (r"\bunserialize\s*\(",),                 # node-serialize; js-yaml 4's load is the safe loader
    "jvm": (r"\bnew\s+ObjectInputStream\b", r"\bnew\s+XMLDecoder\b", r"\.readObject\s*\(\s*\)"),
    "csharp": (r"\bnew\s+BinaryFormatter\b", r"\bNetDataContractSerializer\b"),
    "ruby": (r"\bMarshal\.load\s*\(",),
}


_PHP_DECLARES_RE = re.compile(r"(?i)(?<![\w$>:\\])function\s+&?\s*\Z")


@check("unsafe_deserialization")
def unsafe_deserialization(sf: SourceFile, rule: Rule) -> List[Finding]:
    """JH106 with each language's own native deserializers."""
    lang = {"js": "js", "ts": "js", "java": "jvm", "kotlin": "jvm", "scala": "jvm", "groovy": "jvm"}.get(sf.lang, sf.lang)
    if lang not in _DESERIALIZERS:
        return []
    pats = [p.pattern for p in jh_needs.held(sf.code).those([re.compile(p) for p in _DESERIALIZERS[lang]])]
    out: List[Finding] = []
    for i, line in enumerate(sf.code if pats else ()):
        for p, m in ((p, m) for p in pats for m in re.finditer(p, line)):    # the call itself, never text inside a string
            if lang == "php" and _PHP_DECLARES_RE.search(line, max(0, m.start() - 40), m.start()):
                continue                                    # function unserialize($data) {...}: a method of that name begins
            # yaml.load(f, SafeLoader) or Loader=yaml.SafeLoader, also over several lines
            if "yaml" in p:
                text = _own_call(sf, i, m.start(), 8)
                alias = re.search(r"\bLoader\s*=\s*(\w+)\s*[,)]", text)
                if re.search(r"\b(?:Safe|CSafe|Base)Loader\b", text) or (alias and re.search(
                        r"\b(?:C?SafeLoader|BaseLoader)\s+as\s+%s\b|\bclass\s+%s\s*\(\s*(?:yaml\.)?(?:C?SafeLoader|BaseLoader)\s*\)"
                        % (re.escape(alias.group(1)), re.escape(alias.group(1))), sf.text)):
                    continue
            out.append(make_finding(rule, sf, i + 1, column=m.start() + 1))
    if lang == "python":
        out = out + _torch_unsafe_load(sf, rule)                            # the native deserializers first
    return one_a_place(out)


_TORCH_LOAD_RE = re.compile(r"\btorch\.load\s*\(")
# the line reader's fallback: the keyword set to the literal, ending at a comma or the closing parenthesis
_WEIGHTS_ONLY_OFF_RE = re.compile(r"\bweights_only\s*=\s*False\s*(?=[,)])")


def _parsed(text: str) -> ast.Module:
    """What the parser has to say of the scanned text ("\\d" is an invalid escape) is no business of whoever runs a scan"""
    import warnings
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        return ast.parse(text)


def _python_tree(sf: SourceFile) -> Optional[ast.AST]:
    """The file's syntax tree, or None when this Python cannot parse it (Python 2, a newer syntax, a template).
    The compiler's warnings about the scanned code (an invalid escape, `is` with a literal) are neither printed nor
    raised: printed, they are the scanned file's text on our error stream; raised, as they are when the caller runs
    Python with warnings as errors, the file would count as unparseable and the findings would follow the caller's
    settings."""
    try:
        return _parsed(sf.text.lstrip("\ufeff"))
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return None


def _constant_keyword(call: ast.Call, names: Sequence[str], value: bool) -> Optional[ast.keyword]:
    """The call's own keyword argument named in names whose value is exactly the constant True or False; a nested
    call's keywords, a variable or an expression (False or True) do not count."""
    for kw in call.keywords:
        if kw.arg in names and isinstance(kw.value, ast.Constant) and kw.value.value is value:
            return kw
    return None


def nonsecurity_hashes(sf: SourceFile) -> Dict[int, Set[int]]:
    """Line and character columns of weak hashlib calls marked for non-security use."""
    sites: Dict[int, Set[int]] = {}
    if sf.lang != "python" or "usedforsecurity" not in sf.text or "hashlib" not in sf.text:
        return sites
    tree = _python_tree(sf)
    if tree is None:
        return sites
    for call in ast.walk(tree):
        if not (isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute)
                and isinstance(call.func.value, ast.Name) and call.func.value.id == "hashlib"):
            continue
        if call.func.attr == "new":
            named = call.args[0] if call.args else next((k.value for k in call.keywords if k.arg == "name"), None)
            algorithm = named.value if isinstance(named, ast.Constant) else None
        else:
            algorithm = call.func.attr
        if isinstance(algorithm, str) and algorithm.lower() in ("md5", "sha1") and \
                _constant_keyword(call, ("usedforsecurity",), False):
            raw = sf.raw[call.lineno - 1]
            # The syntax tree uses UTF-8 byte offsets and omits the initial byte order mark.
            bom = int(call.lineno == 1 and raw.startswith("\ufeff"))
            column = bom + len(raw[bom:].encode("utf-8")[:call.col_offset].decode("utf-8"))
            sites.setdefault(call.lineno, set()).add(column)
    return sites


def _call_text(code: Sequence[str], i: int, open_col: int, max_lines: int = 8) -> str:
    """The code of a call from its opening parenthesis (line i, column open_col) to the matching one, over at most
    max_lines lines; strings and comments are already blanked in the code view."""
    parts, depth = [], 0
    for k in range(i, min(i + max_lines, len(code))):
        seg = code[k][open_col:] if k == i else code[k]
        for pos, ch in enumerate(seg):
            depth += 1 if ch == "(" else -1 if ch == ")" else 0
            if depth == 0:
                parts.append(seg[:pos + 1])
                return "\n".join(parts)
        parts.append(seg)
    return "\n".join(parts)


def _torch_unsafe_load(sf: SourceFile, rule: Rule) -> List[Finding]:
    """JH106: torch.load(..., weights_only=False). PyTorch's default since 2.6 is the safe loader, which reads
    tensors and plain values only; weights_only=False turns it off on purpose, and the checkpoint is unpickled.
    Read from the syntax tree: each torch.load call's own weights_only keyword set to the constant False. A file
    that does not parse is read line by line, at low confidence."""
    if "weights_only" not in sf.text:
        return []
    hits: List[Tuple[int, int]] = []
    tree = _python_tree(sf)
    if tree is not None:
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "load" \
                    and isinstance(node.func.value, ast.Name) and node.func.value.id == "torch" \
                    and _constant_keyword(node, ("weights_only",), False):
                hits.append((node.lineno, node.col_offset + 1))
    else:
        for i, line in enumerate(sf.code):
            for m in _TORCH_LOAD_RE.finditer(line):
                if _WEIGHTS_ONLY_OFF_RE.search(_call_text(sf.code, i, m.end() - 1)):
                    hits.append((i + 1, m.start() + 1))
    test = "test" in sf.kinds or is_test_path(sf.rel)
    out: List[Finding] = []
    for line_no, col in sorted(set(hits)):
        message = ("torch.load is called with weights_only=False, which turns PyTorch's safe loader off: the file is "
                   "unpickled, so whoever made the checkpoint, or can change it, runs code here when it loads.")
        if test:
            message += " It is in test code, where it usually loads a file the test made itself."
        confidence = "low" if test or tree is None else "medium"
        out.append(make_finding(rule, sf, line_no, column=col, severity="minor" if test else "major",
                                confidence=confidence, message=message))
    return out


@check("dynamic_exec")
def dynamic_exec(sf: SourceFile, rule: Rule) -> List[Finding]:
    """JH102, per call: eval/exec of one constant string with no
    interpolation is not data turned into code; any other call on the line is."""
    pats = jh_needs.held(sf.code).those(_EXEC_PATTERNS.setdefault(rule.id, [re.compile(p) for p in rule.patterns]))
    if not pats:
        return []
    out: List[Finding] = []
    for i, line in enumerate(sf.code):
        raw = sf.nocomment[i] if i < len(sf.nocomment) else line
        test = "test" in sf.kinds or is_test_path(sf.rel)
        for pat in pats:
            if "exec" in pat.pattern and sf.lang != "python":
                continue                    # JS/PHP/Ruby exec() runs a command, not code (JH103's job)
            for m in pat.finditer(line):
                before = line[max(0, m.start() - 200):m.start()]
                if re.search(r"\bdef\s+$", before) or (len(before) == m.start()
                        and re.match(r"^\s*(?:(?:async|static|public|private|protected)\s+)*$", before)
                        and _DECLARES_ONE_RE.match(line, m.start())):
                    continue                # `def exec(self, ...)`, `async eval(expr) {` or `eval(s: string): T;` declares one
                lit = _EXEC_LITERAL_RE.match(raw, m.start())
                if lit and not re.search(r"[$%{}`]|#\{", lit.group(2)):
                    continue
                out.append(make_finding(rule, sf, i + 1, column=m.start() + 1,
                                        severity="minor" if test else None, confidence="low" if test else None))
    return one_a_place(out)


_SERVER_TLS_RE = re.compile(r"\bPROTOCOL_TLS_SERVER\b|\bPurpose\.CLIENT_AUTH\b|\bserver_side\s*=\s*True\b")


def _server_tls_context(code: Sequence[str], i: int) -> bool:
    """True when the setting on line i belongs to a server's TLS context: `X.verify_mode = ...` where X was made as
    a server context above (within 40 lines), or a call on this line with server_side=True."""
    if re.search(r"\bserver_side\s*=\s*True\b", code[i]):
        return True
    m = re.match(r"\s*([A-Za-z_][\w.]*)\.(?:verify_mode|check_hostname)\s*=", code[i])
    if not m:
        return False
    made = re.compile(r"(?:^|[^\w.])%s\s*=\s*[^=\n]*?\b(?:SSLContext|create_default_context)\s*\(" % re.escape(m.group(1)))
    for j in range(i - 1, max(-1, i - 40), -1):
        if made.search(code[j]):
            expr, k = code[j], j                    # the constructor, until its parentheses close
            while expr.count("(") > expr.count(")") and k + 1 < min(i, j + 8):
                k += 1
                expr += " " + code[k]
            return bool(_SERVER_TLS_RE.search(expr))
    return False


# Settings whose key or value is a string, so the code view (strings blanked) cannot see them. Each is read in the
# comment-free text and kept only where everything outside its `key` and `value` groups is code, so the same words
# inside a message or a comment are not taken for the setting. (pattern, languages)
_TLS_TEXT_PATTERNS = (
    # PHP: Guzzle's and Symfony's 'verify', WordPress's 'sslverify', a stream context's 'verify_peer' and
    # 'verify_peer_name'
    (re.compile(r"""(['"])(?P<key>verify|sslverify|verify_peer|verify_peer_name)\1\s{0,4}=>\s{0,4}"""
                r"""(?P<value>false|FALSE|0)\b"""), ("php",)),
    # Node: the variable that turns certificate checks off for the whole process, set to the text '0'
    (re.compile(r"""(?<![\w$])(['"]?)(?P<key>NODE_TLS_REJECT_UNAUTHORIZED)\1\s{0,4}[=:]\s{0,4}(['"])"""
                r"""(?P<value>0)\3"""), ("js", "ts", "vue", "svelte")),
)

# A TLS context that belongs to a server, which does not ask clients for a certificate by default: C and C++
# (OpenSSL, Boost.Asio, Qt) and Ruby (an SSLServer, WEBrick's SSLVerifyClient)
_SERVER_TLS_FILE_RE = re.compile(r"\b(?:TLS|SSLv23|DTLS|TLSv1(?:_[12])?)_server_method\s{0,4}\(|\bSSL_accept\s{0,4}\(|"
                                 r"\bssl::context::(?:tls|sslv23|tlsv1\d?|tlsv1[123])_server\b|"
                                 r"\bstream_base::server\b|\bstartServerEncryption\s{0,4}\(|"
                                 r"\bOpenSSL::SSL::SSLServer\b|\bSSLVerifyClient\b")
# a Swift delegate that evaluates the server's trust, or compares its certificate or key with one it pins
_SWIFT_TRUST_CHECKED_RE = re.compile(r"\bSec(?:TrustEvaluate\w*|CertificateCopyData|TrustCopyKey|TrustCopyPublicKey|"
                                     r"TrustGetCertificateAtIndex|TrustCopyCertificateChain)\s{0,4}\(")


def _text_setting_is_code(code: str, text: str, m: "re.Match[str]") -> bool:
    """True when the match, read in the comment-free text, is code outside its `key` and `value` groups (a string's
    contents are blanked in the code view; its quotes are kept)."""
    inside = set(range(*m.span("key"))) | set(range(*m.span("value")))
    return all(k < len(code) and code[k] == text[k] for k in range(m.start(), m.end()) if k not in inside)


def _empty_method_body(code: Sequence[str], i: int, start: int) -> bool:
    """A Java or Kotlin method declared at line i, column start (a trust manager's checkServerTrusted), whose body
    does nothing: `{}`, `{ }` over lines, `{ return; }`, or Kotlin's `= Unit`. A body that checks anything is not
    empty, and a call has no body."""
    rest = " ".join([code[i][start:]] + list(code[i + 1:i + 8]))
    m = re.match(r"checkServerTrusted\s{0,4}\(", rest)
    if not m:
        return False
    depth, k = 1, m.end()
    while k < len(rest) and depth:                  # past the parameter list
        depth += {"(": 1, ")": -1}.get(rest[k], 0)
        k += 1
    tail = rest[k:]
    if re.match(r"\s{0,8}(?::\s{0,8}Unit\s{0,8})?=\s{0,8}Unit\b", tail):
        return True
    body = re.match(r"\s{0,8}(?::\s{0,8}Unit\s{0,8})?(?:throws\s[\w.,\s]{1,200}?)?\{(.*?)\}", tail, re.S)
    return bool(body) and re.sub(r"\s+", "", body.group(1)) in ("", "return", "return;")


_NAMEOF_RE = re.compile(r"\{\s*nameof\s*\(\s*[\w.]*\Z")


def _named_in_a_text(code: str, kept: str, at: int) -> bool:
    """C#: is what stands at `at` only named, by a `nameof(...)` that a text holds? Such a hole's brace is no code."""
    named = _NAMEOF_RE.search(kept, max(0, at - 200), at)
    return named is not None and code[named.start():named.start() + 1] == " "


@check("tls_verify_disabled")
def tls_verify_disabled(sf: SourceFile, rule: Rule) -> List[Finding]:
    """JH105. `verify=False` is a TLS setting only for HTTP clients; on any
    other call it is that function's own flag (verify a checksum, say)."""
    pats = _TLS_PATTERNS.setdefault(rule.id, [re.compile(p) for p in rule.patterns])
    # a pattern written for one language's syntax carries (?#L:lang,...) and runs only on that language's files
    pats = jh_needs.held(sf.code).those([p for p in pats if "(?#L:" not in p.pattern
                                         or sf.lang in re.search(r"\(\?#L:([\w,]{1,80})\)", p.pattern).group(1).split(",")])
    texts = jh_needs.held(sf.nocomment).those([p for p, langs in _TLS_TEXT_PATTERNS if sf.lang in langs])
    whole = functools.lru_cache(None)(lambda: "\n".join(sf.code))                  # what the file as a whole says is read once
    serves = functools.lru_cache(None)(lambda: _SERVER_TLS_FILE_RE.search(whole()) is not None)
    checked = functools.lru_cache(None)(lambda: _SWIFT_TRUST_CHECKED_RE.search(whole()) is not None)
    out: List[Finding] = []
    for i, line in enumerate(sf.code if pats or texts else ()):
        matches = ((pat, m) for pat in pats for m in pat.finditer(line))
        first = next(matches, None)
        if first is None and not texts:
            continue
        # what the line as a whole says is read once, not for each match on it
        expected = functools.lru_cache(None)(lambda line=line: re.search(
            r"\b(?:expect|assert\w*)\s*\(|\.to[A-Z]\w*\s*\(", line) is not None)
        server = functools.lru_cache(None)(lambda i=i: _server_tls_context(sf.code, i))
        client = functools.lru_cache(None)(lambda line=line: re.search(
            r"(?i)\b\w*(?:sess|client|http)(?:(?!sess|client|http)\w)*\.verify\s*=\s*False", line) is not None)
        refused = functools.lru_cache(None)(lambda i=i: any("onReceivedSslError" in sf.code[j] for j in range(max(0, i - 12), i + 1)))
        callees: Optional[_Callees] = None
        for pat, m in itertools.chain(() if first is None else (first,), matches):       # each one is judged by itself
            if "DangerousAcceptAny" in pat.pattern and _named_in_a_text(line, sf.nocomment[i], m.start()):
                continue                    # $"{nameof(X.DangerousAccept…)}" puts the name into a text
            if "insecure" in pat.pattern and expected():
                continue                    # an expected value in a test (toMatchObject({insecure: true}))
            if ("CERT_NONE" in pat.pattern or "check_hostname" in pat.pattern) and server():
                continue                    # a server not asking clients for certificates: the default, not a hole
            if any(s in pat.pattern for s in ("SSL_VERIFY_NONE", "verify_none", "VerifyNone", "VERIFY_NONE")):
                if serves():
                    continue                # the same: a server's context, which asks no client for a certificate
                if "VERIFY_NONE" in pat.pattern and re.search(
                        r"(?:[=!]=|\b(?:eq|eql|equal|be)\b\s{0,4}\(?|\bassert_equal\s{0,4}\(?)\s{0,4}$",
                        line[max(0, m.start() - 40):m.start()]):
                    continue                # compared with, or expected in a test (eq(VERIFY_NONE)), not set
            if pat.pattern.startswith((r"\bverify\s*=", r"\bverify\s{0,4}:")):
                callees = callees or _Callees(sf.code, i)
                callee = callees.at(m.start())
                if callee is None:
                    if not client():        # `session.verify = False` is the TLS switch of a client object
                        continue
                elif not _HTTP_CALLEE_RE.search(callee):
                    continue
            if "checkServerTrusted" in pat.pattern and not _empty_method_body(sf.code, i, m.start()):
                continue                    # a trust manager that checks, or a call to one
            if "proceed" in pat.pattern and not refused():
                continue                    # Android's SslErrorHandler.proceed() only, in the error handler
            if "useCredential" in pat.pattern and checked():
                continue                    # the delegate evaluates the trust, or pins a certificate, first
            if "badCertificateCallback" in pat.pattern:
                tail = " ".join([line[m.end():m.end() + 400]] + list(sf.code[i + 1:i + 3]))
                if re.match(r"\s{0,8}(?:null\b|\([^()]{0,160}\)\s{0,8}=>\s{0,8}false\b)", tail):
                    continue                # a callback that refuses, or none
                if not re.match(r"\s{0,8}\([^()]{0,160}\)\s{0,8}=>\s{0,8}true\b", tail):
                    # Dart calls it only for a certificate its checks refused: one that accepts some (a pinned
                    # fingerprint, one host) decides for itself what to trust
                    out.append(make_finding(rule, sf, i + 1, column=m.start() + 1, severity="minor",
                                            confidence="medium",
                                            message="A callback of the program's own decides which certificates the "
                                                    "platform's checks refused are accepted anyway. Check what it "
                                                    "accepts."))
                    continue
            if "custom_certificate_verifier" in pat.pattern:
                # rustls: a verifier of the program's own replaces the platform's checks; it may pin a certificate
                # or accept any, which the code of the verifier decides
                out.append(make_finding(rule, sf, i + 1, column=m.start() + 1, severity="minor", confidence="medium",
                                        message="A certificate verifier of the program's own replaces the platform's "
                                                "checks; it may pin a certificate or accept any. Check what it verifies."))
                continue
            out.append(make_finding(rule, sf, i + 1, column=m.start() + 1))
        text = sf.nocomment[i] if texts and i < len(sf.nocomment) else ""
        for m in (m for pat in texts for m in pat.finditer(text)):
            if _text_setting_is_code(line, text, m):
                out.append(make_finding(rule, sf, i + 1, column=m.start() + 1))
    return one_a_place(out)


_SCRIPT_PATH_RE = re.compile(r"(^|/)(scripts?|bin|cli|tools?|examples?|samples?|demos?|migrations?|extra|tasks|hack)/|"
                             r"(^|/)(?:[^/]*[-_.])?(?:migrate|migration|cli|script)(?:[-_.][^/]*)?\.[cm]?[jt]sx?$",
                             re.IGNORECASE)
_DEBUG_HOOKS = {
    "python": (r"\bpdb\.set_trace\s*\(", r"\bbreakpoint\s*\(\s*\)"),
    "ruby": (r"\bbinding\.pry\b",),
    "php": (r"\bdd\s*\(", r"\bvar_dump\s*\("),
    "js": (r"(?<![\w.$])debugger\s*(?:;|$)", r"\bconsole\.log\s*\("),
}


# a JavaScript or TypeScript command-line program: it reads its arguments, sets its exit code, or colours its terminal
# output with chalk. Read in code (process.argv, process.exit) or in the import's string (chalk), never in a comment
_JS_CLI_CODE_RE = re.compile(r"\bprocess\s{0,8}\.\s{0,8}(?:argv\b|exit\s{0,8}\()")
_JS_CHALK_RE = re.compile(r"""\brequire\s{0,8}\(\s{0,8}['"]chalk['"]\s{0,8}\)|\bfrom\s{0,8}['"]chalk['"]|"""
                          r"""\bimport\s{0,8}(?:\(\s{0,8})?['"]chalk['"]""")


# a file that starts a server or declares routes is a service, whatever else it does: a shutdown handler calls
# process.exit too, and console output left in a service is still reported
_JS_SERVICE_CODE_RE = re.compile(r"\.\s{0,8}listen\s{0,8}\(|\bcreateServer\s{0,8}\(|"
                                 r"\b(?:app|router|server)\s{0,8}\.\s{0,8}(?:get|post|put|delete|patch|use)\s{0,8}\(")
_JS_SERVICE_IMPORT_RE = re.compile(r"""(?:\bfrom\s{0,8}|\brequire\s{0,8}\(\s{0,8}|\bimport\s{0,8}\(\s{0,8})"""
                                   r"""['"](?:express|fastify|koa|hono|@nestjs/[\w-]{1,40}|next/server|socket\.io)['"]""")


def _js_command_line_program(sf: SourceFile) -> bool:
    """JH204: a JS/TS file that reads process.argv, calls process.exit or imports chalk is a command-line program,
    whose console output is what it is for; unless it starts a server or declares routes, which makes it a service."""
    code, text = "\n".join(sf.code), "\n".join(sf.nocomment)
    if _JS_SERVICE_CODE_RE.search(code) or _JS_SERVICE_IMPORT_RE.search(text):
        return False
    return bool(_JS_CLI_CODE_RE.search(code) or _JS_CHALK_RE.search(text))


@check("debug_leftover")
def debug_leftover(sf: SourceFile, rule: Rule) -> List[Finding]:
    """JH204. Each language's own debug hooks; console.log only in app code,
    not in CLI scripts, examples, or migrations whose output is the point, nor in a JS/TS command-line program
    (one that reads process.argv, calls process.exit or imports chalk, and neither starts a server nor declares
    routes)."""
    lang = "js" if sf.lang in ("js", "ts", "vue", "svelte") else sf.lang
    pats = _DEBUG_HOOKS.get(lang)
    if not pats or not jh_needs.held(sf.code).those([re.compile(p) for p in pats]):
        return []
    cli = bool(_SCRIPT_PATH_RE.search(sf.rel)) or (sf.raw[:1] and sf.raw[0].startswith("#!")) \
        or "test" in sf.kinds or is_test_path(sf.rel)
    js_cli: Optional[bool] = None                # read once, and only for a file that has console output
    out: List[Finding] = []
    for i, line in enumerate(sf.code):
        starts: Set[int] = set()                 # every debug call on the line, once each (two hooks can match one)
        for p in pats:
            if "console" in p and not cli and js_cli is None and "console" in line:
                js_cli = _js_command_line_program(sf)
                cli = js_cli
            if "console" in p and cli:
                continue
            for m in re.finditer(p, line):
                if "console" in p:
                    # one literal message ("listening on 5000") is logging; dumping values is debugging
                    arg = (sf.nocomment[i] if i < len(sf.nocomment) else line)[m.end():].lstrip()
                    # (each sign in one way: a sign that is no backslash, a backslash with the quote, a backslash by itself; "\\." beside "." read n escapes in 2**n ways)
                    if re.match(r"""(['"`])(?:(?!\1)[^\\\n]|\\\1|\\(?!\1)(?!\n))*\\?\1\s*\)""", arg):
                        continue
                starts.add(m.start())
        for start in sorted(starts):
            if len(out) >= DEBUG_BOUND:          # a pathological file: the rest is counted, never dropped silently
                at = BOUND_DROPPED_AT.setdefault((rule.id, sf.rel), [])
                if len(at) < BOUND_POSITIONS_MAX:
                    at.append((i + 1, start + 1))
                else:
                    BOUND_DROPPED[(rule.id, sf.rel)] = BOUND_DROPPED.get((rule.id, sf.rel), 0) + 1
                continue
            out.append(make_finding(rule, sf, i + 1, column=start + 1))
    return out


@check("dangerous_capability")
def dangerous_capability(sf: SourceFile, rule: Rule) -> List[Finding]:
    """JH414. Flag SYS_ADMIN/NET_ADMIN/SYS_PTRACE/ALL only under `add:`;
    `drop: [ALL]` is the hardened setting, not a risk."""
    out: List[Finding] = []
    section: Optional[Tuple[int, str]] = None        # (indent of the add:/drop: key, which)
    for i, line in enumerate(sf.nocomment):
        if not line.strip():
            continue
        indent = len(line) - len(line.lstrip())
        m = re.match(r"^\s*(add|drop)\s*:\s*(.*)$", line)
        if m:
            section = (indent, m.group(1))
            inline = m.group(2)
            if m.group(1) == "add" and re.search(r"(?i)\b(?:SYS_ADMIN|NET_ADMIN|SYS_PTRACE|ALL)\b", inline):
                out.append(make_finding(rule, sf, i + 1))
            continue
        # a shallower line, or a same-level key, ends the add:/drop: list
        if section and (indent < section[0] or (indent == section[0] and not line.lstrip().startswith("- "))):
            section = None
        if section and section[1] == "add" and re.match(r"(?i)^\s*-\s*['\"]?(?:SYS_ADMIN|NET_ADMIN|SYS_PTRACE|ALL)['\"]?\s*$", line):
            out.append(make_finding(rule, sf, i + 1))
    return out


# --------------------------------------------------------------------------- AI apps, Apps Script, AI gateways, CI

# the line reader's fallback: the option set to the literal True, ending at a comma or the closing parenthesis
_LANGCHAIN_FLAG_RE = re.compile(r"\ballow_dangerous_(code|requests|deserialization)\s*=\s*True\s*(?=[,)])")
_LANGCHAIN_OPTIONS = ("allow_dangerous_code", "allow_dangerous_requests", "allow_dangerous_deserialization")
_LANGCHAIN_WHAT = {
    "code": ("allow_dangerous_code=True lets the model write Python that this program then runs. Text the model reads "
             "(a question, a document, a table cell) can steer that code, and it runs with this program's files, keys "
             "and network."),
    "requests": ("allow_dangerous_requests=True lets the model send GET, POST, PUT, PATCH and DELETE requests to any "
                 "address it chooses, internal services included. Text the model reads can choose the address and "
                 "what is sent."),
    "deserialization": ("allow_dangerous_deserialization=True loads a saved index with pickle: whoever can write or "
                        "replace that file runs code here when it loads."),
}


@check("langchain_dangerous")
def langchain_dangerous(sf: SourceFile, rule: Rule) -> List[Finding]:
    """JH160: a LangChain allow_dangerous_* option set to the constant True, read from the syntax tree (each call's
    own keyword; a nested call, a variable or an expression does not count). A file that does not parse is read
    line by line, at low confidence."""
    if "allow_dangerous_" not in sf.text:
        return []
    hits: List[Tuple[int, int, str]] = []
    tree = _python_tree(sf)
    if tree is not None:
        for node in ast.walk(tree):
            kw = _constant_keyword(node, _LANGCHAIN_OPTIONS, True) if isinstance(node, ast.Call) else None
            if kw:
                hits.append((getattr(kw, "lineno", kw.value.lineno), getattr(kw, "col_offset", 0) + 1,
                             kw.arg[len("allow_dangerous_"):]))
    else:
        for i, line in enumerate(sf.code):
            for m in _LANGCHAIN_FLAG_RE.finditer(line):
                hits.append((i + 1, m.start() + 1, m.group(1)))
    test = "test" in sf.kinds or is_test_path(sf.rel)
    out: List[Finding] = []
    for line_no, col, what in sorted(set(hits)):
        if any(f.line == line_no for f in out):
            continue
        message = _LANGCHAIN_WHAT[what] + (" It is in test code, where the input is usually the test's own."
                                           if test else "")
        out.append(make_finding(rule, sf, line_no, column=col, severity="minor" if test else None,
                                confidence="low" if test or tree is None else None, message=message))
    return out


_DRIVE_ALL = "https://www.googleapis.com/auth/drive"


@check("apps_script_manifest")
def apps_script_manifest(sf: SourceFile, rule: Rule) -> List[Finding]:
    """JH161: an Apps Script manifest (appsscript.json) whose web app takes anonymous requests (webapp.access
    ANYONE_ANONYMOUS). JH162: one that requests the full Drive scope in oauthScopes."""
    data = _settings(sf)
    if data is None:
        return []
    if rule.id == "JH161":
        web = data.get("webapp")
        if not isinstance(web, dict) or web.get("access") != "ANYONE_ANONYMOUS":
            return []
        if web.get("executeAs") == "USER_DEPLOYING":
            message = ("The manifest sets the web app's access to anyone, even without a Google sign-in "
                       "(ANYONE_ANONYMOUS), and runs it as the account that deploys it (USER_DEPLOYING): once it is "
                       "deployed, every caller uses that account's Gmail, Drive and Sheets access, as far as the "
                       "script's scopes reach.")
        else:
            message = None
        return [make_finding(rule, sf, _line_matching(sf, r'"access"\s*:\s*"ANYONE_ANONYMOUS"'), message=message)]
    scopes = data.get("oauthScopes")
    if isinstance(scopes, list) and any(isinstance(s, str) and s.strip() == _DRIVE_ALL for s in scopes):
        return [make_finding(rule, sf, _line_matching(sf, r'"%s/?"' % re.escape(_DRIVE_ALL)))]
    return []


# ------------------------------------------------- YAML keys and values, as a YAML reader decodes them

_YAML_KEY_RE = re.compile(r"""^(\s*)(-\s+)?("[^"]*"\s*|'[^']*'\s*|[^\s#'"\-][^:#]*|-[^\s:#][^:#]*):(?:\s+(\S(?:.*\S)?)?)?\s*$""")
_BLOCK_SCALAR_RE = re.compile(r"[|>]([-+]?)[0-9]?([-+]?)")


def _yaml_scalar(raw: str) -> str:
    """A one-line YAML scalar as a reader decodes it: quotes removed (escapes in double quotes read), a plain
    value cut at a comment."""
    raw = raw.strip()
    if len(raw) >= 2 and raw[0] == raw[-1] == '"':
        import json
        try:
            return json.loads(raw)
        except ValueError:
            return raw[1:-1]
    if len(raw) >= 2 and raw[0] == raw[-1] == "'":
        return raw[1:-1].replace("''", "'")
    return re.split(r"(?<!\s)\s+#", raw, maxsplit=1)[0].strip()


def _yaml_entries(sf: SourceFile) -> Iterator[Tuple[int, str, str, Optional[str], Optional[str]]]:
    """(line, key, decoded value, parent key, sibling name) for each `key: value` line of a YAML file. A block
    scalar (| or >, with its chomping indicator) is joined from the lines below it; the parent is the nearest less
    indented key, and the sibling name is the `name:` of the same list item (Kubernetes env entries)."""
    lines = sf.raw
    stack: List[Tuple[int, str]] = []
    item_name: Dict[int, str] = {}              # indent of a list item's keys -> its name: value
    i = 0
    while i < len(lines):
        m = _YAML_KEY_RE.match(lines[i])
        if not m or lines[i].lstrip().startswith("#"):
            i += 1
            continue
        indent = len(m.group(1)) + (len(m.group(2)) if m.group(2) else 0)
        key = m.group(3).strip()
        if key[:1] in "\"'" and key[-1:] == key[:1]:
            key = key[1:-1]
        raw = m.group(4) or ""
        while stack and stack[-1][0] >= indent:
            stack.pop()
        parent = stack[-1][1] if stack else None
        if m.group(2):
            item_name.pop(indent, None)
        line_no = i + 1
        block = _BLOCK_SCALAR_RE.fullmatch(raw.strip())
        if block:
            body: List[str] = []
            j = i + 1
            while j < len(lines) and (not lines[j].strip() or len(lines[j]) - len(lines[j].lstrip()) > indent):
                body.append(lines[j])
                j += 1
            width = min((len(l) - len(l.lstrip()) for l in body if l.strip()), default=0)
            body = [l[width:] for l in body]
            while body and not body[-1].strip():
                body.pop()
            text = (" ".join(l.strip() for l in body if l.strip()) if raw.strip().startswith(">")
                    else "\n".join(body))
            chomp = block.group(1) or block.group(2)
            value = text if chomp == "-" else text + "\n"
            i = j
        else:
            value = _yaml_scalar(raw)
            i += 1
        if key == "name":
            item_name[indent] = value
        stack.append((indent, key))
        yield line_no, key, value, parent, item_name.get(indent)


def _command_assignments(line: str) -> List[str]:
    """NAME=value words that a shell, env file or Dockerfile ENV line assigns (after export, env, ENV or as the
    first words of a command), with quotes read as the shell reads them."""
    import shlex
    try:
        words = shlex.split(line, comments=True)
    except ValueError:
        return []
    out = []
    for k, word in enumerate(words):
        if "=" in word and re.match(r"[A-Za-z_][A-Za-z0-9_]*=", word) and \
                all(w in ("export", "env", "ENV", "readonly", "declare", "-x") or "=" in w for w in words[:k]):
            out.append(word)
    if len(words) == 3 and words[0] == "ENV" and "=" not in words[1]:
        out.append("%s=%s" % (words[1], words[2]))         # Dockerfile's older ENV NAME value
    return out


_LITELLM_DEFAULT = "sk-1234"
_EXAMPLE_PATH_RE = re.compile(r"(?i)(?:^|/)(?:examples?|samples?|demos?|docs?|cookbooks?|tutorials?)/|"
                              r"[._-](?:example|sample|template|dist)(?:\.[\w]+)?$")


def _litellm_default_lines(sf: SourceFile) -> List[int]:
    """Lines that set LiteLLM's master key to exactly sk-1234: master_key under general_settings in the proxy
    config, or the LITELLM_MASTER_KEY variable (a Compose or Kubernetes environment entry, an env file, a shell
    export, a Dockerfile ENV). Keys are case-sensitive and the whole decoded value must be the default."""
    out: List[int] = []
    if sf.lang == "yaml":
        for line_no, key, value, parent, sibling in _yaml_entries(sf):
            if value == _LITELLM_DEFAULT and ((key == "master_key" and parent == "general_settings")
                                              or key == "LITELLM_MASTER_KEY"
                                              or (key == "value" and sibling == "LITELLM_MASTER_KEY")):
                out.append(line_no)
        for i, line in enumerate(sf.raw):
            item = re.match(r"""^\s*-\s+([^\s#](?:[^#]*[^\s#])?)\s*(?:#.*)?$""", line)
            if item and _yaml_scalar(item.group(1)) == "LITELLM_MASTER_KEY=" + _LITELLM_DEFAULT:
                out.append(i + 1)
    else:
        for i, line in enumerate(sf.raw):
            if "LITELLM_MASTER_KEY" in line and "LITELLM_MASTER_KEY=" + _LITELLM_DEFAULT in _command_assignments(line):
                out.append(i + 1)
    return sorted(set(out))


_COOKIE_SETTERS = frozenset(("set_cookie", "set_signed_cookie"))
_COOKIE_SECURE_SETTING = re.compile(r"(?:SESSION|CSRF|REMEMBER|LANGUAGE)_COOKIE_SECURE")


@check("cookie_not_secure")
def cookie_not_secure(sf: SourceFile, rule: Rule) -> List[Finding]:
    """JH164: a cookie set with secure=False, or a framework's Secure setting for a cookie (Django and Flask's
    SESSION_/CSRF_/REMEMBER_/LANGUAGE_COOKIE_SECURE) set to False, as an assignment, a dictionary entry or a keyword.
    Only the constant False counts: a variable, an expression or a function's default parameter is not reported."""
    if sf.lang != "python" or ("secure" not in sf.text and "SECURE" not in sf.text):
        return []
    tree = _python_tree(sf)
    if tree is None:
        return []
    out: List[Finding] = []
    seen: Set[Tuple[int, int]] = set()

    def is_false(node: Optional[ast.AST]) -> bool:
        return isinstance(node, ast.Constant) and node.value is False

    def setting(node: Optional[ast.AST]) -> Optional[str]:
        name = node.id if isinstance(node, ast.Name) else node.attr if isinstance(node, ast.Attribute) else \
            node.slice.value if isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Constant) else \
            node.value if isinstance(node, ast.Constant) else None
        return name if isinstance(name, str) and _COOKIE_SECURE_SETTING.fullmatch(name) else None

    def add(node: ast.AST, message: str) -> None:
        if (node.lineno, node.col_offset) in seen:
            return
        seen.add((node.lineno, node.col_offset))
        raw = sf.raw[node.lineno - 1] if 0 < node.lineno <= len(sf.raw) else ""
        column = len(raw.encode("utf-8")[:node.col_offset].decode("utf-8", "ignore"))     # the tree counts UTF-8 bytes
        out.append(make_finding(rule, sf, node.lineno, column=column + 1, message=message))

    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            func = node.func
            name = func.attr if isinstance(func, ast.Attribute) else func.id if isinstance(func, ast.Name) else None
            if name in _COOKIE_SETTERS and _constant_keyword(node, ("secure",), False):
                add(node, "This cookie is set with secure=False, so the browser also sends it over plain HTTP.")
            for kw in node.keywords:
                if kw.arg and setting(ast.Constant(kw.arg)) and is_false(kw.value):
                    add(kw, "%s=False: the browser also sends this cookie over plain HTTP." % kw.arg)
        elif isinstance(node, (ast.Assign, ast.AnnAssign)) and is_false(node.value):
            for target in (node.targets if isinstance(node, ast.Assign) else [node.target]):
                name = setting(target)
                if name:
                    add(target, "%s is set to False: the browser also sends this cookie over plain HTTP." % name)
        elif isinstance(node, ast.Dict):
            for key, value in zip(node.keys, node.values):
                name = setting(key)
                if name and is_false(value):
                    add(key, "%s is set to False: the browser also sends this cookie over plain HTTP." % name)
    out.sort(key=lambda f: (f.line, f.column))
    return out


@check("litellm_default_key")
def litellm_default_key(sf: SourceFile, rule: Rule) -> List[Finding]:
    """JH163: the LiteLLM master key set to sk-1234. In an example, a template or test data it is a note."""
    if _LITELLM_DEFAULT not in sf.text:
        return []
    lines = _litellm_default_lines(sf)
    if not lines:
        return []
    if "test" in sf.kinds or is_test_path(sf.rel) or _EXAMPLE_PATH_RE.search(sf.rel):
        return [make_finding(rule, sf, lines[0], severity="minor", confidence="low", message=(
            rule.message + " This file is an example, a template or test data; anything deployed from it as it is "
                           "has this key."))]
    return [make_finding(rule, sf, lines[0])]


def _try_parse_true(value: str) -> bool:
    """What the Actions runner's bool.TryParse reads as true: the word true in any case, white space around it
    allowed; ${{ true }} becomes the string true before the runner reads it."""
    value = value.strip()
    return value.lower() == "true" or bool(re.fullmatch(r"(?i)\$\{\{\s*true\s*\}\}", value))


_GITHUB_ENV_WRITE_RE = re.compile(
    r"""ACTIONS_ALLOW_UNSECURE_COMMANDS=\s*(?i:true)(?=["']|\s*(?:>>|\|)|\s*$)(?:(?!ACTIONS_ALLOW_UNSECURE_COMMANDS=\s*(?i:true)(?=["']|\s*(?:>>|\|)|\s*$))[^\n])*?"""
    r"""(?:>>|\|\s*(?:tee\s+-a|Out-File|Add-Content))(?:(?!>>|\|\s*(?:tee\s+-a|Out-File|Add-Content))[^\n])*?GITHUB_ENV|"""
    r"""(?:Add-Content|Out-File|Set-Content)\b(?:(?!(?:Add-Content|Out-File|Set-Content)\b)[^\n])*?GITHUB_ENV"""
    r"""(?:(?!GITHUB_ENV)[^\n])*?ACTIONS_ALLOW_UNSECURE_COMMANDS=\s*(?i:true)["']""")


@check("gh_unsecure_commands")
def gh_unsecure_commands(sf: SourceFile, rule: Rule) -> List[Finding]:
    """JH433: ACTIONS_ALLOW_UNSECURE_COMMANDS set to a value the runner reads as true (bool.TryParse on the whole
    value), as an entry of an env mapping (workflow, job, step, composite action) or written to $GITHUB_ENV. A line
    that only prints or mentions it does not count."""
    if "github_actions" not in sf.kinds and sf.basename.lower() not in ("action.yml", "action.yaml"):
        return []
    if "ACTIONS_ALLOW_UNSECURE_COMMANDS" not in sf.text:
        return []
    lines = {line_no for line_no, key, value, parent, _ in _yaml_entries(sf)
             if key == "ACTIONS_ALLOW_UNSECURE_COMMANDS" and parent == "env" and _try_parse_true(value)}
    lines |= {i + 1 for i, line in enumerate(sf.nocomment) if _GITHUB_ENV_WRITE_RE.search(line)}
    return [make_finding(rule, sf, n) for n in sorted(lines)]


# the server image only; a registry or mirror may come before it. Every release before 2.2 is affected; 2.2.0rcN and
# v2.2-dev builds are not reported, because which of them carry the fix is not stated.
_GPUSTACK_REF_RE = re.compile(r"^(?:[\w.-]+(?::\d+)?/)*gpustack/gpustack:v?(\d+)\.(\d+)(?![\d])")
_IMAGE_FIELD_RE = re.compile(r"""^\s*(?:-\s+)?image\s*:\s*(\S(?:.*\S)?)\s*$""")
_FROM_RE = re.compile(r"^\s*FROM\s+(?:--\S+\s+)*(\S+)", re.IGNORECASE)
_CONTAINER_CMD_RE = re.compile(r"\b(?:docker|podman)\s+(?:container\s+|image\s+)?(?:run|pull|create)\b")


def _gpustack_old(ref: str) -> bool:
    m = _GPUSTACK_REF_RE.match(ref.strip())
    return bool(m) and (int(m.group(1)), int(m.group(2))) < (2, 2)


@check("gpustack_image")
def gpustack_image(sf: SourceFile, rule: Rule) -> List[Finding]:
    """JH434: a GPUStack server image before 2.2 (CVE-2026-102895, GHSA-gj9m-f8ph-pmhr: affected < 2.2.0) that is
    deployed: a Compose or Kubernetes image field, a Dockerfile FROM, or the image of a docker or podman run, pull
    or create command (continued lines included). Other strings that merely mention the image do not count."""
    if "gpustack/gpustack:" not in sf.text:
        return []
    out: List[Finding] = []
    command = False                                 # inside a docker run continued with a trailing backslash
    for i, line in enumerate(sf.nocomment):
        refs: List[str] = []
        if sf.lang == "docker":
            m = _FROM_RE.match(line)
            refs += [m.group(1)] if m else []
        if sf.lang == "yaml":
            m = _IMAGE_FIELD_RE.match(line)
            refs += [_yaml_scalar(m.group(1))] if m else []
        start = _CONTAINER_CMD_RE.search(line)
        if start or command:
            rest = line[start.end():] if start else line
            refs += [w.strip("\"'") for w in rest.split()]
            command = line.rstrip().endswith("\\")
        if any(_gpustack_old(r) for r in refs):
            out.append(make_finding(rule, sf, i + 1))
    return out
