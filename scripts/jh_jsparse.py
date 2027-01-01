"""Lossless JavaScript lexer and recovering JS/TS/JSX syntax tree for static analysis.

Offsets and columns count Python string characters. Lines start at one, columns
at zero, and end offsets are exclusive. No source code is ever evaluated.
"""
import argparse
import collections
import json
import re
from html.entities import name2codepoint
import sys
import unicodedata


class Token:
    __slots__ = ("kind", "text", "start", "end", "line", "col", "end_line", "pair")

    def __init__(self, kind, text, start, line, col, end_line):
        self.kind = kind
        self.text = text
        self.start = start
        self.end = start + len(text)
        self.line = line
        self.col = col
        self.end_line = end_line
        self.pair = -1

    @property
    def column(self):
        return self.col

    def __repr__(self):
        return "Token(%r, %r, %d, %d)" % (self.kind, self.text, self.line, self.col)


_NL = re.compile(r"\r\n|[\r\n\u2028\u2029]")
_SPACE = re.compile(r"[ \t\v\f\xa0\ufeff\u1680\u2000-\u200a\u202f\u205f\u3000]+")
_WORD = re.compile(r"[a-zA-Z_$][a-zA-Z_$0-9]*")
_UESC = re.compile(r"\\u(?:[0-9a-fA-F]{4}|\{[0-9a-fA-F]+\})")
_NUMBER = re.compile(
    r"0(?:[xX][\da-fA-F_]+|[bB][01_]+|[oO][0-7_]+)n?"
    r"|[0-9][0-9_]*n"
    r"|(?:[0-9][0-9_]*(?:\.[0-9_]*)?|\.[0-9][0-9_]*)(?:[eE][+-]?[0-9][0-9_]*)?",
    re.ASCII)
_OCTAL = re.compile(r"0[0-7]+")
_PUNCT = re.compile(
    r">>>=?|>>=?|<<=?|\*\*=?|&&=?|\|\|=?|\?\?=?|===?|!==?|=>|\+\+|--|"
    r"\?\.(?![0-9])|\.{3}|[+\-*/%<>&|^]=|[{}()[\].;,<>+\-*/%&|^!~?:=@]")
_PUNCT_START = set("><*&|?=!+-./%^")
_KEYWORDS = set("""break case catch class const continue debugger default delete do else
enum export extends false finally for function if import in instanceof new null
return super switch this throw true try typeof var void while with yield let
static await""".split())
_PREFIX = set("""return throw case delete void typeof new in instanceof yield await
else do extends default break continue debugger""".split())
_CONTROL = {"if", "for", "while", "catch", "with", "switch"}
_BLOCK_PREV = {"", ";", "else", "try", "finally", "do", "catch", "static"}
_MOST_FRESH = 16
_ENDS_WITH_ITS_LINE = {"return", "break", "continue", "debugger", "yield"}
_WORD_OPERATORS = {"in", "of", "instanceof", "as", "satisfies", "is", "extends"}
_TYPE_GOES_ON = _WORD_OPERATORS | {":", "!", "|", "&", ".", "=>", "<", ">", "?"}
_TRIVIA = {"comment", "whitespace", "newline"}
_WORDS = {"identifier", "keyword"}
_TEMPLATE_START = {"template_head", "template_no_substitution"}
_TEMPLATE_END = {"template_middle", "template_tail"}
_TAG_NAME = re.compile(r"(?:[^\W\d]|\$)[\w$\u0300-\u036f\u200c\u200d-]*")
_TAG_END = re.compile(r"</\s*([\w$.\-:\u0300-\u036f\u200c\u200d]*)")
_GAP = re.compile(r"[\s\ufeff]+")
_JSX_BREAK = re.compile(r"[<{]")
_STRING_BREAK = {"'": re.compile(r"['\\\r\n]"), '"': re.compile(r'["\\\r\n]')}
_TPL_BREAK = re.compile(r"[\x60\\]|\$\{")
_REGEX_BREAK = re.compile(r"[/\\\[\]\r\n\u2028\u2029]")
_BT = "\x60"


def _id_end(s, i):
    """Includes escapes, combining characters, joiners and Unicode ID_Continue."""
    n = len(s)
    m = _WORD.match(s, i)
    j = m.end() if m else i
    while j < n:
        c = s[j]
        if c == "\\":
            escape = _UESC.match(s, j)
            if not escape:
                break
            j = escape.end()
        elif c.isascii():
            if c in "_$" or c.isalpha() or (j > i and c.isdigit()):
                j += 1
            else:
                break
        elif (c.isidentifier() or unicodedata.category(c) == "Nl" or
              (j > i and (c in "\u200c\u200d" or ("a" + c).isidentifier()))):
            j += 1
        else:
            break
    return j


def _quoted(s, start, quote, template):
    find = _TPL_BREAK.search if template else _STRING_BREAK[quote].search
    pos = start + 1
    while True:
        m = find(s, pos)
        if not m:
            return len(s), False
        i = m.start()
        if s[i] == "\\":
            pos = i + (3 if s.startswith("\r\n", i + 1) else 2)
        elif template or s[i] == quote:
            return m.end(), True
        else:
            return i, False


def _regexp(s, i, failures):
    # A malformed character class may contain many more candidate slashes.
    # Remember failed scanner states so these candidates share suffix work.
    inside = False
    j = i + 1
    visited = []
    while True:
        m = _REGEX_BREAK.search(s, j)
        if not m:
            break
        j = m.end()
        state = -j if inside else j
        if state in failures:
            break
        visited.append(state)
        c = m[0]
        if c == "\\":
            if j == len(s) or s[j] in "\r\n\u2028\u2029":
                break
            j += 1
        elif c == "[":
            inside = True
        elif c == "]":
            inside = False
        elif c == "/":
            if not inside:
                if j < len(s) and (s[j].isalpha() or s[j] in "_$\\"):
                    return _id_end(s, j)
                return j
        else:
            break
    failures.update(visited)
    return 0


def _skip_trivia(s, p, limit=None):
    """Look past spaces and comments between two tokens, without consuming them."""
    if limit is None:
        limit = len(s)
    while p < limit:
        gap = _GAP.match(s, p, limit)
        if gap:
            p = gap.end()
        elif s.startswith("/*", p):
            end = s.find("*/", p + 2, limit)
            if end < 0:
                return limit
            p = end + 2
        elif s.startswith("//", p):
            end = _NL.search(s, p + 2, limit)
            if not end:
                return limit
            p = end.end()
        else:
            break
    return p


def _next_angle(s, start):
    # A comment marker after '>' might be *text*. Never scan past the
    # next possible tag looking for a newline or the end of that comment.
    end = s.find("<", start)
    return end if end >= 0 else len(s)


def _closing_tags(s):
    positions = {}
    for m in _TAG_END.finditer(s):
        if m[1]:
            positions[m[1]] = m.start()
        elif s.startswith(("/*", "//"), m.end()):
            p = _skip_trivia(s, m.end(), _next_angle(s, m.end()))
            name = _TAG_NAME.match(s, p)
            if name:
                positions[name[0]] = m.start()
    return positions


def _jsx_start(s, i, ts, forced, closing, prev):
    """At expression start, inspect a fixed number of significant tokens.

    A comma, default or constraint after the first parameter identifies a
    generic even if a later element has the same name. Inside JSX children
    there is no such ambiguity and this test isn't needed.
    """
    p = _skip_trivia(s, i + 1)
    if s.startswith(">", p):
        return True
    name = _TAG_NAME.match(s, p)
    if not name:
        return False
    p = name.end()
    if s.startswith("/>", p):
        return True
    p = _skip_trivia(s, p)
    if ts:
        if name[0] == "const":
            param = _TAG_NAME.match(s, p)
            if param:
                p = _skip_trivia(s, param.end())
        if s.startswith((",", "="), p):
            return False
        if s.startswith("extends", p) and _id_end(s, p) == p + 7:
            after = _skip_trivia(s, p + 7)
            # 'extends' can itself be a boolean or valued JSX attribute.
            if not s.startswith(("=", ">", "/"), after):
                return False
        if s.startswith(">", p):
            # Function types may use a bare parameter even in TSX. A
            # later </T> is weak evidence next to a typed parameter list
            # in an annotation, e.g. cb: <T>(v: T) => T.
            has_close = closing.get(name[0], -1) >= p
            if not forced and not has_close:
                return False
            if (prev in (":", "|", "&", "<", "extends")
                    or not has_close and prev in ("{", ";", "(", "[", ",", "=>", "?")):
                limit = _next_angle(s, p + 1)
                paren = _skip_trivia(s, p + 1, limit)
                if s.startswith("(", paren):
                    if not has_close:
                        return False
                    param = _skip_trivia(s, paren + 1, limit)
                    end = _id_end(s, param)
                    if end > param and s.startswith((":", "?:"), _skip_trivia(s, end, limit)):
                        return False
    return p < len(s) and (s[p] in ">/{<.:" or _TAG_NAME.match(s, p) is not None)


def _lex(s, keep=True, jsx=None, ts=True, module=None, fresh=(), doubts=None):
    """One pass with an explicit lexical goal stack. pair indexes point forward
    so the parser can skip a group without rescanning its contents.

    A script takes <!-- for the start of a comment, and `await` outside a function for a name; in a module
    both are code. module says which it is; None: a comment, and no name. A line that begins with / or <
    goes on with the statement before it unless that has ended for certain, or `fresh` names its place: then
    it begins another one, with a regular expression or an element (True: every such line does). `doubts` (a
    set) says what was to be decided: "comment", "await", and the places of such lines. See `ways` and `fresh_lines`.
    """
    every = fresh is True
    fresh = () if every else fresh
    out = []
    add = out.append
    n = len(s)
    i = base = 0
    line = 1
    prev = prev2 = prev3 = ""
    prev_kind = last_group = ""
    allow = True
    newline = True
    statement = True
    stack = []
    pending = {}
    # An ordinary function can use await and yield as identifiers. A slash
    # following either name in that context can be division.
    fn_modes = [(0, True, False)]
    signatures = {}
    returns = {}
    type_angles = {}
    cases = {}
    await_name = module is False
    regex_failures = set()
    # The declarations being read, by depth: does this one have no value yet? No operator can follow its
    # name then, so a slash on the next line starts a regular expression.
    bare = {}
    closed = False                  # nothing can go on behind the last token
    was_operand = False             # `async` stood where a value is expected
    mode = "js"
    jsx_returns = []
    jsx_angles = 0
    closing_tags = None
    can_jsx = jsx is not False and (jsx or "</" in s or "/>" in s)
    while i < n:
        start = i
        first = line
        col = i - base
        c = s[i]
        multi = False
        group = ""
        punct = False
        raw = None
        if mode == "text" and c not in "<{":
            m = _JSX_BREAK.search(s, i)
            i = m.start() if m else n
            kind = "jsx_text"
            multi = True
        elif c in " \t\v\f" or (ord(c) >= 128 and _SPACE.match(s, i)):
            i = _SPACE.match(s, i).end()
            kind = "whitespace"
        elif c in "\r\n\u2028\u2029":
            i += 2 if s.startswith("\r\n", i) else 1
            line += 1
            base = i
            kind = "newline"
        elif ((c == "/" and s.startswith("//", i)) or
              (mode == "js" and ((i == 0 and s.startswith("#!", i))
               or (c == "<" and module is not True and s.startswith("<!--", i))
               or (newline and c == "-" and s.startswith("-->", i))))):
            if c == "<" and doubts is not None:
                doubts.add("comment")
            m = _NL.search(s, i)
            i = m.start() if m else n
            kind = "comment"
        elif c == "/" and s.startswith("/*", i):
            j = s.find("*/", i + 2)
            i = j + 2 if j != -1 else n
            kind = "comment" if j != -1 or keep else "invalid"
            multi = True
        elif mode in ("tag", "endtag") and c in "'\"":
            j = s.find(c, i + 1)
            i = j + 1 if j != -1 else n
            kind = "string" if j != -1 else "invalid"
            multi = True
        elif mode == "text" and s.startswith("</", i):
            mode = "endtag"
            i += 2
            kind = "punctuator"
        elif (mode == "tag" or jsx_angles) and c == "/" and s.startswith("/>", i):
            # A missing type-argument close must not change the lexical
            # goal for the rest of the document.
            jsx_angles = 0
            i += 2
            mode, opening = jsx_returns.pop()
            out[opening].pair = len(out)
            kind = "punctuator"
            group = "jsx"
        elif mode in ("tag", "endtag") and c == ">":
            if mode == "endtag":
                mode, opening = jsx_returns.pop()
                out[opening].pair = len(out)
                group = "jsx"
            else:
                mode = "text"
            i += 1
            kind = "punctuator"
        elif mode in ("tag", "endtag") and (m := _TAG_NAME.match(s, i)):
            i = m.end()
            kind = "identifier"
        elif jsx_angles and c == ">":
            jsx_angles -= 1
            if not jsx_angles:
                mode = "tag"
            i += 1
            kind = "punctuator"
        elif (c == _BT or (c == "}" and stack and stack[-1][0] == "template")):
            tail = c == "}"
            if tail:
                _, idx, _ = stack.pop()
                out[idx].pair = len(out)
            i, closed = _quoted(s, i, _BT, True)
            multi = True
            if not closed:
                kind = "invalid" if not keep else ("template_tail" if tail else "template_no_substitution")
            elif s[i - 1] == "{":
                kind = "template_middle" if tail else "template_head"
                stack.append(("template", len(out), ""))
            else:
                kind = "template_tail" if tail else "template_no_substitution"
        elif c in "'\"":
            i, closed = _quoted(s, i, c, False)
            kind = "string" if keep or closed else "invalid"
            multi = True
        elif "0" <= c <= "9" or (c == "." and i + 1 < n and "0" <= s[i + 1] <= "9"):
            i = _NUMBER.match(s, i).end()
            kind = "number"
        elif c == "#" and (j := _id_end(s, i + 1)) > i + 1:
            i = j
            kind = "private"
        elif c.isalpha() or c in "_$\\" or ord(c) >= 128:
            m = _WORD.match(s, i)
            if m and (m.end() == n or (s[m.end()].isascii() and s[m.end()] != "\\")):
                i = m.end()
            else:
                i = _id_end(s, i)
            if i == start:
                i += 1
                kind = "invalid"
            else:
                raw = s[start:i]
                kind = "keyword" if raw in _KEYWORDS else "identifier"
        elif (c == "/" and mode == "js" and last_group != "type_end" and
              (allow or newline and (every or i in fresh or doubts is not None or closed or bare.get(len(stack)) and prev != "let"
                                     or pending.get(len(stack)) == "type"))
              and (j := _regexp(s, i, regex_failures))
              and (allow or every or i in fresh or closed or bare.get(len(stack)) and prev != "let"
                   or pending.get(len(stack)) == "type" or doubts is not None and doubts.add(i))):
            if prev == "await" and len(fn_modes) == 1 and doubts is not None:
                doubts.add("await")
            if not allow:                           # the statement before it is over
                bare.pop(len(stack), None)
                pending.pop(len(stack), None)
            i = j
            kind = "regex"
        else:
            punct = True
            kind = "punctuator"
            if c == "<":
                if jsx_angles or mode == "tag" and prev != "=":
                    # Type arguments on a JSX name use TS tokens, including
                    # nested generic closers, object types and function types.
                    jsx_angles += 1
                    mode = "js"
                elif mode in ("tag", "text") or (mode == "js" and can_jsx
                        and (newline if not allow else pending.get(len(stack)) != "type")
                        and not (prev == "<" and s[i-1] == "<")
                        and not (stack and stack[-1][2] in ("type", "interface"))):
                    if mode == "js" and closing_tags is None:
                        closing_tags = _closing_tags(s)
                    if mode == "js" and not _jsx_start(s, i, ts, jsx, closing_tags, prev):
                        pass
                    elif (mode != "js" or allow or every or i in fresh or closed or bare.get(len(stack)) and prev != "let"
                            or pending.get(len(stack)) == "type"):
                        if mode == "js" and not allow:
                            bare.pop(len(stack), None)
                            pending.pop(len(stack), None)
                        jsx_returns.append((mode, len(out)))
                        mode = "tag"
                    elif doubts is not None:
                        doubts.add(i)
            # In type-aware parsing split angle operators. Expressions join
            # adjacent pieces again, including >>= and nested generic closers.
            if c in "<>" and (not keep and ts or mode != "js" or jsx_angles):
                i += 1
            elif c in _PUNCT_START:
                m = _PUNCT.match(s, i)
                i = m.end() if m else i + 1
            else:
                if c not in "{}()[];,~:@":
                    kind = "invalid"
                i += 1

        if multi:
            for m in _NL.finditer(s, start, i):
                line += 1
                base = m.end()
        if kind in _TRIVIA:
            newline = newline or line != first
            if keep:
                add(Token(kind, s[start:i], start, first, col, line))
            continue

        if raw is None:
            raw = s[start:i]
        idx = len(out)
        # Tag names, attributes and text are not JS words or operators.
        # In particular, a 'class' or 'function' attribute must never start
        # a pending declaration. Only a container switches back to JS.
        if mode != "js" and raw != "{":
            add(Token(kind, raw, start, first, col, line))
            prev = raw
            continue
        if raw in ("var", "let", "const") and prev not in (".", "?.") and not (raw == "const" and prev in ("as", "<") and not newline):
            bare[len(stack)] = True
        elif bare and len(stack) in bare:
            if prev == "let" and (raw not in ("{", "[") if punct else kind not in _WORDS) or raw == "enum" and prev == "const":
                del bare[len(stack)]                    # a name: let(a)
            elif raw in ("=", ","):
                bare[len(stack)] = raw == ","
            elif raw in (";", ")", "]", "}") or newline and not allow and prev not in ("var", "let", "const") and (
                    raw not in _TYPE_GOES_ON if bare[len(stack)] else
                    raw in ("{", "++", "--", "~", "@") or not punct and raw not in _WORD_OPERATORS):
                del bare[len(stack)]
        # A value is expected here, and no statement begins.
        operand = allow and not statement and not (newline and prev in _ENDS_WITH_ITS_LINE)
        if punct:
            # An instantiation or an asserted generic type can end the
            # left operand of division. Track candidate angles separately
            # at each bracket depth so x > /re/ still starts a regex.
            if (ts and raw == "<" and not allow and not jsx_angles
                    and not (s[start-1].isspace() and i < n and s[i].isspace())):
                depth = len(stack)
                type_angles[depth] = type_angles.get(depth, 0) + 1
            elif type_angles:
                if raw in (">", ">>", ">>>"):
                    depth = len(stack)
                    left = type_angles.get(depth, 0) - len(raw)
                    if left >= 0:
                        group = "type_end"
                    if left > 0:
                        type_angles[depth] = left
                    else:
                        type_angles.pop(depth, None)
                elif raw in _ANGLE_STOP or raw in ("?", ":", "="):
                    type_angles.pop(len(stack), None)
            if raw == "(":
                fn = pending.get(len(stack), "")
                if fn.startswith("function"):
                    pending.pop(len(stack))
                    ctx = fn
                elif ((prev in _CONTROL and prev2 not in (".", "?.")) or
                      prev == "await" and prev2 == "for"):
                    ctx = "for" if prev == "for" or prev == "await" else "control"
                else:
                    ctx = "paren"
                    if prev2 in ("async", "*") or prev == "async":
                        signatures[len(stack)] = (prev == "async" or prev2 == "async" or
                                                   prev2 == "*" and prev3 == "async", prev2 == "*")
                stack.append((")", idx, ctx))
            elif raw == "[":
                stack.append(("]", idx, "array"))
            elif raw == "{":
                if mode != "js":
                    ctx = "jsx_" + mode
                    mode = "js"
                elif ts and prev in ("extends", "<", ",", "|", "&") and len(stack) in pending:
                    # A literal constraint or base type is not the body
                    # of the class or interface whose header contains it.
                    ctx = "type"
                elif pending.get(len(stack)) == "type" and newline and not allow:
                    pending.pop(len(stack))             # (the alias is over: a block)
                    ctx = "block"
                elif pending.get(len(stack)) in ("interface", "type"):
                    ctx = pending.pop(len(stack))
                elif stack and stack[-1][2] in ("interface", "type"):
                    ctx = "type"
                elif pending.get(len(stack), "").startswith("class"):
                    ctx = pending.pop(len(stack))
                elif len(stack) in returns and prev not in (":", "|", "&", "<", ",", "=>", "?", "extends"):
                    ctx = returns.pop(len(stack))
                elif prev == ")" and last_group.startswith("function"):
                    ctx = last_group
                elif prev == "=>":
                    ctx = "function_arrow"
                elif (not operand and prev not in ("var", "let", "const")
                      or prev in _BLOCK_PREV or prev == ")"):
                    ctx = "block"
                else:
                    ctx = "object"
                if ctx.startswith("function") or prev == ")" and last_group == "paren":
                    flags = signatures.pop(len(stack), (prev2 == "async", False))
                    fn_modes.append((len(stack) + 1, *flags))
                stack.append(("}", idx, ctx))
            elif raw in (")", "]", "}") and stack and stack[-1][0] == raw:
                pending.pop(len(stack), None)
                signatures.pop(len(stack), None)
                returns.pop(len(stack), None)
                cases.pop(len(stack), None)
                if len(stack) == fn_modes[-1][0]:
                    fn_modes.pop()
                _, opening, group = stack.pop()
                out[opening].pair = idx
                if group.startswith("jsx_"):
                    mode = group[4:]
            elif raw == ";":
                pending.pop(len(stack), None)
                signatures.pop(len(stack), None)
                returns.pop(len(stack), None)
                cases.pop(len(stack), None)
            elif raw == ":" and ts and prev == ")" and last_group.startswith("function"):
                # Preserve declaration vs expression across a return type.
                # The goal after its body decides regex vs division.
                returns[len(stack)] = last_group
            elif raw == "?" and len(stack) in cases:
                cases[len(stack)] += 1
            elif raw == ":" and len(stack) in cases:
                if cases[len(stack)]:
                    cases[len(stack)] -= 1
                else:
                    cases.pop(len(stack))
                    group = "case"
            elif raw == "*" and prev == "function":
                signatures[len(stack)] = (prev2 == "async", True)

        add(Token(kind, raw, start, first, col, line))
        if kind in _WORDS:
            if (ts and prev in ("type", "interface") and prev2 not in (".", "?.", "import")
                    and raw not in ("as", "is", "in", "of", "instanceof", "satisfies")):
                pending[len(stack)] = prev
            elif ((newline and not allow or raw in ("export", "const", "let", "var", "return"))
                  and pending.get(len(stack)) == "type"):
                # A semicolonless alias can end before the next statement.
                pending.pop(len(stack))
            if raw in ("case", "default") and stack and stack[-1][2] == "block" and prev not in (".", "?."):
                cases[len(stack)] = 0
            if raw == "await" and len(fn_modes) == 1 and prev in ("var", "let", "const", "function"):
                await_name = True
            if raw in ("function", "class") and prev not in (".", "?."):
                expr = was_operand if prev == "async" else operand and prev != "default"
                pending[len(stack)] = raw + ("_expr" if expr else "_decl")
                if raw == "function":
                    signatures[len(stack)] = (prev == "async", False)
            allow = (prev not in (".", "?.") and
                     (raw in _PREFIX or (raw == "of" and stack and stack[-1][2] == "for"
                                          and not allow)))
            if raw == "yield" and not fn_modes[-1][2]:
                allow = False
            if raw == "await" and (not fn_modes[-1][1] or len(fn_modes) == 1 and await_name):
                allow = False
        elif group == "jsx":
            allow = False
        elif punct:
            if raw in (")", "}"):
                allow = group in ("control", "for", "block", "class_decl", "function_decl", "function_arrow", "interface")
            elif raw in ("++", "--"):
                allow = allow or newline
            elif raw == "!" and not allow and ts and not newline:
                allow = False
            else:
                allow = raw not in ("]", ".", "?.")
        else:
            allow = kind in ("template_head", "template_middle")
        statement = (group == "case" or raw == ";" or (raw == "{" and stack and stack[-1][2] in
                                     ("block", "function_expr", "function_decl", "function_arrow"))
                     or (raw in ("}", ")") and allow)
                     or (raw in ("else", "do") and prev not in (".", "?."))
                     or (raw == ":" and (not stack or stack[-1][2] == "block")
                         and prev_kind in _WORDS and prev2 in ("", "{", ";", "}")))
        closed = (kind == "string" and prev in ("from", "import") or group == "type"
                  or prev in ("break", "continue") and kind in _WORDS and not newline)
        newline = False
        was_operand = operand and prev != "default"
        prev3, prev2, prev = prev2, prev, raw
        prev_kind = kind
        last_group = group
    if not keep:
        # (an element still open where the text ends: what followed its start was read as its text)
        add(Token("eof_jsx" if mode != "js" or jsx_returns else "eof", "", n, line, n - base, line))
    return out


def ways(doubts):
    """The other ways to read a text of which one reading had these doubts: as a module, and as a script"""
    return (True, False) if "comment" in doubts or "await" in doubts else ()


def fresh_lines(text, typescript=None, jsx=None, module=None):
    """The places of the lines that begin a statement with / or < though only what stands behind them tells: those
    without which a statement had to be given up."""
    fresh = frozenset()
    tried = set()
    tree = parse(text, typescript, jsx, module)
    for _ in range(_MOST_FRESH):
        if "bad" not in tree._fields:
            break
        start, end = tree.bad
        lines = sorted(place for place in tree._fields.get("doubts", ()) if type(place) is int and place not in tried)
        here = [place for place in lines if start <= place < end] or [place for place in lines if place < start][-1:]
        if not here:
            break
        tried.add(here[0])
        other = parse(text, typescript, jsx, module, fresh | {here[0]})
        if "bad" not in other._fields or other.bad[0] > start:
            fresh, tree = fresh | {here[0]}, other
    return fresh


def tokens(text, typescript=None, jsx=None, module=None, fresh=(), doubts=None):
    """Return the lossless token stream, including whitespace and comments. For module, fresh and doubts see _lex."""
    try:
        return _lex(text, jsx=jsx, ts=typescript is not False, module=module, fresh=fresh, doubts=doubts)
    except Exception:
        return [Token("invalid", text, 0, 1, 0, 1 + sum(1 for _ in _NL.finditer(text)))]



# The AST uses ESTree names where possible. Non-overlapping source order is
# significant. E.g. a shorthand property has one value and no separate key.
class Node:
    __slots__ = ("kind", "start", "end", "line", "col", "end_line", "_fields")

    def __init__(self, kind, first, last, _fields=None, **fields):
        self.kind = kind
        self.start = first.start
        self.end = last.end
        self.line = first.line
        self.col = first.col
        self.end_line = last.end_line
        self._fields = fields if _fields is None else _fields

    def __getattr__(self, key):
        try:
            return self._fields[key]
        except (KeyError, TypeError):
            raise AttributeError(key) from None

    def text(self, source):
        return source[self.start:self.end]

    def items(self):
        return self._fields.items()

    def __repr__(self):
        return "%s(%d:%d)" % (self.kind, self.start, self.end)


# Dense chains can contain millions of these two shapes. Avoid allocating
# a dictionary per node. They use exactly the same public Node interface.
class _Identifier(Node):
    __slots__ = ("name",)

    def __init__(self, tok, kind="Identifier"):
        self.kind = kind
        self.start = tok.start
        self.end = tok.end
        self.line = tok.line
        self.col = tok.col
        self.end_line = tok.end_line
        self._fields = ()
        self.name = _decode(tok.text) if "\\" in tok.text else tok.text

    def items(self):
        return (("name", self.name),)


class _Binary(Node):
    __slots__ = ("left", "operator", "right")

    def __init__(self, kind, left, operator, right):
        self.kind = kind
        self.start = left.start
        self.end = right.end
        self.line = left.line
        self.col = left.col
        self.end_line = right.end_line
        self._fields = ()
        self.left = left
        self.operator = operator
        self.right = right

    def items(self):
        return (("left", self.left), ("operator", self.operator), ("right", self.right))


def children(node):
    """Direct children, each once, interleaving quasis and substitutions."""
    if isinstance(node, _Identifier):
        return []
    if isinstance(node, _Binary):
        return [node.left, node.right]
    result = []
    if node.kind == "TemplateLiteral":
        for quasi, expr in zip(node.quasis, node.expressions):
            result.extend((quasi, expr))
        result.append(node.quasis[-1])
        return result
    for v in node._fields.values():
        if isinstance(v, Node):
            result.append(v)
        elif isinstance(v, list):
            result.extend(x for x in v if isinstance(x, Node))
    return result


def walk(node):
    """Pre-order traversal, independent of Python's call stack."""
    pending = [node]
    while pending:
        current = pending.pop()
        yield current
        pending.extend(reversed(children(current)))


_ENTITY = re.compile(r"&(#[0-9]{1,9}|#[xX][0-9a-fA-F]{1,8}|[a-zA-Z][a-zA-Z0-9]{0,9});")
_ESC = re.compile(r"\\(u(?:\{[\da-fA-F]+\}|[\da-fA-F]{4})|x[\da-fA-F]{2}|[0-3][0-7]{0,2}|[4-7][0-7]?|\r\n|.)", re.S)
_SIMPLE = {"b": "\b", "t": "\t", "n": "\n", "r": "\r", "v": "\v", "f": "\f",
           "\r\n": "", "\n": "", "\r": "", "\u2028": "", "\u2029": ""}


def _entity(m):
    """&quot; or &#34; in an element"""
    said = m[1]
    if said[0] != "#":
        return chr(name2codepoint[said]) if said in name2codepoint else "'" if said == "apos" else m[0]
    number = int(said[2:], 16) if said[1] in "xX" else int(said[1:])
    return chr(number) if number <= 0x10ffff else m[0]


def _decode(raw):
    def unescape(m):
        v = m[1]
        if len(v) > 1 and v[0] in "ux":
            digits = v[1:].strip("{}").lstrip("0") or "0"
            if len(digits) <= 6 and int(digits, 16) <= 0x10ffff:
                return chr(int(digits, 16))
            return m[0]
        if v[0] in "01234567":
            return chr(int(v, 8))
        return _SIMPLE.get(v, v)
    return _ESC.sub(unescape, raw) if "\\" in raw else raw


class _Syntax(Exception):
    """A recoverable mismatch, handled by the closest statement list."""


# Smaller than the recursion limit even when each descent requires several
# helper frames. Left-associative operators, postfixes and lists are loops.
# The depth read is a quarter of the recursion limit in force, less a margin
# for the caller's frames (192 at the default limit of 1000), and at most
# _LIMIT: about 150 functions handed to calls inside each other.
_LIMIT = 800
_ASSIGN = set("= += -= *= /= %= **= <<= >>= >>>= &= ^= |= &&= ||= ??=".split())
_PREC = {op: 2 for op in _ASSIGN}
for _level, _ops in enumerate((",", "", "?", "|| ??", "&&", "|", "^", "&",
                               "== != === !==", "< > <= >= in instanceof as satisfies",
                               "<< >> >>>", "+ -", "* / %", "**"), 1):
    for _op in _ops.split():
        _PREC[_op] = _level
_UNARY = {"delete", "void", "typeof", "+", "-", "!", "~"}
_UPDATE = {"++", "--"}
_LITERALS = {"true": True, "false": False, "null": None}
_VALUES = {"number", "string", "regex"}
_INVALID_EXPR = set("""if else throw return break continue debugger with for switch case
default do while try catch finally export var const extends in instanceof""".split())
_MODS = {"public", "private", "protected", "override", "readonly", "abstract",
         "declare", "static", "accessor", "async", "get", "set"}
_TYPE_WORDS = _WORDS | {"string", "number", "template_head", "template_no_substitution"}
_TYPE_PREFIX = {"keyof", "readonly", "infer", "unique", "typeof", "asserts", "abstract", "new"}
_ANGLE_STOP = {"", ";", ")", "]", "}", "/>", "</", "&&", "||", "==", "===", "!=", "!==",
               "*", "/", "%", "++", "--", "+", "**", "??", "?.", "!"}


def _starts_expression(t):
    return (t.kind in _WORDS and t.text not in _INVALID_EXPR
            or t.kind in _VALUES or t.kind in _TEMPLATE_START
            or t.text in ("(", "[", "{", "+", "-", "!", "~", "++", "--", "<", "@"))


def _pattern(target):
    """Convert cover grammar nodes into patterns, without revisiting members."""
    todo = [target]
    while todo:
        node = todo.pop()
        if node is None:
            continue
        k = node.kind
        if k == "ObjectExpression":
            node.kind = "ObjectPattern"
            todo.extend(node.properties)
        elif k == "ArrayExpression":
            node.kind = "ArrayPattern"
            todo.extend(node.elements)
        elif k == "SpreadElement":
            node.kind = "RestElement"
            todo.append(node.argument)
        elif k == "AssignmentExpression" and node.operator == "=":
            node.kind = "AssignmentPattern"
            todo.append(node.left)
        elif k == "Property":
            todo.append(node.value)
        elif k == "ParenthesizedExpression":
            todo.append(node.expression)
    return target


class _Parser:
    def __init__(self, text, typescript, jsx, module=None, fresh=()):
        self.s = text
        # A switch can use three helper frames per level. A type scan at
        # the innermost level can then use one more bounded stack.
        self.limit = min(_LIMIT, max(1, (sys.getrecursionlimit() - 232) // 4))
        self.stopped = 0        # times the depth limit cut something short (see parse)
        self.ran_off = 0        # statements given up because the text ended inside them (see parse)
        self.bad = []           # where a statement was given up for any reason
        self.ts = typescript is not False
        self.auto = typescript is None
        self.jsx = jsx
        self.only_jsx = jsx is True
        self.module = module
        self.doubts = set()
        self.t = _lex(text, False, jsx, self.ts, module, fresh, self.doubts)
        if jsx is None and ("</" in text or "/>" in text):
            # Only a genuine, paired opening tag selects JSX in automatic
            # mode. Strings, comparisons and regular expressions don't.
            if any(t.text == "<" and t.pair >= 0 for t in self.t):
                self.jsx = True
        self.i = 0
        self.angles = {}
        self.arrow_returns = {}
        self.followed = {}
        self.last_arrow = -1    # the last (a) => of the type that was scanned
        self.in_async = False
        self.await_name = module is False
        self.generator = False
        self.top = True

    def peek(self, n=0):
        p = self.i + n
        return self.t[p].text if p < len(self.t) else ""

    def take(self):
        t = self.t[self.i]
        if not t.text:
            raise _Syntax("unexpected end")
        self.i += 1
        return t

    def eat(self, value):
        if self.t[self.i].text != value:
            return False
        self.i += 1
        return True

    def need(self, value):
        if not self.eat(value):
            raise _Syntax("expected " + value)

    def brk(self, ahead=0):
        p = self.i + ahead
        return p < len(self.t) and self.t[p].line > self.t[p - 1].end_line

    def semi(self):
        if not self.eat(";") and self.peek() not in ("", "}") and not self.brk():
            raise _Syntax("expected statement end")

    def node(self, kind, first, **fields):
        # Reuse the field dictionary instead of expanding and copying it
        # through a second **kwargs call for every syntax node.
        return Node(kind, first, self.t[self.i - 1], fields)

    def ident(self, private=False):
        t = self.t[self.i]
        if t.kind in _WORDS:
            self.i += 1
            return _Identifier(t)
        if private and t.kind == "private":
            self.i += 1
            return Node("PrivateIdentifier", t, t, name=t.text[1:])
        raise _Syntax("expected identifier")

    def literal(self):
        t = self.take()
        raw = t.text
        if t.kind == "string":
            value = _decode(raw[1:-1])
        elif t.kind == "regex":
            p = raw.rfind("/")
            return Node("RegExpLiteral", t, t, raw=raw, pattern=raw[1:p], flags=raw[p+1:])
        elif t.kind == "number":
            value = raw
            if len(raw) < 100 and not raw.endswith("n"):
                try:
                    value = int(raw, 8 if _OCTAL.fullmatch(raw) else 0)
                except ValueError:
                    try:
                        x = float(raw)
                        if x != float("inf"):
                            value = x
                    except ValueError:
                        pass
        elif raw in _LITERALS:
            value = _LITERALS[raw]
        else:
            raise _Syntax("expected literal")
        return Node("Literal", t, t, raw=raw, value=value)

    def group_end(self, i):
        t = self.t
        p = t[i].pair
        if p < 0:
            raise _Syntax("unclosed group")
        if t[i].kind == "template_head":
            while t[p].kind == "template_middle":
                p = t[p].pair
                if p < 0:
                    raise _Syntax("unclosed template")
        return p + 1

    def deep(self):
        self.stopped += 1
        first = self.t[self.i]
        if first.pair < 0:
            raise _Syntax("nesting limit")
        self.i = self.group_end(self.i)
        return self.node("Unknown", first, reason="nesting limit")

    def recover(self, start, reason):
        # Jump entire matched groups. An unmatched opener must not swallow
        # the rest of the file. Leave a surrounding block close for its owner.
        t = self.t
        # Do not restart on a line break in an already parsed substatement.
        # For example, deeply nested 'do' blocks missing their trailing
        # 'while' must not parse each inner block a second time.
        consumed = self.i
        p = start
        while t[p].text:
            tok = t[p]
            if p > start and p >= consumed and (tok.text == "}" or
                              (tok.line > t[p-1].end_line and tok.text not in
                               (".", "?.", "(", "[", "+", "-", ",", "=>", ":", "?"))):
                break
            if tok.pair >= 0:
                p = tok.pair + 1
                while p < len(t) and t[p-1].kind == "template_middle" and t[p-1].pair >= 0:
                    p = t[p-1].pair + 1
                if tok.text == "{" and p >= consumed and (t[p].text in ("", "}") or
                                                      t[p].text in ("let", "const", "var", "function", "class")):
                    break
            else:
                p += 1
            if tok.text == ";" and p >= consumed:
                break
        self.i = p
        node = self.node("Unknown", t[start], reason=reason)
        self.bad.append((node.start, node.end))
        return node

    def angles_end(self, start):
        """Memoise every opener in the attempted scan, including failures.

        One forward pass per as-yet unseen region. A chain of failed '<'
        guesses consequently costs one scan in total. No recursive guesses.
        """
        cached = self.angles
        if start in cached:
            return cached[start]
        t = self.t
        opened = [start]
        p = start + 1
        while True:
            tok = t[p]
            s = tok.text
            if s in _ANGLE_STOP or tok.kind in _TEMPLATE_END or tok.kind == "invalid":
                break
            if tok.pair >= 0:
                p = self.group_end(p)
                continue
            if s == "<":
                if p in cached:
                    if cached[p] < 0:
                        break
                    p = cached[p]
                    continue
                opened.append(p)
            elif s == ">":
                opener = opened.pop()
                cached[opener] = p + 1
                if not opened:
                    return p + 1
            elif s in ("(", "[", "{"):
                break
            p += 1
        for pos in opened:
            cached[pos] = -1
        return -1

    def type_args_end(self, i):
        if self.auto and self.t[i-1].end < self.t[i].start and self.t[i+1].start > self.t[i].end:
            # In otherwise ambiguous, spaced comparison chains prefer JS.
            return -1
        end = self.angles_end(i)
        if end < 0 or end == i + 2:
            return -1
        nxt = self.t[end]
        if (nxt.text != "(" and nxt.kind not in _TEMPLATE_START and (self.auto or nxt.line == self.t[end-1].end_line)
                and (nxt.text in ("<", ">", "+", "-", "=") or _starts_expression(nxt))):
            return -1
        # A balanced pair alone doesn't make "b - c" in a<b - c>(d)
        # a type. Nested angle lists are already indexed by angles_end.
        p = i + 1
        try:
            while p < end - 1:
                p = self.type_end(p)
                if p == end - 1:
                    return end
                if p > end - 1 or self.t[p].text != ",":
                    return -1
                p += 1
            return end
        except _Syntax:
            return -1

    def type_node(self, end):
        first = self.t[self.i]
        if end <= self.i:
            raise _Syntax("expected type")
        self.i = end
        return self.node("Type", first)

    def generic(self):
        if self.ts and self.peek() == "<":
            return self.type_node(self.angles_end(self.i))
        return None

    def type_end(self, p, d=0, conditional=True):
        """Scan a TypeScript type by its outer grammar. Balanced interiors
        (tuples, mapped types, function parameters, etc.) remain opaque.
        """
        if d >= self.limit:
            self.stopped += 1
            raise _Syntax("type nesting limit")
        t = self.t
        if t[p].text in ("|", "&"):
            p += 1
        while True:
            inferred = False
            while t[p].text in _TYPE_PREFIX and (t[p+1].kind in _TYPE_WORDS or
                                                  t[p+1].text in ("(", "{", "[", "<", "-")):
                inferred = t[p].text == "infer"
                p += 1
            if t[p].text == "<":
                p = self.angles_end(p)
                if p < 0:
                    raise _Syntax("expected type parameters")
            if t[p].text == "-":
                p += 1
            tok = t[p]
            if tok.text in ("(", "{", "[") or tok.kind == "template_head":
                begin = p + 1
                p = self.group_end(p)
                if tok.text == "(" and t[p].text == "=>" and self.holds_parameters(begin):
                    if t[p-2] is not tok:
                        self.last_arrow = p
                    return self.type_end(p+1, d+1)
            elif tok.kind in _WORDS or tok.kind in ("number", "string", "template_no_substitution"):
                p += 1
                if tok.text == "import" and t[p].text == "(":
                    p = self.group_end(p)
            else:
                raise _Syntax("expected type")
            while True:
                s = t[p].text
                if s == "." and t[p+1].kind in _WORDS:
                    p += 2
                elif s == "[" and t[p].line == t[p-1].end_line:
                    p = self.group_end(p)
                elif (s == "<" and t[p].line == t[p-1].end_line and (t[p-1].kind in _WORDS or tok.text == "import")
                      and self.angles_end(p) > 0):
                    p = self.angles_end(p)
                else:
                    break
            if inferred and not conditional and t[p].text == "extends" and t[p].line == t[p-1].end_line:
                p = self.type_end(p+1, d+1, False)      # A extends infer B extends C ? ...: that is what B has to be
            if t[p].text not in ("|", "&"):
                break
            p += 1
        if t[p].text == "is" and t[p].line == t[p-1].end_line:
            return self.type_end(p+1, d+1)
        if conditional and t[p].text == "extends" and t[p].line == t[p-1].end_line:
            p = self.type_end(p+1, d+1, False)
            if t[p].text != "?":
                raise _Syntax("expected conditional type")
            p = self.type_end(p+1, d+1)
            if t[p].text != ":":
                raise _Syntax("expected type alternative")
            return self.type_end(p+1, d+1)
        return p

    def holds_parameters(self, p):
        """(a, b) => c, but not ((a)) => c: does a parameter begin here?"""
        t = self.t
        while t[p].text in _MODS and t[p+1].kind in _WORDS:
            p += 1
        if t[p].text in (")", "..."):
            return True
        if t[p].text not in ("[", "{") and t[p].kind not in _WORDS:
            return False
        return t[t[p].pair + 1 if t[p].text in ("[", "{") else p + 1].text in (":", ",", "?", "=", ")")

    def annotation(self):
        if self.ts and self.eat(":"):
            return self.type_node(self.type_end(self.i))
        return None


    def arrow_at(self, i, consequent=False):
        t = self.t
        if t[i].text == "<":
            if not self.ts or t[i].pair >= 0:
                return False
            if self.only_jsx:
                # This check also applies after 'async', where the lexer
                # otherwise sees a possible generic call, and to incomplete
                # elements with no paired closing tag.
                name = i + 1 + (t[i+1].text == "const")
                if t[name].kind not in _WORDS or t[name+1].text not in (",", "extends", "="):
                    return False
            i = self.angles_end(i)
            if i < 0 or t[i].text != "(":
                return False
        if t[i].text == "(":
            param = i + 1
            end = t[i].pair
            if end < 0:
                return False
            i = end + 1
            if self.ts and t[i].text == ":":
                pattern = t[param]
                after = pattern.pair + 1 if pattern.pair >= 0 else param + 1
                if (pattern.text not in (")", "...", "@") and t[after].text != ":"
                        and not (t[after].text == "?" and t[after+1].text in (":", ",", ")"))
                        # In 'q ? (x) : y => z' the colon belongs to the
                        # conditional, unless another one follows. Empty, rest or
                        # typed parameters can't instead form a parenthesised
                        # expression.
                        and (consequent and not self.is_followed(param - 1) or t[after].text not in (",", ")", "=")
                             or pattern.kind not in _WORDS and pattern.text not in ("{", "["))):
                    return False
                colon = i
                start = i + 1
                self.last_arrow = -1
                try:
                    i = self.type_end(start)
                except _Syntax:
                    i = -1
                if i < 0 or t[i].text != "=>":
                    # A parenthesised return type can itself look like the
                    # start of a function type: (a): b is (c | d) => e
                    if self.last_arrow < 0:
                        return False
                    i = self.last_arrow
                if t[i].text == "=>":
                    self.arrow_returns[colon] = i
        elif t[i].kind in _WORDS:
            i += 1
        else:
            return False
        return t[i].text == "=>" and t[i].line == t[i-1].end_line

    def is_followed(self, at):
        """q ? (x): y => z : w. Does a ':' stand behind the function that begins there?"""
        if at not in self.followed:
            self.followed[at] = True            # (as long as it is tried)
            before, bad, ran_off, stopped = self.i, len(self.bad), self.ran_off, self.stopped
            modes = self.in_async, self.generator, self.top, self.await_name
            self.i = at
            try:
                self.expr(self.limit // 2, 2, consequent=True)
                self.followed[at] = self.peek() == ":"
            except _Syntax:
                self.followed[at] = False
            self.i, self.ran_off, self.stopped = before, ran_off, stopped
            del self.bad[bad:]
            self.in_async, self.generator, self.top, self.await_name = modes
        return self.followed[at]

    def arrow(self, d, async_, no_in, consequent=False):
        first = self.t[self.i]
        if async_:
            self.i += 1
        tp = self.generic()
        params = self.params(d+1) if self.peek() == "(" else [self.ident()]
        ret = None
        if self.i in self.arrow_returns:
            end = self.arrow_returns[self.i]
            self.need(":")
            ret = self.type_node(end)
        if self.brk():
            raise _Syntax("newline before arrow")
        self.need("=>")
        old = self.in_async, self.generator, self.top
        self.in_async, self.generator, self.top = async_, False, False
        try:
            body = (self.block(d+1) if self.peek() == "{"
                    else self.expr(d+1, 2, no_in, consequent))
        finally:
            self.in_async, self.generator, self.top = old
        return self.node("ArrowFunctionExpression", first, async_=async_, type_parameters=tp,
                         params=params, return_type=ret, body=body)

    def expr(self, d, minimum=1, no_in=False, consequent=False):
        if d >= self.limit:
            # At the boundary a sibling leaf needs no further descent. Keep
            # it so a deep container following it can be skipped on its own.
            tok = self.t[self.i]
            if self.peek(1) in ("", ",", "}", "]", ")", ";"):
                if tok.kind in _VALUES or tok.text in _LITERALS:
                    return self.literal()
                if tok.kind == "identifier":
                    return self.ident()
            return self.deep()
        t = self.t
        first = t[self.i]
        v = first.text
        if minimum <= 2 and (first.kind in _WORDS or v in ("(", "<")):
            if v == "async" and not self.brk(1) and self.arrow_at(self.i+1, consequent):
                left = self.arrow(d, True, no_in, consequent)
                if self.peek() != ",":
                    return left
            elif ((v in ("(", "<") or t[self.i+1].text == "=>") and self.arrow_at(self.i, consequent)):
                left = self.arrow(d, False, no_in, consequent)
                if self.peek() != ",":
                    return left
            elif v == "yield" and self.generator:
                self.i += 1
                arg = None
                delegate = False
                if not self.brk() and (_starts_expression(t[self.i]) or self.peek() == "*"):
                    delegate = self.eat("*")
                    arg = self.expr(d+1, 2, no_in)
                left = self.node("YieldExpression", first, delegate=delegate, argument=arg)
                if arg is None and self.brk() and self.peek() != ",":
                    return left
            else:
                left = None
        else:
            left = None
        if left is None:
            if v in _UNARY or v in _UPDATE:
                self.i += 1
                arg = self.expr(d+1, 15, no_in)
                left = self.node("UpdateExpression" if v in _UPDATE else "UnaryExpression",
                                 first, operator=v, prefix=True, argument=arg)
            elif v == "await" and (self.in_async or
                                   (self.top and not self.await_name and _starts_expression(t[self.i+1])
                                    and (self.module or self.peek(1) not in ("++", "--", "+", "-")))):
                if self.module is None and not self.in_async and self.brk(1):
                    self.doubts.add("await")        # (or a name, and another statement)
                self.i += 1
                left = self.node("AwaitExpression", first, argument=self.expr(d+1, 15, no_in))
            elif v == "<" and first.pair < 0 and self.ts and self.jsx is not True:
                typ = self.generic()
                left = self.node("TypeAssertion", first, type_annotation=typ,
                                 expression=self.expr(d+1, 15, no_in))
            else:
                left = self.primary(d)
                if self.peek() in (".", "?.", "(", "[", "!", "<") or t[self.i].kind in _TEMPLATE_START:
                    left = self.postfix(left, d, minimum >= 19)
                if minimum < 19 and t[self.i].text in _UPDATE and not self.brk():
                    left = self.node("UpdateExpression", first, operator=self.take().text,
                                     prefix=False, argument=left)
        if minimum > 14:
            return left
        while True:
            tok = t[self.i]
            op = tok.text
            if op in ("<", ">") and t[self.i+1].start == tok.end and t[self.i+1].text in (op, "="):
                op = _PUNCT.match(self.s, tok.start)[0]
            prec = _PREC.get(op, 0)
            if prec < minimum or (no_in and op == "in") or op == "<" and tok.pair >= 0:     # (an element: another statement)
                return left
            if op in ("as", "satisfies"):
                if not self.ts or self.brk():
                    return left
                self.i += 1
                typ = self.type_node(self.type_end(self.i))
                left = self.node("AsExpression" if op == "as" else "SatisfiesExpression",
                                 first, expression=left, type_annotation=typ)
                if self.peek() == "!" and not self.brk():
                    left = self.postfix(left, d)
                continue
            self.i += len(op) if op != tok.text else 1
            if op == ",":
                items = [left, self.expr(d+1, 2, no_in)]
                while self.eat(","):
                    items.append(self.expr(d+1, 2, no_in))
                left = self.node("SequenceExpression", first, expressions=items)
            elif op == "?":
                yes = self.expr(d+1, 2, consequent=True)
                self.need(":")
                no = self.expr(d+1, 2, no_in)
                left = self.node("ConditionalExpression", first, test=left,
                                 consequent=yes, alternate=no)
            elif prec == 2:
                if op == "=":
                    _pattern(left)
                right = self.expr(d+1, 2, no_in)
                left = _Binary("AssignmentExpression", left, op, right)
            else:
                right = self.expr(d+1, prec if op == "**" else prec + 1, no_in)
                left = _Binary("LogicalExpression" if op in ("||", "&&", "??") else "BinaryExpression",
                               left, op, right)

    def primary(self, d):
        first = self.t[self.i]
        v = first.text
        k = first.kind
        if v == "(":
            self.i += 1
            exp = self.expr(d+1)
            self.need(")")
            return self.node("ParenthesizedExpression", first, expression=exp)
        if v == "{":
            return self.obj(d+1)
        if v == "[":
            return self.array(d+1)
        if k in _VALUES or v in _LITERALS:
            return self.literal()
        if k in _TEMPLATE_START:
            return self.template(d+1)
        if v == "<" and self.jsx is not False:
            return self.jsx_element(d+1)
        if v in ("this", "super"):
            self.i += 1
            return self.node("ThisExpression" if v == "this" else "Super", first)
        if v == "function" or (v == "async" and self.peek(1) == "function" and not self.brk(1)):
            return self.function(d+1, False)
        if v in ("class", "@"):
            decorators = self.decorators(d+1)
            return self.class_(d+1, False, first, decorators, [])
        if v in ("new", "import"):
            self.i += 1
            if self.eat("."):
                prop = self.ident()
                return self.node("MetaProperty", first, meta=_Identifier(first), property=prop)
            if v == "import":
                args = self.arguments(d+1)
                if not args:
                    raise _Syntax("missing import source")
                return self.node("ImportExpression", first, source=args[0], options=args[1:])
            callee = self.expr(d+1, 19)
            tp = self.generic() if self.ts and self.peek() == "<" and self.type_args_end(self.i) > 0 else None
            args = self.arguments(d+1) if self.peek() == "(" else None
            return self.node("NewExpression", first, callee=callee, type_arguments=tp, arguments=args)
        if v in _INVALID_EXPR:
            raise _Syntax("unexpected " + v)
        return self.ident(True)

    def postfix(self, left, d, constructor=False, decorator=False):
        t = self.t
        chain = False
        while True:
            op = t[self.i].text
            if self.ts and op == "!" and not self.brk():
                self.i += 1
                left = self.node("NonNullExpression", left, expression=left)
                continue
            optional = op == "?."
            if optional:
                chain = True
                self.i += 1
                op = t[self.i].text
            if op == "." or (optional and op not in ("[", "(", "<")):
                if not optional:
                    self.i += 1
                prop = self.ident(True)
                left = self.node("MemberExpression", left, object=left, property=prop,
                                 computed=False, optional=optional)
                continue
            if op == "[":
                if decorator and not optional:
                    break
                self.i += 1
                prop = self.expr(d+1)
                self.need("]")
                left = self.node("MemberExpression", left, object=left, property=prop,
                                 computed=True, optional=optional)
                continue
            tp = None
            if self.ts and op == "<" and t[self.i].pair < 0 and not constructor:
                end = self.type_args_end(self.i)
                if end < 0:
                    if optional:
                        raise _Syntax("expected optional call")
                    break
                tp = self.type_node(end)
                op = t[self.i].text
            if op == "(" and not constructor:
                args = self.arguments(d+1)
                left = self.node("CallExpression", left, callee=left, type_arguments=tp,
                                 arguments=args, optional=optional)
            elif t[self.i].kind in _TEMPLATE_START:
                if chain:
                    raise _Syntax("optional chain cannot tag a template")
                quasi = self.template(d+1)
                left = self.node("TaggedTemplateExpression", left, tag=left, type_arguments=tp, quasi=quasi)
            elif tp is not None and not optional:
                left = self.node("InstantiationExpression", left, expression=left, type_arguments=tp)
            elif optional:
                raise _Syntax("invalid optional chain")
            else:
                break
        return left

    def spread(self, d):
        first = self.t[self.i]
        if self.eat("..."):
            return self.node("SpreadElement", first, argument=self.expr(d+1, 2))
        return self.expr(d+1, 2)

    def arguments(self, d):
        self.need("(")
        args = []
        while self.peek() != ")":
            args.append(self.spread(d))
            if not self.eat(","):
                break
        self.need(")")
        return args

    def array(self, d):
        first = self.take()
        elements = []
        while self.peek() != "]":
            if self.eat(","):
                elements.append(None)
                continue
            elements.append(self.spread(d))
            if not self.eat(","):
                break
        self.need("]")
        return self.node("ArrayExpression", first, elements=elements)

    def template(self, d):
        first = self.t[self.i]
        quasis = []
        expressions = []
        while True:
            t = self.take()
            tail = t.kind in ("template_no_substitution", "template_tail")
            raw = t.text[1:-1] if tail else t.text[1:-2]
            quasis.append(Node("TemplateElement", t, t, raw=raw, tail=tail))
            if tail:
                break
            expressions.append(self.expr(d+1))
            if self.t[self.i].kind not in _TEMPLATE_END:
                raise _Syntax("expected template continuation")
        return self.node("TemplateLiteral", first, quasis=quasis, expressions=expressions)

    def jsx_name(self):
        tok = self.t[self.i]
        if tok.kind not in _WORDS:
            raise _Syntax("expected JSX name")
        self.i += 1
        name = _Identifier(tok, "JSXIdentifier")
        while self.t[self.i].text in (".", ":"):
            sep = self.take().text
            next_part = self.take()
            if next_part.kind not in _WORDS:
                raise _Syntax("expected JSX name segment")
            part = _Identifier(next_part, "JSXIdentifier")
            name = self.node("JSXMemberExpression" if sep == "." else "JSXNamespacedName",
                             tok, object=name, property=part)
        return name

    def jsx_container(self, d, attr=False):
        first = self.take()
        spread = self.eat("...")
        value = self.expr(d+1) if self.peek() != "}" else None
        self.need("}")
        kind = ("JSXSpreadAttribute" if attr else "JSXSpreadChild") if spread else "JSXExpressionContainer"
        return self.node(kind, first, expression=value)

    def jsx_element(self, d):
        if d >= self.limit:
            return self.deep()
        t = self.t
        first = self.take()
        name_start = self.i
        fragment = t[self.i].text == ">"
        name = None if fragment else self.jsx_name()
        name_end = self.i
        tp = self.generic() if t[self.i].text == "<" else None
        attrs = []
        while t[self.i].text not in ("/>", ">"):
            start = t[self.i]
            if start.text == "{":
                attrs.append(self.jsx_container(d, True))
                continue
            key = self.jsx_name()
            value = None
            if self.eat("="):
                tok = t[self.i]
                if tok.text == "{":
                    value = self.jsx_container(d)
                elif tok.text == "<":
                    value = self.jsx_element(d+1)
                elif tok.kind == "string":
                    # Backslashes in quoted JSX attributes are literal.
                    self.i += 1
                    value = Node("Literal", tok, tok, raw=tok.text, value=_ENTITY.sub(_entity, tok.text[1:-1]))
                else:
                    raise _Syntax("expected JSX attribute value")
            attrs.append(self.node("JSXAttribute", start, name=key, value=value))
        single = t[self.i].text == "/>"
        self.i += 1
        opening = self.node("JSXOpeningFragment" if fragment else "JSXOpeningElement", first,
                            name=name, type_arguments=tp, attributes=attrs, self_closing=single)
        kids = []
        closing = None
        if not single:
            while True:
                tok = t[self.i]
                if tok.kind == "jsx_text":
                    self.i += 1
                    kids.append(Node("JSXText", tok, tok, value=tok.text))
                elif tok.text == "</":
                    break
                elif tok.text == "{":
                    kids.append(self.jsx_container(d))
                elif tok.text == "<":
                    kids.append(self.jsx_element(d+1))
                else:
                    raise _Syntax("expected JSX child")
            start = self.take()
            close_start = self.i
            close_name = None if fragment else self.jsx_name()
            # Compare significant tokens so whitespace/comments between
            # member-name segments need not be identical in both tags.
            if self.i - close_start != name_end - name_start:
                raise _Syntax("mismatched JSX close")
            for j in range(name_end - name_start):
                if t[name_start+j].text != t[close_start+j].text:
                    raise _Syntax("mismatched JSX close")
            self.need(">")
            closing = self.node("JSXClosingFragment" if fragment else "JSXClosingElement",
                                start, name=close_name)
        return self.node("JSXFragment" if fragment else "JSXElement", first,
                         opening=opening, children=kids, closing=closing)


    def binding(self, d):
        if d >= self.limit:
            return self.deep()
        if self.peek() == "{":
            return _pattern(self.obj(d+1))
        if self.peek() == "[":
            return _pattern(self.array(d+1))
        if self.top and self.peek() == "await":
            self.await_name = True
        return self.ident()

    def params(self, d):
        self.need("(")
        params = []
        while self.peek() != ")":
            first = self.t[self.i]
            decorators = self.decorators(d+1)
            mods = []
            while (self.ts and self.peek() in ("private", "public", "protected", "readonly", "override")
                   and self.t[self.i+1].kind in _WORDS):
                mods.append(self.take().text)
            rest = self.t[self.i]
            spread = self.eat("...")
            param = self.binding(d+1)
            if spread:
                param = self.node("RestElement", rest, argument=param)
            optional = self.ts and self.eat("?")
            typ = self.annotation()
            if typ or optional or mods or decorators:
                param = self.node("ParameterProperty" if mods else "Parameter", first,
                                  decorators=decorators, modifiers=mods, pattern=param,
                                  optional=optional, type_annotation=typ)
            if self.eat("="):
                param = self.node("AssignmentPattern", first, left=param, right=self.expr(d+1, 2))
            params.append(param)
            if not self.eat(","):
                break
        self.need(")")
        return params

    def function_tail(self, d, kind, first, name, async_, generator, mods, signature=False):
        tp = self.generic()
        old = self.in_async, self.generator, self.top
        self.in_async, self.generator, self.top = async_, generator, False
        try:
            params = self.params(d+1)
            ret = self.annotation()
            if signature:
                body = None
            elif self.ts and self.peek() != "{" and (ret or kind == "FunctionDeclaration" or mods
                                                       or self.peek() in (";", "}") or self.brk()):
                body = None
                self.semi()
            else:
                body = self.block(d+1)
        finally:
            self.in_async, self.generator, self.top = old
        return self.node(kind, first, modifiers=mods, async_=async_, generator=generator,
                         id=name, type_parameters=tp, params=params, return_type=ret, body=body)

    def function(self, d, declaration, first=None, mods=None):
        first = first or self.t[self.i]
        async_ = self.eat("async")
        self.need("function")
        generator = self.eat("*")
        name = self.ident() if self.t[self.i].kind in _WORDS else None
        if declaration and self.top and name and name.name == "await":
            self.await_name = True
        kind = "FunctionDeclaration" if declaration else "FunctionExpression"
        return self.function_tail(d, kind, first, name, async_, generator, mods or [])

    def decorators(self, d):
        result = []
        while self.peek() == "@":
            first = self.take()
            if d >= self.limit:
                self.stopped += 1
                raise _Syntax("decorator nesting limit")
            expr = self.postfix(self.primary(d+1), d+1, decorator=True)
            result.append(self.node("Decorator", first, expression=expr))
        return result

    def key(self, d):
        if self.eat("["):
            exp = self.expr(d+1)
            self.need("]")
            return exp, True
        if self.t[self.i].kind in ("string", "number"):
            return self.literal(), False
        return self.ident(True), False

    def modifiers(self, allowed):
        result = []
        while self.peek() in allowed:
            nxt = self.t[self.i+1]
            if nxt.kind not in _WORDS and nxt.kind not in ("string", "number", "private") and nxt.text not in ("[", "*"):
                break
            if self.brk(1) and self.peek() not in ("get", "set"):
                break
            result.append(self.take().text)
        return result

    def obj(self, d):
        first = self.take()
        props = []
        while self.peek() != "}":
            start = self.t[self.i]
            if self.peek() == "...":
                props.append(self.spread(d+1))
            else:
                mods = self.modifiers(("async", "get", "set"))
                gen = self.eat("*")
                key, computed = self.key(d)
                method = self.peek() in ("(", "<")
                shorthand = False
                if method:
                    value = self.function_tail(d+1, "FunctionExpression", self.t[self.i], None,
                                               "async" in mods, gen, mods)
                elif self.eat(":"):
                    value = self.expr(d+1, 2)
                else:
                    shorthand = True
                    value, key = key, None
                    if self.eat("="):
                        value = self.node("AssignmentPattern", start, left=value, right=self.expr(d+1, 2))
                props.append(self.node("Property", start, key=key, value=value, computed=computed,
                                       shorthand=shorthand, method=method,
                                       property_kind=mods[0] if mods and mods[0] in ("get", "set") else "init"))
            if not self.eat(","):
                break
        self.need("}")
        return self.node("ObjectExpression", first, properties=props)

    def member(self, d, interface=False):
        first = self.t[self.i]
        decorators = self.decorators(d+1)
        if not interface and self.peek() == "static" and self.peek(1) == "{":
            self.i += 1
            block = self.block(d+1)
            return self.node("StaticBlock", first, decorators=decorators, body=block)
        mods = self.modifiers(_MODS)
        static = "static" in mods
        gen = self.eat("*")
        if self.ts and self.peek() == "[" and self.peek(2) == ":":
            bracket = self.type_node(self.group_end(self.i))
            annotation = self.annotation()
            member = self.node("IndexSignature", first, decorators=decorators, modifiers=mods,
                               index=bracket, type_annotation=annotation)
        else:
            if interface and self.peek() in ("(", "<"):
                key, computed = None, False
            else:
                key, computed = self.key(d)
            optional = self.ts and self.eat("?")
            definite = self.ts and self.eat("!")
            if self.peek() in ("(", "<"):
                method_kind = ("get" if "get" in mods else "set" if "set" in mods else
                               "constructor" if key and not computed and key.text(self.s) == "constructor"
                               else "method")
                value = self.function_tail(d+1, "FunctionExpression", self.t[self.i], None,
                                           "async" in mods, gen, mods, interface)
                member = self.node("MethodSignature" if interface else "MethodDefinition", first,
                                   decorators=decorators, modifiers=mods, static=static,
                                   key=key, computed=computed, optional=optional, method_kind=method_kind,
                                   value=value)
                if not interface:
                    return member
            else:
                annotation = self.annotation()
                value = self.expr(d+1, 2) if self.eat("=") else None
                member = self.node("PropertySignature" if interface else "PropertyDefinition", first,
                                   decorators=decorators, modifiers=mods, static=static,
                                   accessor="accessor" in mods, key=key, computed=computed,
                                   optional=optional, definite=definite, type_annotation=annotation, value=value)
        if not interface or not self.eat(","):
            self.semi()
        member.end = self.t[self.i-1].end
        member.end_line = self.t[self.i-1].end_line
        return member

    def type_list(self):
        items = []
        while True:
            items.append(self.type_node(self.type_end(self.i)))
            if not self.eat(","):
                return items

    def class_body(self, d, interface=False):
        first = self.t[self.i]
        if first.pair < 0:
            raise _Syntax("expected complete class or interface body")
        self.need("{")
        body = []
        while self.peek() not in ("}", ""):
            if self.eat(";"):
                continue
            start = self.i
            try:
                body.append(self.member(d+1, interface))
            except _Syntax as exc:
                self.ran_off += not self.t[self.i].text
                body.append(self.recover(start, str(exc)))
        self.need("}")
        return self.node("InterfaceBody" if interface else "ClassBody", first, body=body)

    def class_(self, d, declaration, first, decorators, mods):
        self.need("class")
        name = None
        if self.t[self.i].kind in _WORDS and self.peek() not in ("extends", "implements"):
            name = self.ident()
        tp = self.generic()
        base = self.expr(d+1, 15) if self.eat("extends") else None
        base_types = self.generic()
        interfaces = self.type_list() if self.ts and self.eat("implements") else []
        body = self.class_body(d+1)
        return self.node("ClassDeclaration" if declaration else "ClassExpression", first,
                         decorators=decorators, modifiers=mods, id=name, type_parameters=tp,
                         super_class=base, super_type_arguments=base_types, implements=interfaces, body=body)

    def ts_decl(self, d, first, mods):
        keyword = self.take().text
        if keyword == "global":
            name = None
        else:
            name = self.literal() if self.t[self.i].kind == "string" else self.ident()
        if keyword == "interface":
            tp = self.generic()
            bases = self.type_list() if self.eat("extends") else []
            body = self.class_body(d+1, True)
            return self.node("InterfaceDeclaration", first, modifiers=mods, id=name, type_parameters=tp,
                             extends=bases, body=body)
        if keyword == "type":
            tp = self.generic()
            self.need("=")
            typ = self.type_node(self.type_end(self.i))
            self.semi()
            return self.node("TypeAliasDeclaration", first, modifiers=mods, id=name,
                             type_parameters=tp, type_annotation=typ)
        if keyword == "enum":
            self.need("{")
            members = []
            while self.peek() != "}":
                start = self.t[self.i]
                key, comp = self.key(d)
                value = self.expr(d+1, 2) if self.eat("=") else None
                members.append(self.node("EnumMember", start, id=key, computed=comp, init=value))
                if not self.eat(","):
                    break
            self.need("}")
            return self.node("EnumDeclaration", first, modifiers=mods, id=name, members=members)
        while self.eat("."):
            name = self.node("QualifiedName", name, left=name, right=self.ident())
        if self.peek() == "{":
            body = self.block(d+1)
        else:
            self.semi()
            body = None
        return self.node("ModuleDeclaration", first, modifiers=mods, module_kind=keyword, id=name, body=body)

    def variables(self, d, first, mods, for_head=False):
        await_ = self.eat("await")
        keyword = self.take().text
        decls = []
        while True:
            start = self.t[self.i]
            target = self.binding(d+1)
            definite = self.ts and self.eat("!")
            typ = self.annotation()
            init = self.expr(d+1, 2, for_head) if self.eat("=") else None
            decls.append(self.node("VariableDeclarator", start, id=target, definite=definite,
                                   type_annotation=typ, init=init))
            if not self.eat(","):
                break
        if not for_head:
            self.semi()
        return self.node("VariableDeclaration", first, modifiers=mods, await_=await_,
                         declaration_kind=keyword, declarations=decls)

    def is_variable(self, for_head=False):
        v = self.peek()
        if v in ("var", "const"):
            return True
        if v == "await":
            return self.peek(1) == "using" and not self.brk(1) and not self.brk(2) and self.peek(2) != ""
        if v not in ("using", "let"):
            return False
        nxt = self.t[self.i+1]
        if v == "using" and self.brk(1):
            return False
        if for_head and nxt.text in ("in", "of"):
            return self.peek(2) == "of"
        return (nxt.text in ("{", "[") or
                nxt.kind in _WORDS and nxt.text not in ("in", "instanceof"))


    def module_name(self):
        return self.literal() if self.t[self.i].kind == "string" else self.ident()

    def module_source(self):
        if self.t[self.i].kind != "string":
            raise _Syntax("expected module string")
        return self.literal()

    def named_specs(self, exporting):
        self.need("{")
        specs = []
        while self.peek() != "}":
            first = self.t[self.i]
            type_only = (self.ts and self.peek() == "type" and
                         (self.peek(1) not in (",", "}", "as") or self.peek(2) == "as"))
            if type_only:
                self.i += 1
            name = self.module_name()
            renamed = self.module_name() if self.eat("as") else None
            if exporting:
                spec = self.node("ExportSpecifier", first, type_only=type_only, local=name,
                                 exported=renamed)
            else:
                imported = name.name if name.kind == "Identifier" else name.value
                spec = self.node("ImportSpecifier", first, type_only=type_only, imported_name=imported,
                                 imported=name if renamed else None, local=renamed or name)
            specs.append(spec)
            if not self.eat(","):
                break
        self.need("}")
        return specs

    def attributes(self, d):
        if self.peek() in ("with", "assert") and self.peek(1) == "{":
            first = self.take()
            return self.node("ImportAttributes", first, keyword=first.text, value=self.obj(d+1))
        return None

    def import_(self, d):
        first = self.take()
        specs = []
        type_only = (self.ts and self.peek() == "type" and self.peek(1) not in ("from", ",", "="))
        if type_only:
            self.i += 1
        if self.t[self.i].kind != "string":
            more = True
            if self.t[self.i].kind in _WORDS:
                local = self.ident()
                if self.ts and self.eat("="):
                    target = self.ident()           # a.b.c or require('a'): what the next line begins with is no part of it
                    while self.eat("."):
                        target = self.node("MemberExpression", target, object=target, property=self.ident(True), computed=False, optional=False)
                    if self.peek() == "(" and target.kind == "Identifier" and target.name == "require":
                        target = self.node("CallExpression", target, callee=target, type_arguments=None, arguments=self.arguments(d+1),
                                           optional=False)
                    self.semi()
                    return self.node("ImportEqualsDeclaration", first, type_only=type_only,
                                     id=local, expression=target)
                specs.append(self.node("ImportDefaultSpecifier", local, local=local, imported_name="default"))
                more = self.eat(",")
            if more:
                start = self.t[self.i]
                if self.eat("*"):
                    self.need("as")
                    specs.append(self.node("ImportNamespaceSpecifier", start, local=self.ident(),
                                           imported_name="*"))
                else:
                    specs.extend(self.named_specs(False))
            self.need("from")
        source = self.module_source()
        attrs = self.attributes(d)
        self.semi()
        return self.node("ImportDeclaration", first, type_only=type_only, specifiers=specs,
                         source=source, attributes=attrs)

    def export(self, d, first, decorators, mods):
        self.need("export")
        if self.ts and self.eat("="):
            arg = self.expr(d+1, 2)
            self.semi()
            return self.node("ExportAssignment", first, expression=arg)
        if self.ts and self.eat("as"):
            self.need("namespace")
            name = self.ident()
            self.semi()
            return self.node("NamespaceExportDeclaration", first, id=name)
        if self.eat("default"):
            if self.peek() in ("class", "function", "@", "abstract", "interface") or (
                    self.peek() == "async" and self.peek(1) == "function" and not self.brk(1)):
                decl = self.statement(d+1)
            else:
                decl = self.expr(d+1, 2)
                self.semi()
            return self.node("ExportDefaultDeclaration", first, decorators=decorators, declaration=decl)
        type_only = self.ts and self.peek() == "type" and self.peek(1) in ("*", "{")
        if type_only:
            self.i += 1
        if self.eat("*"):
            alias = self.module_name() if self.eat("as") else None
            self.need("from")
            source = self.module_source()
            attrs = self.attributes(d)
            self.semi()
            return self.node("ExportAllDeclaration", first, type_only=type_only,
                             exported=alias, source=source, attributes=attrs)
        if self.peek() == "{":
            specs = self.named_specs(True)
            source = self.module_source() if self.eat("from") else None
            attrs = self.attributes(d)
            self.semi()
            decl = None
        else:
            specs, source, attrs = [], None, None
            decl = self.statement(d+1)
        return self.node("ExportNamedDeclaration", first, decorators=decorators, modifiers=mods,
                         type_only=type_only, declaration=decl, specifiers=specs, source=source, attributes=attrs)

    def statements(self, d, stops):
        result = []
        while self.t[self.i].text not in stops:
            start = self.i
            try:
                result.append(self.statement(d))
            except _Syntax as exc:
                self.ran_off += not self.t[self.i].text
                result.append(self.recover(start, str(exc)))
        return result

    def block(self, d):
        if d >= self.limit:
            return self.deep()
        first = self.t[self.i]
        # Never speculatively parse a statement list without an end. With
        # unmatched braces, retrying its statements during recovery can
        # otherwise revisit every possible suffix of the same list.
        if first.pair < 0:
            raise _Syntax("expected complete block")
        self.need("{")
        body = self.statements(d+1, ("", "}"))
        self.need("}")
        return self.node("BlockStatement", first, body=body)

    def condition(self, d):
        self.need("(")
        value = self.expr(d+1)
        self.need(")")
        return value

    def loop(self, d):
        first = self.take()
        await_ = self.eat("await")
        self.need("(")
        if self.is_variable(True):
            init = self.variables(d+1, self.t[self.i], [], True)
        else:
            init = self.expr(d+1, 1, True) if self.peek() != ";" else None
        if self.peek() in ("of", "in"):
            kind = "ForOfStatement" if self.take().text == "of" else "ForInStatement"
            right = self.expr(d+1)
            self.need(")")
            return self.node(kind, first, await_=await_, left=_pattern(init), right=right,
                             body=self.statement(d+1))
        self.need(";")
        test = self.expr(d+1) if self.peek() != ";" else None
        self.need(";")
        update = self.expr(d+1) if self.peek() != ")" else None
        self.need(")")
        return self.node("ForStatement", first, init=init, test=test, update=update,
                         body=self.statement(d+1))

    def switch(self, d):
        first = self.take()
        arg = self.condition(d)
        if self.t[self.i].pair < 0:
            raise _Syntax("expected complete switch body")
        self.need("{")
        cases = []
        while self.peek() != "}":
            start = self.t[self.i]
            if self.eat("case"):
                test = self.expr(d+1)
            else:
                self.need("default")
                test = None
            self.need(":")
            body = self.statements(d+1, ("", "}", "case", "default"))
            cases.append(self.node("SwitchCase", start, test=test, consequent=body))
        self.need("}")
        return self.node("SwitchStatement", first, discriminant=arg, cases=cases)

    def try_(self, d):
        first = self.take()
        block = self.block(d+1)
        handler = None
        start = self.t[self.i]
        if self.eat("catch"):
            param = typ = None
            if self.eat("("):
                param = self.binding(d+1)
                typ = self.annotation()
                self.need(")")
            handler = self.node("CatchClause", start, param=param, type_annotation=typ, body=self.block(d+1))
        finalizer = self.block(d+1) if self.eat("finally") else None
        if not (handler or finalizer):
            raise _Syntax("expected catch or finally")
        return self.node("TryStatement", first, block=block, handler=handler, finalizer=finalizer)

    def statement(self, d):
        if d >= self.limit:
            return self.deep()
        first = self.t[self.i]
        v = first.text
        if v == "{":
            return self.block(d+1)
        if v == ";":
            self.i += 1
            return self.node("EmptyStatement", first)
        if v == "if":
            ways = []
            no = None
            while True:             # (a program can have thousands of `else if` in a row)
                begun = self.take()
                ways.append((begun, self.condition(d), self.statement(d+1)))
                if not self.eat("else"):
                    break
                if self.peek() != "if":
                    no = self.statement(d+1)
                    break
            for begun, test, yes in reversed(ways):
                no = self.node("IfStatement", begun, test=test, consequent=yes, alternate=no)
            return no
        if v == "for":
            return self.loop(d)
        if v in ("while", "with"):
            self.i += 1
            test = self.condition(d)
            body = self.statement(d+1)
            if v == "with":
                return self.node("WithStatement", first, object=test, body=body)
            return self.node("WhileStatement", first, test=test, body=body)
        if v == "do":
            self.i += 1
            body = self.statement(d+1)
            self.need("while")
            test = self.condition(d)
            self.eat(";")
            return self.node("DoWhileStatement", first, body=body, test=test)
        if v == "switch":
            return self.switch(d)
        if v == "try":
            return self.try_(d)
        if v in ("throw", "return"):
            self.i += 1
            arg = None
            if self.peek() not in ("", ";", "}") and not self.brk():
                arg = self.expr(d+1)
            elif v == "throw":
                raise _Syntax("missing same-line throw argument")
            self.semi()
            return self.node("ReturnStatement" if v == "return" else "ThrowStatement", first, argument=arg)
        if v in ("break", "continue"):
            self.i += 1
            label = self.ident() if not self.brk() and self.t[self.i].kind in _WORDS else None
            self.semi()
            return self.node("BreakStatement" if v == "break" else "ContinueStatement", first, label=label)
        if v == "debugger":
            self.i += 1
            self.semi()
            return self.node("DebuggerStatement", first)
        if first.kind in _WORDS and self.peek(1) == ":":
            label = self.ident()
            self.i += 1
            return self.node("LabeledStatement", first, label=label, body=self.statement(d+1))
        if v == "import" and self.peek(1) not in ("(", "."):
            return self.import_(d)
        decorators = self.decorators(d+1) if v == "@" else []
        mods = []
        if self.ts:
            if (self.peek() == "declare" and self.t[self.i+1].kind in _WORDS
                    and not self.brk(1)):
                mods.append(self.take().text)
            if self.peek() == "abstract" and self.peek(1) == "class":
                mods.append(self.take().text)
            if self.peek() == "const" and self.peek(1) == "enum":
                mods.append(self.take().text)
        v = self.peek()
        if v == "export":
            return self.export(d, first, decorators, mods)
        if v == "class":
            return self.class_(d+1, True, first, decorators, mods)
        if v == "function" or (v == "async" and self.peek(1) == "function" and not self.brk(1)):
            return self.function(d+1, True, first, mods)
        if self.is_variable():
            return self.variables(d, first, mods)
        if self.ts and ((v in ("type", "interface", "namespace", "module", "enum") and
                         self.t[self.i+1].kind in ("identifier", "keyword", "string") and not self.brk(1))
                        or (v == "global" and self.peek(1) == "{")):
            return self.ts_decl(d, first, mods)
        if decorators or mods:
            raise _Syntax("expected declaration")
        exp = self.expr(d+1)
        self.semi()
        return self.node("ExpressionStatement", first, expression=exp)

    def program(self):
        start = Token("", "", 0, 1, 0, 1)
        body = self.statements(0, ("",))
        fields = {"body": body}
        if self.stopped:
            fields["deep"] = self.stopped
        if self.ran_off or self.t[-1].kind == "eof_jsx":
            fields["ran_off"] = self.ran_off + (self.t[-1].kind == "eof_jsx")
        if self.bad:
            fields["given_up"] = len(self.bad)
            fields["bad"] = min(self.bad)
        if self.doubts:
            fields["doubts"] = frozenset(self.doubts)
        return Node("Program", start, self.t[-1], fields)


def parse(text, typescript=None, jsx=None, module=None, fresh=()):
    """Parse source as data. None permits detection of syntax extensions.

    A few signs can be read in two ways (see _lex). The Program then has a `doubts` field, and a caller that must
    not miss anything reads it in the other `ways` too.

    Nesting deeper than the parser's limit is not read: the innermost part is kept as an Unknown node (or the
    statement around it is given up), and the Program then has a `deep` field, the number of places cut short,
    so that a caller that must not read a file in part can refuse it. The limit follows the recursion limit in
    force when the parser is made (see _LIMIT). In the same way a `ran_off` field counts the statements given up
    because the text ended inside them (an element, a call or a block never closed: what follows it, to the end
    of the file, was read as part of it), and a `given_up` field all that could not be read; `bad` is the place of
    the first of these."""
    try:
        return _Parser(text, typescript, jsx, module, fresh).program()
    except RecursionError:
        # the caller's own frames left less room than the limit assumes: cut short, as at the limit
        first = Token("", "", 0, 1, 0, 1)
        end_line = 1 + sum(1 for _ in _NL.finditer(text))
        end = Token("", "", len(text), end_line, 0, end_line)
        message = "nesting limit (recursion)"
        return Node("Program", first, end, body=[Node("Unknown", first, end, error=message)], error=message,
                    deep=1)
    except Exception as exc:
        first = Token("", "", 0, 1, 0, 1)
        end_line = 1 + sum(1 for _ in _NL.finditer(text))
        end = Token("", "", len(text), end_line, 0, end_line)
        message = "%s: %s" % (type(exc).__name__, exc)
        return Node("Program", first, end, body=[Node("Unknown", first, end, error=message)], error=message)



class Binding:
    """One lexical name. writes includes initialisation and excludes reads."""
    __slots__ = ("name", "kind", "node", "identifier", "scope", "module", "imported",
                 "writes", "declarations", "type_only")

    def __init__(self, identifier, kind, node, scope):
        self.name = identifier.name
        self.kind = kind
        self.node = node
        self.identifier = identifier
        self.scope = scope
        self.module = self.imported = None
        self.writes = 0
        self.declarations = []
        self.type_only = False

    @property
    def imported_name(self):
        return self.imported

    @property
    def bound_once(self):
        return self.writes == 1

    @property
    def write_count(self):
        return self.writes


class Scope:
    """A lexical environment and its descendants. Resolve from any scope."""
    __slots__ = ("kind", "node", "parent", "children", "bindings", "type_bindings",
                 "_sites", "_hoist", "error")

    def __init__(self, kind, node, parent=None, boundary=False):
        self.kind = kind
        self.node = node
        self.parent = parent
        self.children = []
        self.bindings = {}
        self.type_bindings = {}
        self.error = None
        if parent is None:
            self._sites = {}
        else:
            self._sites = parent._sites
            parent.children.append(self)
        self._hoist = self if boundary or kind in ("function", "module") else parent._hoist

    def resolve(self, identifier_node):
        """Resolve a declaration or reference, excluding e.g. static keys."""
        site = self._sites.get(identifier_node)
        if isinstance(site, Binding):
            return site
        if site is None:
            return None
        name = identifier_node.name
        while site is not None:
            binding = site.bindings.get(name)
            if binding is not None:
                return binding
            site = site.parent
        return None

    def _bind(self, identifier, kind, decl, initialized, type_only=False):
        name = identifier.name
        table = self.type_bindings if kind in ("interface", "type") else self.bindings
        b = table.get(name)
        if b is None:
            b = table[name] = Binding(identifier, kind, decl, self)
        if kind == "function" and b.kind == "var":
            b.kind, b.node = kind, decl
        b.declarations.append(decl)
        b.writes += int(initialized)
        b.type_only = type_only
        self._sites[identifier] = b
        return b


_WRAPPERS = {"ParenthesizedExpression", "NonNullExpression", "AsExpression", "TypeAssertion",
             "SatisfiesExpression", "InstantiationExpression"}
_FUNCTIONS = {"FunctionDeclaration", "FunctionExpression", "ArrowFunctionExpression"}


def _property_name(node, computed):
    if node is None:
        return None
    if node.kind == "Literal":
        return str(node.value)
    if not computed and node.kind == "Identifier":
        return node.name
    return None


def _targets(pattern):
    """Yield (identifier, import path). Member writes do not rebind the base."""
    todo = [(pattern, ())]
    while todo:
        node, path = todo.pop()
        if node is None:
            continue
        k = node.kind
        if k == "Identifier":
            yield node, path
        elif k in ("ObjectPattern", "ObjectExpression"):
            for prop in reversed(node.properties):
                if prop.kind == "Property":
                    key = prop.key
                    if prop.shorthand:
                        key = prop.value
                        if key.kind == "AssignmentPattern":
                            key = key.left
                    name = _property_name(key, prop.computed)
                    todo.append((prop.value, path + (name,)))
                elif prop.kind in ("RestElement", "SpreadElement"):
                    todo.append((prop.argument, path + ("*",)))
        elif k in ("ArrayPattern", "ArrayExpression"):
            for i in range(len(node.elements)-1, -1, -1):
                todo.append((node.elements[i], path + (str(i),)))
        elif k in ("AssignmentPattern", "AssignmentExpression"):
            todo.append((node.left, path))
        elif k in ("RestElement", "SpreadElement"):
            todo.append((node.argument, path))
        elif k in ("Parameter", "ParameterProperty"):
            todo.append((node.pattern, path))
        elif k in _WRAPPERS:
            todo.append((node.expression, path))


def _module_ref(node, root):
    path = []
    while node is not None:
        if node.kind in _WRAPPERS:
            node = node.expression
        elif node.kind == "AwaitExpression":
            node = node.argument
        elif node.kind == "MemberExpression":
            path.append(_property_name(node.property, node.computed))
            node = node.object
        elif node.kind == "ImportExpression":
            node = node.source
            break
        elif node.kind == "CallExpression" and node.arguments:
            callee = node.callee
            while callee.kind in _WRAPPERS:
                callee = callee.expression
            if callee.kind != "Identifier" or callee.name != "require" or root.resolve(callee):
                return None
            node = node.arguments[0]
            break
        else:
            return None
    if node is not None and node.kind == "Literal" and isinstance(node.value, str) and node.raw[0] in "'\"":
        return node.value, tuple(reversed(path))
    if node is not None and node.kind == "TemplateLiteral" and not node.expressions:
        return _decode(node.quasis[0].raw), tuple(reversed(path))
    return None


def _build_scopes(tree):
    root = Scope("module", tree)
    sites = root._sites
    writes = []
    sources = []
    nonrefs = set()
    todo = [(tree, root, None)]

    def declare(scope, target, kind, decl, initialized, init=None):
        for ident, path in _targets(target):
            b = scope._bind(ident, kind, decl, initialized)
            if init is not None:
                sources.append((b, init, path))

    # Collect all declarations first. Forward references, including writes
    # before var/function declarations, are resolved in the second phase.
    while todo:
        n, scope, parent = todo.pop()
        k = n.kind
        if k in ("Identifier", "JSXIdentifier"):
            if n not in nonrefs:
                sites.setdefault(n, scope)
            continue
        if k == "VariableDeclaration":
            kind = n.declaration_kind
            target_scope = scope._hoist if kind == "var" else scope
            iteration = parent is not None and parent.kind in ("ForOfStatement", "ForInStatement")
            for decl in n.declarations:
                declare(target_scope, decl.id, "const" if kind == "using" else kind,
                        decl, iteration or decl.init is not None, decl.init)
        elif k == "ImportDeclaration":
            for spec in n.specifiers:
                if spec.local.kind == "Identifier":
                    b = scope._bind(spec.local, "import", spec, True,
                                    n.type_only or getattr(spec, "type_only", False))
                    b.module, b.imported = n.source.value, spec.imported_name
                if spec.kind == "ImportSpecifier":
                    nonrefs.add(spec.imported)
        elif k == "ImportEqualsDeclaration":
            b = scope._bind(n.id, "import", n, True, n.type_only)
            sources.append((b, n.expression, ()))
        elif k in _FUNCTIONS:
            name = getattr(n, "id", None)
            if name and k == "FunctionDeclaration":
                scope._bind(name, "function", n, n.body is not None)
            scope = Scope("function", n, scope)
            if name and k == "FunctionExpression":
                scope._bind(name, "function", n, True)
            for param in n.params:
                declare(scope, param, "parameter", param, True)
        elif k in ("ClassDeclaration", "ClassExpression"):
            if n.id and k == "ClassDeclaration":
                scope._bind(n.id, "class", n, True)
            scope = Scope("class", n, scope)
            if n.id and k == "ClassExpression":
                scope._bind(n.id, "class", n, True)
        elif k in ("InterfaceDeclaration", "TypeAliasDeclaration"):
            if n.id.kind == "Identifier":
                scope._bind(n.id, "type" if k == "TypeAliasDeclaration" else "interface", n, False, True)
        elif k in ("EnumDeclaration", "ModuleDeclaration"):
            name = n.id
            while name and name.kind == "QualifiedName":
                name = name.left
            if name and name.kind == "Identifier":
                scope._bind(name, "const", n, True)
            scope = Scope("block", n, scope, True)
        elif k == "CatchClause":
            scope = Scope("catch", n, scope)
            declare(scope, n.param, "catch", n, True)
        elif k == "StaticBlock":
            scope = Scope("block", n, scope, True)
        elif k == "BlockStatement":
            if parent and parent.kind in _FUNCTIONS:
                # Defaults execute before the body's variable environment
                # exists, so a later body declaration cannot shadow an outer
                # reference made by a parameter initializer.
                if any(part.kind == "AssignmentPattern" for param in parent.params for part in walk(param)):
                    scope = Scope("block", n, scope, True)
            elif parent is None or parent.kind not in ("ModuleDeclaration", "StaticBlock"):
                scope = Scope("block", n, scope)
        elif k in ("ForStatement", "ForOfStatement", "ForInStatement", "SwitchStatement"):
            scope = Scope("block", n, scope)
            if k != "SwitchStatement" and k != "ForStatement" and n.left.kind != "VariableDeclaration":
                writes.append((n.left, None))
        elif k == "AssignmentExpression":
            writes.append((n.left, n.right if n.operator == "=" else None))
        elif k == "UpdateExpression":
            writes.append((n.argument, None))
        elif k in ("MemberExpression", "JSXMemberExpression", "JSXNamespacedName"):
            if not getattr(n, "computed", False):
                nonrefs.add(n.property)
        elif k in ("Property", "PropertyDefinition", "MethodDefinition", "PropertySignature", "MethodSignature"):
            if not n.computed:
                nonrefs.add(n.key)
        elif k in ("LabeledStatement", "BreakStatement", "ContinueStatement"):
            nonrefs.add(n.label)
        elif k == "MetaProperty":
            nonrefs.update((n.meta, n.property))
        elif k == "ExportNamedDeclaration":
            for spec in n.specifiers:
                nonrefs.add(spec.exported)
                if n.source:
                    nonrefs.add(spec.local)
        elif k in ("ExportAllDeclaration", "JSXAttribute", "JSXClosingElement"):
            nonrefs.add(n.exported if k == "ExportAllDeclaration" else n.name)
        elif k == "EnumMember" and not n.computed:
            if n.id.kind == "Identifier":
                scope._bind(n.id, "const", n, True)
            else:
                nonrefs.add(n.id)
        for child in reversed(children(n)):
            site = scope.parent if k == "SwitchStatement" and child is n.discriminant else scope
            todo.append((child, site, n))
    for target, init in writes:
        for ident, path in _targets(target):
            b = root.resolve(ident)
            if b:
                b.writes += 1
                if init is not None and b.writes == 1:
                    sources.append((b, init, path))
    previous = None
    ref = None
    for b, init, path in sources:
        # A large destructuring declaration shares one initializer.
        if init is not previous:
            previous = init
            ref = _module_ref(init, root)
        if ref:
            b.module, prefix = ref
            keys = prefix + path
            b.imported = None if None in keys else ".".join(keys) or "*"
    return root


def scopes(tree):
    """Build scope and write information without annotating or mutating the AST."""
    try:
        return _build_scopes(tree)
    except Exception as exc:
        root = Scope("module", tree)
        root.error = "%s: %s" % (type(exc).__name__, exc)
        return root



def _stats(tree):
    counts = collections.Counter()
    positions = []
    for n in walk(tree):
        counts[n.kind] += 1
        if n.kind == "Unknown":
            positions.append({"start": n.start, "end": n.end, "line": n.line, "col": n.col,
                              "end_line": n.end_line, "reason": getattr(n, "reason", None)})
    return {"counts": dict(counts), "unknown_count": len(positions), "unknown": positions,
            "error": getattr(tree, "error", None)}


def _json_value(value):
    if isinstance(value, Node):
        d = {"kind": value.kind, "start": value.start, "end": value.end,
             "line": value.line, "col": value.col, "end_line": value.end_line}
        d.update(value.items())
        return d
    if isinstance(value, Token):
        return {k: getattr(value, k) for k in Token.__slots__ if k != "pair"}
    if isinstance(value, Binding):
        return {"kind": value.kind, "name": value.name, "start": value.node.start,
                "end": value.node.end, "module": value.module, "imported": value.imported,
                "type_only": value.type_only, "writes": value.writes,
                "declarations": [n.start for n in value.declarations]}
    if isinstance(value, Scope):
        return {"kind": value.kind, "start": value.node.start, "end": value.node.end,
                "bindings": value.bindings, "type_bindings": value.type_bindings,
                "children": value.children, "error": value.error}
    return value


def _dump(value, out):
    """Serialize even a chain deeper than json.dumps can recursively encode."""
    pending = []
    write = out.write
    while True:
        value = _json_value(value)
        if isinstance(value, (list, dict)):
            if isinstance(value, dict):
                write("{")
                pending.append((iter(value.items()), "}", True))
            else:
                write("[")
                pending.append((enumerate(value), "]", True))
        else:
            write(json.dumps(value, ensure_ascii=True, separators=(",", ":")))
        while pending:
            it, close, first = pending[-1]
            pair = next(it, None)
            if pair is None:
                write(close)
                pending.pop()
                continue
            key, value = pair
            if first:
                pending[-1] = (it, close, False)
            else:
                write(",")
            if close == "}":
                write(json.dumps(key))
                write(":")
            break
        else:
            write("\n")
            return


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    for name in ("tokens", "scopes", "stats"):
        mode.add_argument("--" + name, action="store_true")
    parser.add_argument("file")
    args = parser.parse_args()
    with open(args.file, encoding="utf-8", errors="surrogateescape", newline="") as f:
        source = f.read()
    suffix = args.file.rsplit(".", 1)[-1].lower()
    if suffix in ("ts", "mts", "cts", "tsx"):
        flags = dict(typescript=True, jsx=suffix == "tsx")
    elif suffix == "jsx":
        flags = dict(typescript=False, jsx=True)
    else:
        flags = {}
    if args.tokens:
        result = tokens(source, **flags)
    else:
        tree = parse(source, **flags)
        result = scopes(tree) if args.scopes else _stats(tree) if args.stats else tree
    _dump(result, sys.stdout)


if __name__ == "__main__":
    main()

