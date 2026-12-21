#!/usr/bin/env python3
"""Lower C# to the language-neutral tree of jh_ir, for the value-flow reading.

jh_csparse parses the file and resolves every name and type (against the library facts in facts/library.jsonl.gz);
this module turns one parsed tree into a `jh_ir.Module` the reading (jh_flowcore) reads with the tables jh_flow
registers under the language "cs". What C# means is decided here, by binding and by type, never by spelling:

* Names. A local, a parameter, a field, a property, a method: each is the variable or the member the resolver bound
  it to. An instance member read without `this.` is read through `This`; a static field is a variable of the
  file (it is one: a class's static state), a const or `static readonly` one bound once; a static method is a
  function of its class. An overloaded method is known by its declaration (`M`, `M`2`), and a call names the
  overload the argument types choose, or every overload that may be it.
* Library members are known by the symbol the resolver bound the name after the dot to, through the type of what
  stands before it (`global::System.Diagnostics.Process.Start`); an extension method is the static method it is
  (`conn.Query(sql)` is `SqlMapper.Query(conn, sql)`). Those names reach the reading as imports, so the tables can
  name them. A name the resolver could not bind is not taken for anything.
* Types. A value whose static type is a number, `bool`, `Guid`, a date or time, or an enum becomes text only as
  such a value's text: where it is made part of text it is marked so (`$num`, `$lim`). An expression of type
  `HttpRequest` is the request object (`$req`), whatever led to it.
* Sources. The parameters of a controller action, a Razor Page handler (`OnGet*`, `OnPost*` ...) and a minimal-API
  handler (a lambda or a method handed to `Map*`) are the request's, except services; a parameter of a number type
  (and the like) is converted by the framework first. A `[BindProperty]` property holds request input.
* Sinks are lowered to calls the tables name, with the text where the table expects it: `new SqlCommand(text,
  ...)`, an assignment to `CommandText` of a command, Dapper's `Query*`/`Execute*`, EF Core's raw and
  interpolated calls, `Process.Start`, `new ProcessStartInfo(...)`, `FileName =`, `Arguments =`,
  `ArgumentList.Add`. Values bound beside the text (a command's `Parameters.Add*`, Dapper's parameter object, EF
  Core's parameter arguments, the holes of an interpolated string literal handed to `FromSql`) are handed over
  after it, as the reading expects bound values.
* What is not modelled is said: `Derived` for a value made in a way not modelled from other values, `Unknown` /
  `UnknownStmt` for what cannot be read (code the parser could not read is "unread": no proof stands in the file).

Standard library only; nothing here runs the file.
"""
import bisect
import gzip
import os
import re
import sys
import threading

_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

import jh_csparse as cs  # noqa: E402
import jh_ir as ir  # noqa: E402

# the public types of the .NET 8 and ASP.NET Core 8 reference assemblies and the data-access packages, one
# JSON line each, stored compressed
FACTS_PATH = os.path.join(os.path.dirname(_HERE), "facts", "library.jsonl.gz")
_facts = [None]
_facts_lock = threading.Lock()


def library_facts():
    """The library facts, loaded once (None when the file is not there: then only the file's own names bind)."""
    if _facts[0] is None:
        with _facts_lock:
            if _facts[0] is None:
                try:
                    with gzip.open(FACTS_PATH, "rt", encoding="utf-8-sig") as stream:
                        _facts[0] = cs.load_facts([stream])
                except (OSError, ValueError, EOFError):
                    _facts[0] = False
    return _facts[0] or None


# ---------------------------------------------------------------------------------------------------------------
# Names the reading knows by role. They are spelt with `$`, which no C# name can hold, and are known under the
# table's BUILTINS ("cs#"): what the front end proved, handed to the reading as calls it has tables for.
# ---------------------------------------------------------------------------------------------------------------
NUM = "$num"            # the text of a signed number
UNUM = "$unum"          # the text of a number that is never negative
LIM = "$lim"            # the text of a bool, Guid, date, time or enum value
REQ = "$req"            # the request object (HttpRequest)
SRC = "$src"            # on a parameter: the request hands it over
CONV = "$conv"          # ... converted to a signed number first
CONVU = "$convu"        # ... converted to an unsigned number, a bool, a Guid, a date or an enum first
THROW = "$throw"        # a throw expression: nothing after it on its path runs
COMPILE = "$compile"    # new Regex(pattern)
ISMATCH = "$ismatch"    # Regex.IsMatch(text, pattern), handed over as (pattern, text)
OPEN = "$open"          # on a function: code outside the file may call it (the C# tables' OPEN_MARK)
RUNS = "$runs"          # a statement, a key of runs_judge's, then (parameter name, value) pairs (TEXT_RUNS)
SYNTHETIC = frozenset((NUM, UNUM, LIM, REQ, SRC, CONV, CONVU, THROW, COMPILE, ISMATCH, OPEN, RUNS))

SQL_RAW = "cs#sql."      # prefixes of the sink refs this module makes (see jh_flow's C# tables)
CMD = "cs#cmd."

_SYSTEM = "global::System."
# C# keyword types and the names of the runtime's types
KEYWORD_TYPES = {
    "bool": "System.Boolean", "byte": "System.Byte", "sbyte": "System.SByte", "short": "System.Int16",
    "ushort": "System.UInt16", "int": "System.Int32", "uint": "System.UInt32", "long": "System.Int64",
    "ulong": "System.UInt64", "nint": "System.IntPtr", "nuint": "System.UIntPtr", "float": "System.Single",
    "double": "System.Double", "decimal": "System.Decimal", "char": "System.Char", "string": "System.String",
    "object": "System.Object", "void": "System.Void"}
_RUNTIME_KEYWORDS = dict((v, k) for k, v in KEYWORD_TYPES.items())
SIGNED_TYPES = frozenset(("sbyte", "short", "int", "long", "nint", "float", "double", "decimal",
                          "System.TimeSpan", "System.Numerics.BigInteger", "System.Half", "System.Int128"))
UNSIGNED_TYPES = frozenset(("byte", "ushort", "uint", "ulong", "nuint", "System.UInt128"))
LIMITED_TYPES = frozenset(("bool", "System.Guid", "System.DateTime", "System.DateTimeOffset", "System.DateOnly",
                           "System.TimeOnly"))
TEXT_TYPES = frozenset(("string", "char"))
# SQL that runs a value as a statement or as code. The text is read as the engine runs it: comments dropped,
# brackets and quoted names unwrapped, schema prefixes dropped, case and spacing ignored (see sql_normal). Then:
# T-SQL `EXEC(...)`/`EXECUTE (...)` (any parameter in the parentheses outside quotes), `EXEC @p` (a procedure named
# by a value: that value, and every value handed to it), Oracle `EXECUTE IMMEDIATE :p`, MySQL `PREPARE s FROM @p`,
# PostgreSQL's `EXECUTE format(...)` and `EXECUTE '...' || ...`, the routines below, the routines the file itself
# creates (see sql_routines) and `set_config` of a setting that dynamic SQL of the file reads back. (`{0}`: a
# placeholder of an EF format; `$p` SQLite's, `?` a positional one.)
_PARAM_TOKEN = r"(?:[@:$]\w+|\{\d+\}|\?)"
_TOKEN = re.compile(_PARAM_TOKEN)
_EXEC_PAREN = re.compile(r"\bexec(?:ute)?\s*\(")
_EXEC_BARE = re.compile(r"\bexec(?:ute)?\s+(immediate\s+)?(" + _PARAM_TOKEN + r")(?!\s*=)(?![\w.])"
                        r"|\bprepare\s+\w+\s+from\s+(" + _PARAM_TOKEN + r")")
_EXEC_DYNAMIC = re.compile(r"\bexecute\s+")
_QUOTED = re.compile(r"[en]?'(?:[^']|'')*'")
# routines that run an argument as SQL or as code, called as procedures: name -> (positions, parameter names)
SQL_RUN_PROCS = {
    "sp_executesql": ((0,), ("stmt",)),
    "xp_cmdshell": ((0,), ("command_string",)),
    "sp_execute_external_script": ((1,), ("script",)),
    "sp_msforeachtable": ((0,), ("command1", "command2", "command3", "precommand", "postcommand", "whereand")),
    "sp_msforeachdb": ((0,), ("command1", "command2", "command3", "precommand", "postcommand")),
    "sp_add_jobstep": ((), ("command",)),
    "sp_addextendedproc": ((1,), ("dllname",)),
    # (the system procedures of the client protocol that prepare or open a statement handed as text)
    "sp_prepare": ((1, 2), ("params", "stmt")), "sp_prepexec": ((1, 2), ("params", "stmt")),
    "sp_cursoropen": ((1,), ("stmt",)), "sp_cursorprepare": ((1, 2), ("params", "stmt")),
    "sp_cursorprepexec": ((2, 3), ("params", "statement", "stmt")), "sp_sqlexec": ((0,), ("sql",)),
}
# ... called as functions: name -> positions (None: every argument)
SQL_RUN_FUNCS = {
    "query_to_xml": (0,), "query_to_xmlschema": (0,), "query_to_xml_and_xmlschema": (0,),
    "dblink": None, "dblink_exec": None, "dblink_open": None, "dblink_send_query": None,
    "crosstab": None, "crosstab2": None, "crosstab3": None, "crosstab4": None, "connectby": None,
    "load_extension": None, "openrowset": None, "openquery": None, "opendatasource": None,
}


def sql_normal(text):
    """SQL text as the engine reads it, for finding what runs: lower case; comments made a space; `[x]` and `"x"`
    as `x`; dollar quotes (`$$`, `$tag$`) made a space, their body read as SQL; schema and server prefixes dropped
    (`master..xp_cmdshell`, `sys.sp_executesql`); runs of space one space. Text in single quotes is kept."""
    out = []
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        if ch == "'":
            j = i + 1
            while j < n:
                if text[j] == "'":
                    if j + 1 < n and text[j + 1] == "'":
                        j += 2
                        continue
                    break
                j += 1
            out.append(("q", text[i:j + 1]))
            i = j + 1
        elif text.startswith("--", i):
            j = text.find("\n", i)
            out.append(("s", " "))
            i = n if j < 0 else j
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            out.append(("s", " "))
            i = n if j < 0 else j + 2
        elif ch == "[":
            j = text.find("]", i + 1)
            out.append(("s", text[i + 1:j] if j >= 0 else text[i + 1:]))
            i = n if j < 0 else j + 1
        elif ch == '"':
            j = text.find('"', i + 1)
            out.append(("s", text[i + 1:j] if j >= 0 else text[i + 1:]))
            i = n if j < 0 else j + 1
        elif ch == "$":
            m = re.match(r"\$(?:[A-Za-z_]\w*)?\$", text[i:i + 66])
            if m is not None:
                out.append(("s", " "))
                i += m.end()
            else:
                out.append(("s", ch))
                i += 1
        else:
            j = i
            while j < n and text[j] not in "'-/[\"$":
                j += 1
            if j == i:
                j = i + 1
            out.append(("s", text[i:j]))
            i = j
    parts = []
    plain = []
    for k, t in out:
        if k == "q":
            if plain:
                parts.append(_sql_plain("".join(plain)))
                plain = []
            parts.append(t.lower())
        else:
            plain.append(t)
    if plain:
        parts.append(_sql_plain("".join(plain)))
    return "".join(parts)


_PREFIX = re.compile(r"(?<![@:$\w.])(?:[a-z_#][\w#]*\s*\.\s*\.?\s*)+(?=[a-z_#])")


def _sql_plain(t):
    t = re.sub(r"\s+", " ", t.lower())
    return _PREFIX.sub("", t)


def _sql_end(t, i, stops=(";",)):
    """Where the statement that goes on at `i` ends (a `;` outside quotes and parentheses, or the end)."""
    depth = 0
    n = len(t)
    while i < n:
        ch = t[i]
        if ch == "'":
            m = _QUOTED.match(t, i)
            i = m.end() if m else n
            continue
        if ch == "(":
            depth += 1
        elif ch == ")":
            if depth == 0:
                return i
            depth -= 1
        elif depth == 0 and ch in stops:
            return i
        i += 1
    return n


def _sql_args(t, i):
    """The arguments of a call whose `(` is at `i`, split at commas outside quotes and parentheses: [(start,
    end)], and where the call ends."""
    depth = 0
    out = []
    a = i + 1
    j = i + 1
    n = len(t)
    while j < n:
        ch = t[j]
        if ch == "'":
            m = _QUOTED.match(t, j)
            j = m.end() if m else n
            continue
        if ch == "(":
            depth += 1
        elif ch == ")":
            if depth == 0:
                out.append((a, j))
                return out, j + 1
            depth -= 1
        elif ch == "," and depth == 0:
            out.append((a, j))
            a = j + 1
        j += 1
    out.append((a, n))
    return out, n


def _split_top(t, a, b):
    """The pieces of t[a:b] between commas outside quotes and parentheses: [(start, end)]."""
    depth = 0
    out = []
    s0 = a
    j = a
    while j < b:
        ch = t[j]
        if ch == "'":
            m = _QUOTED.match(t, j)
            j = min(m.end() if m else b, b)
            continue
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        elif ch == "," and depth == 0:
            out.append((s0, j))
            s0 = j + 1
        j += 1
    out.append((s0, b))
    return out


def _tokens(t, a, b):
    """The parameter tokens in t[a:b] outside quotes, as names (lower case, no `@`, `:` or `$`)."""
    out = set()
    seg = _QUOTED.sub(" ", t[a:b])
    for m in _TOKEN.finditer(seg):
        out.add(m.group(0).lstrip("@:$"))
    return out


def _proc_args(t, a, b, positions, names):
    """The tokens of the arguments at `positions` (by place) or named one of `names` (`@name = value`), in a
    procedure call's arguments t[a:b]."""
    out = set()
    pos = 0
    for x, y in _split_top(t, a, b):
        m = re.match(r"\s*@(\w+)\s*=(?!=)", t[x:y])
        if m is not None:
            if m.group(1) in names:
                out |= _tokens(t, x + m.end(), y)
            continue
        if pos in positions:
            out |= _tokens(t, x, y)
        pos += 1
    return out


def sql_runs(text, routines=None, settings=frozenset(), normal=False):
    """The parameters (and EF placeholders) the statement `text` runs as SQL or code (see above): their names, lower
    case, without `@`, `:` or `$`. `routines`: name -> (positions, names) of routines the file creates that run an
    argument (see sql_routines); `settings`: settings that dynamic SQL of the file reads back."""
    out = set()
    if not text:
        return out
    t = text if normal else sql_normal(text)
    for m in _EXEC_BARE.finditer(t):
        tok = m.group(2) or m.group(3)
        out.add(tok.lstrip("@:$"))
        if m.group(2) and not m.group(1):
            # `EXEC @p ...`: a procedure named by a value runs; what it does with the rest is not known
            out |= _tokens(t, m.end(), _sql_end(t, m.end()))
    for m in _EXEC_PAREN.finditer(t):
        args, end = _sql_args(t, m.end() - 1)
        out |= _tokens(t, m.end(), end)
    for m in _EXEC_DYNAMIC.finditer(t):
        # PostgreSQL's dynamic EXECUTE of text built in place: `EXECUTE format(...)`, `EXECUTE '...' || x`
        end = _sql_end(t, m.end())
        expr = t[m.end():end]
        cut = re.search(r"\b(?:into|using)\b", _QUOTED.sub(lambda q: " " * len(q.group(0)), expr))
        if cut is not None:
            end = m.end() + cut.start()
            expr = t[m.end():end]
        if expr.startswith(("format", "'", "e'", "n'")) or "||" in expr:
            out |= _tokens(t, m.end(), end)
    allp = dict(SQL_RUN_PROCS)
    funcs = dict(SQL_RUN_FUNCS)
    for name, (positions, names) in (routines or {}).items():
        allp.setdefault(name, (positions, names))
        funcs.setdefault(name, positions)
    for m in re.finditer(r"(?<![\w@#$.])([a-z_#][\w#]*)\b", t):
        name = m.group(1)
        if name in funcs and re.match(r"\s*\(", t[m.end():]):
            i = t.index("(", m.end())
            args, _end = _sql_args(t, i)
            positions = funcs[name]
            for k, (x, y) in enumerate(args):
                if positions is None or k in positions:
                    out |= _tokens(t, x, y)
        elif name in allp and not re.match(r"\s*\(", t[m.end():]):
            positions, names = allp[name]
            out |= _proc_args(t, m.end(), _sql_end(t, m.end()), positions, names)
        elif name == "set_config" and settings and re.match(r"\s*\(", t[m.end():]):
            i = t.index("(", m.end())
            args, _end = _sql_args(t, i)
            if len(args) >= 2:
                key = t[args[0][0]:args[0][1]].strip()
                if len(key) >= 2 and key[0] == "'" and key[-1] == "'" and key[1:-1] in settings:
                    out |= _tokens(t, args[1][0], args[1][1])
    return out


_ROOTED = re.compile(r"^(?:[A-Za-z]:|[\\/])")      # a path from a drive or the root: no folder chooses it
_LIST_NAMES = frozenset(("List", "IList", "IEnumerable", "ICollection", "IReadOnlyList", "IReadOnlyCollection",
                         "HashSet", "ISet"))
# names that use reflection on types; and those that look a type up by its name or list them (then every type of
# the file may be the one)
_REFLECT_NAMES = frozenset(("GetMethod", "GetMethods", "GetProperty", "GetProperties", "GetField", "GetFields",
                            "GetMember", "GetMembers", "InvokeMember", "CreateDelegate", "GetConstructor",
                            "GetConstructors", "Activator", "ActivatorUtilities", "GetRuntimeMethod",
                            "GetRuntimeMethods", "GetDeclaredMethod", "GetDeclaredMethods", "MethodInfo"))
_REFLECT_ANY = frozenset(("GetTypes", "GetExportedTypes", "DefinedTypes", "ExportedTypes", "GetAssembly",
                          "GetExecutingAssembly", "GetCallingAssembly", "GetEntryAssembly"))
_ACTIVATORS = frozenset(("CreateInstance", "CreateInstanceFrom", "GetServiceOrCreateInstance", "CreateFactory"))
_TRAILING_SIGN = frozenset(("System.Decimal",))     # default NumberStyles that take a trailing sign
_TEXT_SAME = frozenset(("ToString", "Trim", "TrimEnd", "TrimStart", "ToUpper", "ToLower", "ToUpperInvariant",
                        "ToLowerInvariant"))     # (no argument: the same text, as SQL reads it)
SQL_HOLE = "\x00"          # a piece of a text not read (see _Lowerer.sql_texts)
_SQL_ALTS = 32


def _sql_product(a, b):
    """Each text of `a` followed by each of `b`; past _SQL_ALTS, each side's texts taken together, one after the
    other (as statements: what runs in each is still found)."""
    if len(a) * len(b) > _SQL_ALTS:
        a = [";\n".join(dict.fromkeys(a))] if len(a) > 1 else a
        b = [";\n".join(dict.fromkeys(b))] if len(b) > 1 else b
    return [x + y for x in a for y in b]


def _sql_union(a, b):
    out = list(dict.fromkeys(list(a) + list(b)))
    if len(out) > _SQL_ALTS:
        out = [";\n".join(out)]
    return out


def exec_params(text):
    """The parameters a statement runs as SQL (see sql_runs), with no routines of the file's."""
    return sql_runs(text)


_RUNS_SPECS = {}         # key -> what runs_judge needs to read a command's text (see runs_key)
_RUNS_KEYS = {}          # the spec's text -> its key
_RUNS_LOCK = threading.Lock()
_RUNS_NEXT = [0]


def runs_key(spec):
    """A key for `spec` (routines, settings, the names the file shows run, is that all of it, a procedure's name,
    the parameters in order), that runs_judge finds it by."""
    text = repr(spec)
    with _RUNS_LOCK:
        key = _RUNS_KEYS.get(text)
        if key is None:
            if len(_RUNS_SPECS) > 4096:
                _RUNS_SPECS.clear()
                _RUNS_KEYS.clear()
            _RUNS_NEXT[0] += 1
            key = _RUNS_KEYS[text] = "runs:%d" % _RUNS_NEXT[0]       # (never used again for another spec)
            _RUNS_SPECS[key] = spec
    return key


def _runs_in(text, routines, settings, proc, order):
    if proc:
        name = sql_normal(text).strip()
        if SQL_HOLE in name:
            return set(order), False            # a procedure not named in full: what it runs is not known
        if not name or " " in name:
            return sql_runs(text, routines, settings), True     # (a statement: the command is used otherwise too)
        args = ", ".join(["@" + order[0]] + ["@%s = @%s" % (x, x) for x in order[1:]]) if order else ""
        return sql_runs("exec " + name + " " + args, routines, settings), True
    return sql_runs(text, routines, settings), True


def _parts_alts(parts):
    """The texts the engine's parts of a text (see jh_flowcore._Sym) may be, a number as "0"; (texts, sure):
    not sure where a part is not known."""
    alts = [""]
    sure = True
    for p in parts:
        if isinstance(p, str):
            alts = [a + p for a in alts]
        elif isinstance(p, frozenset):
            alts = _sql_product(alts, sorted(p))
        elif isinstance(p, int):
            if p == 0:
                sure = False
                alts = [a + SQL_HOLE for a in alts]
            else:
                alts = [a + "0" for a in alts]
        elif isinstance(p, tuple) and len(p) == 2 and isinstance(p[1], str):
            texts = sorted(p[0])
            alts = _sql_product(alts, [""] + texts + [x + p[1] + x for x in texts])
        else:
            sure = False
            alts = [a + SQL_HOLE for a in alts]
    return alts, sure


def runs_judge(texts, parts, fixed, key, names):
    """For the engine (TEXT_RUNS): the parameters a command's text runs as a statement or code of its own, as the
    engine computes the text (its fixed texts, or its parts), with what the file shows (see _Lowerer.executed_text);
    and whether that is sure: it is not where a piece of the text is not read, or a parameter it runs is given no
    value the file shows."""
    spec = _RUNS_SPECS.get(key)
    if spec is None:
        return set(), False
    routines, settings, static, closed, proc, order = spec
    run = set(static)
    sure = True
    if not closed:
        if texts is not None:
            alts = list(texts)
        elif parts is not None:
            alts, sure = _parts_alts(parts)
        else:
            alts, sure = [], False
        for t in alts:
            got, ok = _runs_in(t, routines, settings, proc, order)
            run |= got
            sure = sure and ok
    if run - set(order) - set(names):
        sure = False                            # it runs a parameter the file gives no value it shows
    return run, sure


_CREATE = re.compile(r"\bcreate\s+(?:or\s+(?:replace|alter)\s+)?(procedure|proc|function)\s+([a-z_#][\w#]*)\s*")


def sql_routines(texts):
    """The routines the file's SQL creates that run an argument as SQL (dynamic SQL of one of their parameters):
    name -> (positions, parameter names); and the settings dynamic SQL reads back (`current_setting('k')`)."""
    routines = {}
    settings = set()
    for text in texts:
        t = sql_normal(text)
        if "execute" not in t and "exec" not in t:
            continue
        for m in _EXEC_DYNAMIC.finditer(t):
            end = _sql_end(t, m.end())
            for k in re.findall(r"current_setting\s*\(\s*'([^']+)'", t[m.end():end]):
                settings.add(k)
        found = list(_CREATE.finditer(t))
        for i, m in enumerate(found):
            limit = found[i + 1].start() if i + 1 < len(found) else len(t)
            j = m.end()
            params = []
            if t[j:j + 1] == "(":
                args, j = _sql_args(t, j)
                for x, y in args:
                    words = [w for w in t[x:y].split() if w not in ("in", "out", "inout", "variadic")]
                    params.append(words[0].lstrip("@") if words else "")
            else:
                am = re.search(r"\bas\b", t[j:limit])
                head = t[j:j + am.start()] if am else t[j:limit]
                params = [x for x in re.findall(r"@(\w+)", head)]
                j = j + (am.start() if am else len(head))
            body = t[j:limit]
            ran = sql_runs(body, routines, normal=True)
            # PostgreSQL names a parameter bare, or `$n`
            for dm in _EXEC_DYNAMIC.finditer(body):
                end = _sql_end(body, dm.end())
                expr = _QUOTED.sub(" ", body[dm.end():end])
                cut = re.search(r"\b(?:into|using)\b", expr)
                if cut is not None:
                    expr = expr[:cut.start()]
                for w in re.findall(r"(?<![\w@:$.])([a-z_]\w*)\b", expr):
                    ran.add(w)
                for w in re.findall(r"\$(\d+)", expr):
                    if 0 < int(w) <= len(params):
                        ran.add(params[int(w) - 1])
            positions = tuple(k for k, p in enumerate(params) if p and p in ran)
            if positions:
                routines[m.group(2)] = (positions, tuple(params[k] for k in positions))
    return routines, frozenset(settings)


# format providers whose formatting .NET does by its own rules (numbers and dates written as such)
NET_FORMAT_PROVIDERS = frozenset(("System.Globalization.CultureInfo", "System.Globalization.NumberFormatInfo",
                                  "System.Globalization.DateTimeFormatInfo"))
HTTP_REQUEST = "Microsoft.AspNetCore.Http.HttpRequest"
STRING_BUILDER = "System.Text.StringBuilder"

# Parse and TryParse of these give a number or a limited value (a TryParse that is true says its text is one)
PARSE_TYPES = frozenset(("System.Int16", "System.Int32", "System.Int64", "System.Byte", "System.SByte",
                         "System.UInt16", "System.UInt32", "System.UInt64", "System.Decimal", "System.Double",
                         "System.Single", "System.Guid", "System.DateTime", "System.DateTimeOffset", "System.TimeSpan",
                         "System.DateOnly", "System.TimeOnly", "System.Boolean", "System.Numerics.BigInteger",
                         "System.Half", "System.IntPtr", "System.UIntPtr", "System.Int128", "System.UInt128"))
# ... of which a true TryParse proves of the text itself that it is a number's (not a date's, whose writing a
# culture may spell with letters and quotes)
# (Decimal's default styles also take a trailing sign, `5-`: see trail_safe)
GUARD_PARSE_TYPES = frozenset(("System.Int16", "System.Int32", "System.Int64", "System.Byte", "System.SByte",
                               "System.UInt16", "System.UInt32", "System.UInt64", "System.Decimal", "System.Double",
                               "System.Single", "System.Guid", "System.Numerics.BigInteger", "System.Int128",
                               "System.UInt128", "System.IntPtr", "System.UIntPtr", "System.Half"))

# The ADO.NET commands (and the namespaces a `using` brings them from, for a type the facts do not hold)
COMMAND_TYPES = frozenset((
    "Microsoft.Data.SqlClient.SqlCommand", "System.Data.SqlClient.SqlCommand", "Microsoft.Data.Sqlite.SqliteCommand",
    "System.Data.SQLite.SQLiteCommand", "Npgsql.NpgsqlCommand", "MySql.Data.MySqlClient.MySqlCommand",
    "MySqlConnector.MySqlCommand", "Oracle.ManagedDataAccess.Client.OracleCommand", "System.Data.OracleClient.OracleCommand",
    "System.Data.OleDb.OleDbCommand", "System.Data.Odbc.OdbcCommand", "System.Data.Common.DbCommand",
    "System.Data.IDbCommand", "Npgsql.NpgsqlBatchCommand", "Microsoft.Data.SqlClient.SqlBatchCommand",
    "System.Data.Common.DbBatchCommand", "IBM.Data.DB2.DB2Command", "FirebirdSql.Data.FirebirdClient.FbCommand"))
# Data adapters, whose (selectCommandText, ...) constructor makes the select command that `Fill` runs
ADAPTER_TYPES = frozenset((
    "Microsoft.Data.SqlClient.SqlDataAdapter", "System.Data.SqlClient.SqlDataAdapter", "Npgsql.NpgsqlDataAdapter",
    "MySql.Data.MySqlClient.MySqlDataAdapter", "MySqlConnector.MySqlDataAdapter",
    "Oracle.ManagedDataAccess.Client.OracleDataAdapter", "System.Data.OracleClient.OracleDataAdapter",
    "System.Data.OleDb.OleDbDataAdapter", "System.Data.Odbc.OdbcDataAdapter", "System.Data.SQLite.SQLiteDataAdapter",
    "IBM.Data.DB2.DB2DataAdapter", "FirebirdSql.Data.FirebirdClient.FbDataAdapter"))
# A data source's CreateCommand(commandText): a command with that text
DATASOURCE_COMMANDS = frozenset(("Npgsql.NpgsqlDataSource.CreateCommand",
                                 "System.Data.Common.DbDataSource.CreateCommand",
                                 "MySqlConnector.MySqlDataSource.CreateCommand"))
# Npgsql's COPY: the statement it is handed is sent as it is
NPGSQL_COPY = frozenset("Npgsql.NpgsqlConnection." + m + a for m in (
    "BeginTextExport", "BeginTextImport", "BeginBinaryImport", "BeginBinaryExport", "BeginRawBinaryCopy")
    for a in ("", "Async"))
# Sinks the facts may not hold, found by name where the file imports their namespace: (namespace, the receiver's
# type name when it is written, or None for any object of a type not in sight, method) -> (sink, how the text is
# taken: "arg0", or "create" for WMI's InvokeMethod("Create", new object[] { commandLine, ... }))
NAMED_SINKS = {
    ("System.Management.Automation", None, "AddScript"): ("System.Management.Automation.PowerShell.AddScript", "arg0"),
    ("System.Management.Automation", None, "AddCommand"): ("System.Management.Automation.PowerShell.AddCommand",
                                                           "arg0"),
    ("System.Management.Automation", "ScriptBlock", "Create"): ("System.Management.Automation.ScriptBlock.Create",
                                                                "arg0"),
    ("System.Management.Automation", None, "InvokeScript"): (
        "System.Management.Automation.CommandInvocationIntrinsics.InvokeScript", "arg0"),
    ("System.Management", None, "InvokeMethod"): ("System.Management.ManagementClass.InvokeMethod", "create"),
    ("Microsoft.CodeAnalysis.CSharp.Scripting", "CSharpScript", "EvaluateAsync"): (
        "Microsoft.CodeAnalysis.CSharp.Scripting.CSharpScript.EvaluateAsync", "arg0"),
    ("Microsoft.CodeAnalysis.CSharp.Scripting", "CSharpScript", "RunAsync"): (
        "Microsoft.CodeAnalysis.CSharp.Scripting.CSharpScript.RunAsync", "arg0"),
    ("Microsoft.CodeAnalysis.CSharp.Scripting", "CSharpScript", "Create"): (
        "Microsoft.CodeAnalysis.CSharp.Scripting.CSharpScript.Create", "arg0"),
    ("Microsoft.VisualBasic", "Interaction", "Shell"): ("Microsoft.VisualBasic.Interaction.Shell", "arg0"),
}
NAMED_SINK_SYMBOLS = dict((v[0], v[1]) for v in NAMED_SINKS.values())
_COMMAND_NAMES = {}                     # short name -> every command type of that name (in a fixed order)
for _t in sorted(COMMAND_TYPES):
    _COMMAND_NAMES.setdefault(_t.rsplit(".", 1)[1], []).append(_t)
DAPPER = "Dapper.SqlMapper."
EF_RAW = frozenset(("Microsoft.EntityFrameworkCore.RelationalQueryableExtensions.FromSqlRaw",
                    "Microsoft.EntityFrameworkCore.RelationalDatabaseFacadeExtensions.ExecuteSqlRaw",
                    "Microsoft.EntityFrameworkCore.RelationalDatabaseFacadeExtensions.ExecuteSqlRawAsync",
                    "Microsoft.EntityFrameworkCore.RelationalDatabaseFacadeExtensions.SqlQueryRaw"))
EF_INTERPOLATED = frozenset((
    "Microsoft.EntityFrameworkCore.RelationalQueryableExtensions.FromSql",
    "Microsoft.EntityFrameworkCore.RelationalQueryableExtensions.FromSqlInterpolated",
    "Microsoft.EntityFrameworkCore.RelationalDatabaseFacadeExtensions.ExecuteSql",
    "Microsoft.EntityFrameworkCore.RelationalDatabaseFacadeExtensions.ExecuteSqlAsync",
    "Microsoft.EntityFrameworkCore.RelationalDatabaseFacadeExtensions.ExecuteSqlInterpolated",
    "Microsoft.EntityFrameworkCore.RelationalDatabaseFacadeExtensions.ExecuteSqlInterpolatedAsync",
    "Microsoft.EntityFrameworkCore.RelationalDatabaseFacadeExtensions.SqlQuery"))
PROCESS = "System.Diagnostics.Process"
STDIN_WRITES = frozenset(("Write", "WriteLine", "WriteAsync", "WriteLineAsync"))
PSI = "System.Diagnostics.ProcessStartInfo"
# Environment variables a program (or a library or shell it loads) runs, loads code from, or takes options from
# (by name, upper case; a name with one of the prefixes too): request text in one of them is run.
ENV_CODE_VARS = frozenset((
    "GIT_SSH_COMMAND", "GIT_SSH", "GIT_PROXY_COMMAND", "GIT_EXTERNAL_DIFF", "GIT_PAGER", "GIT_EDITOR",
    "GIT_SEQUENCE_EDITOR", "GIT_ASKPASS", "SSH_ASKPASS", "GIT_EXEC_PATH", "GIT_CONFIG_PARAMETERS",
    "GIT_TEMPLATE_DIR", "GIT_DIR", "GIT_CONFIG", "GIT_CONFIG_GLOBAL", "GIT_CONFIG_SYSTEM", "PAGER", "EDITOR",
    "VISUAL", "BROWSER", "MANPAGER", "LESSOPEN", "LESSCLOSE", "BASH_ENV", "ENV", "PROMPT_COMMAND", "PS4",
    "SHELLOPTS", "BASHOPTS", "IFS", "PATH", "PATHEXT", "COMSPEC", "SHELL", "HOME", "XDG_CONFIG_HOME",
    "PERL5OPT", "PERL5LIB", "PERLLIB", "PERL5DB", "PYTHONSTARTUP", "PYTHONPATH", "PYTHONHOME",
    "PYTHONWARNINGS", "RUBYOPT", "RUBYLIB", "NODE_OPTIONS", "NODE_PATH", "JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS",
    "JDK_JAVA_OPTIONS", "CLASSPATH", "DOTNET_STARTUP_HOOKS", "DOTNET_ADDITIONAL_DEPS", "PHPRC",
    "PHP_INI_SCAN_DIR", "SSLKEYLOGFILE", "OPENSSL_CONF", "CURL_HOME", "WGETRC", "NPM_CONFIG_SCRIPT_SHELL"))
ENV_CODE_PREFIXES = ("GIT_CONFIG_", "LD_", "DYLD_", "CORECLR_", "COR_", "DOTNET_", "COMPLUS_", "NPM_CONFIG_",
                     "MSBUILD")
ENV_WRITES = frozenset(("Add", "TryAdd"))
ENV_READS = frozenset(("Remove", "Clear", "ContainsKey", "TryGetValue", "Keys", "Values", "Count", "ContainsValue",
                       "GetEnumerator", "Contains"))
# Types handed to a handler that are never the request's text
SERVICE_TYPES = frozenset((
    "System.Threading.CancellationToken", "Microsoft.AspNetCore.Http.HttpContext",
    "Microsoft.AspNetCore.Http.HttpResponse", "System.Security.Claims.ClaimsPrincipal",
    "System.IServiceProvider", "Microsoft.AspNetCore.Http.HttpRequest"))
REQUEST_PARTS = frozenset((
    "Microsoft.AspNetCore.Routing.RouteValueDictionary", "Microsoft.AspNetCore.Http.IHeaderDictionary",
    "Microsoft.AspNetCore.Http.IRequestCookieCollection",
    "Microsoft.AspNetCore.Http.IFormFile", "Microsoft.AspNetCore.Http.IFormFileCollection",
    "Microsoft.AspNetCore.Http.IFormCollection", "Microsoft.AspNetCore.Http.IQueryCollection",
    "Microsoft.AspNetCore.Http.IHeaderDictionary", "Microsoft.AspNetCore.Http.IRequestCookieCollection",
    "Microsoft.Extensions.Primitives.StringValues", "System.IO.Stream", "System.IO.Pipelines.PipeReader",
    "System.Text.Json.JsonElement", "System.Text.Json.JsonDocument", "System.Text.Json.Nodes.JsonNode",
    "System.Text.Json.Nodes.JsonObject", "System.Uri"))
FROM_ATTRS = frozenset(("FromQuery", "FromRoute", "FromForm", "FromBody", "FromHeader", "AsParameters"))
SERVICE_ATTRS = frozenset(("FromServices", "FromKeyedServices"))
MAP_METHODS = frozenset(("MapGet", "MapPost", "MapPut", "MapDelete", "MapPatch", "MapMethods", "Map", "MapFallback"))
CONTROLLER_BASES = frozenset(("Microsoft.AspNetCore.Mvc.Controller", "Microsoft.AspNetCore.Mvc.ControllerBase"))
PAGE_BASES = frozenset(("Microsoft.AspNetCore.Mvc.RazorPages.PageModel",))
HUB_BASES = frozenset(("Microsoft.AspNetCore.SignalR.Hub", "Microsoft.AspNetCore.SignalR.Hub#1"))
# on a method: the framework routes requests to it, whatever its class
ROUTE_ATTRS = frozenset(("HttpGet", "HttpPost", "HttpPut", "HttpDelete", "HttpPatch", "HttpHead", "HttpOptions",
                         "Route", "AcceptVerbs"))
# on a property: the framework sets it from the request (model binding; a Blazor component's parameters)
BIND_ATTRS = frozenset(("BindProperty", "ModelBinder", "Parameter", "SupplyParameterFromQuery",
                        "SupplyParameterFromForm"))
DBCONTEXT = "Microsoft.EntityFrameworkCore.DbContext"
DBCOMMAND = "System.Data.Common.DbCommand"
TEXT_CONSTANTS_CS = {"System.String.Empty": "", "System.Environment.NewLine": "\n"}
REGEX = "System.Text.RegularExpressions.Regex"
SAFE_REGEX_OPTIONS = frozenset(("None", "Compiled", "CultureInvariant"))
SAFE_COMPARERS = frozenset(("Ordinal", "OrdinalIgnoreCase"))
# String methods, by the name the reading knows the operation by (see METHOD_NAMES in jh_flow's C# tables)
STRING_METHODS = frozenset((
    "Trim", "TrimStart", "TrimEnd", "ToLower", "ToUpper", "ToLowerInvariant", "ToUpperInvariant", "Replace",
    "Substring", "Split", "PadLeft", "PadRight", "Normalize", "Insert", "Remove", "Contains", "StartsWith",
    "EndsWith", "IndexOf", "LastIndexOf", "ToString", "Equals", "CompareTo", "ToCharArray", "IndexOfAny",
    "Clone", "Concat", "Length"))
COLLECTIONS = {
    "System.Collections.Generic.List#1": "list", "System.Collections.Generic.HashSet#1": "set",
    "System.Collections.Generic.SortedSet#1": "set", "System.Collections.Generic.IList#1": "list",
    "System.Collections.Generic.ICollection#1": "list", "System.Collections.Generic.IEnumerable#1": "list",
    "System.Collections.Generic.IReadOnlyList#1": "list", "System.Collections.Generic.IReadOnlyCollection#1": "list",
    "System.Collections.Generic.ISet#1": "set", "System.Collections.Generic.IReadOnlySet#1": "set",
    "System.Collections.Generic.Dictionary#2": "dict", "System.Collections.Generic.IDictionary#2": "dict",
    "System.Collections.Generic.IReadOnlyDictionary#2": "dict", "System.Collections.Generic.SortedDictionary#2": "dict",
    "System.Collections.Concurrent.ConcurrentDictionary#2": "dict",
    "System.Collections.Immutable.ImmutableHashSet#1": "set", "System.Collections.Immutable.ImmutableList#1": "list",
    "System.Collections.Immutable.ImmutableArray#1": "list", "System.Collections.Frozen.FrozenSet#1": "set",
    "System.Collections.Frozen.FrozenDictionary#2": "dict", "System.Collections.Immutable.ImmutableDictionary#2": "dict"}
_EOL = re.compile(r"\r\n|[\n\r\x85  ]")
_IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\Z")

_BIN = {"AddExpression": "+", "SubtractExpression": "-", "MultiplyExpression": "*", "DivideExpression": "/",
        "ModuloExpression": "%", "LeftShiftExpression": "<<", "RightShiftExpression": ">>",
        "UnsignedRightShiftExpression": ">>>", "BitwiseAndExpression": "&", "BitwiseOrExpression": "|",
        "ExclusiveOrExpression": "^"}
_CMP = {"EqualsExpression": "==", "NotEqualsExpression": "!=", "LessThanExpression": "<",
        "LessThanOrEqualExpression": "<=", "GreaterThanExpression": ">", "GreaterThanOrEqualExpression": ">="}
_ASSIGN = {"SimpleAssignmentExpression": None, "AddAssignmentExpression": "+", "SubtractAssignmentExpression": "-",
           "MultiplyAssignmentExpression": "*", "DivideAssignmentExpression": "/", "ModuloAssignmentExpression": "%",
           "AndAssignmentExpression": "&", "OrAssignmentExpression": "|", "ExclusiveOrAssignmentExpression": "^",
           "LeftShiftAssignmentExpression": "<<", "RightShiftAssignmentExpression": ">>",
           "UnsignedRightShiftAssignmentExpression": ">>>", "CoalesceAssignmentExpression": "??"}
_INC = {"PreIncrementExpression": "+", "PostIncrementExpression": "+", "PreDecrementExpression": "-",
        "PostDecrementExpression": "-"}
_TYPE_DECLS = frozenset(("ClassDeclaration", "StructDeclaration", "RecordDeclaration", "RecordStructDeclaration",
                         "InterfaceDeclaration", "EnumDeclaration", "DelegateDeclaration"))
_LAMBDAS = frozenset(("SimpleLambdaExpression", "ParenthesizedLambdaExpression", "AnonymousMethodExpression"))
_WRAPPERS = frozenset(("ParenthesizedExpression", "SuppressNullableWarningExpression", "CheckedExpression",
                       "UncheckedExpression", "RefExpression"))
_ESC = {"'": "'", '"': '"', "\\": "\\", "0": "\0", "a": "\a", "b": "\b", "f": "\f", "n": "\n", "r": "\r",
        "t": "\t", "v": "\v", "e": "\x1b"}


class _NoArgsSite(object):
    """A call with no arguments (a constructor's implicit `: base()`)."""
    def child(self, role, default=None):
        return default


_NoArgs = _NoArgsSite()


class _Unread(Exception):
    """A construct that cannot be lowered faithfully."""


def _type_parameter_like(r):
    """Is a resolver type string the bare name of a type parameter (no `global::`, no keyword)?"""
    x = r.strip()
    while x.endswith(("?", "[]")):
        x = x[:-1] if x.endswith("?") else x[:-2]
    if "<" in x or "(" in x or "." in x or x.startswith("global::"):
        return False
    return x not in KEYWORD_TYPES and x not in ("dynamic", "var")


def norm_type(t):
    """A resolver type (`global::System.Guid`, `int?`, `global::N.C`) as a plain name: `System.Guid`, `int`,
    `N.C`; None for an unknown one."""
    if not t or t == "dynamic":
        return None
    t = t.strip()
    while t.endswith("?"):
        t = t[:-1]
    if t.startswith("global::"):
        t = t[8:]
    if t in _RUNTIME_KEYWORDS:
        t = _RUNTIME_KEYWORDS[t]
    return t


def generic_key(t):
    """`System.Collections.Generic.List<string>` -> `System.Collections.Generic.List#1`."""
    if not t:
        return None
    if "<" not in t:
        return t
    depth = 0
    head = t[:t.index("<")]
    count = 1
    for ch in t[t.index("<"):]:
        if ch == "<":
            depth += 1
        elif ch == ">":
            depth -= 1
        elif ch == "," and depth == 1:
            count += 1
    return head + "#" + str(count)


def norm_symbol(sym):
    """A library member's symbol as a dotted name: `global::System.Diagnostics.Process.Start` ->
    `System.Diagnostics.Process.Start`, `int.Parse` -> `System.Int32.Parse`."""
    if not sym:
        return None
    if sym.startswith("global::"):
        sym = sym[8:]
    head, dot, tail = sym.partition(".")
    if head in KEYWORD_TYPES:
        sym = KEYWORD_TYPES[head] + dot + tail
    return re.sub(r"<[^<>]*>", "", sym)


_NS_CACHE = {}


def _facts_namespaces(facts):
    """Every namespace (and enclosing namespace) a type of the facts is in."""
    got = _NS_CACHE.get(id(facts))
    if got is None:
        got = set()
        for t in (facts.types if facts else ()):
            k = t.replace("global::", "").split("<", 1)[0]
            parts = k.split(".")[:-1]
            for i in range(1, len(parts) + 1):
                got.add(".".join(parts[:i]))
        _NS_CACHE.clear()
        _NS_CACHE[id(facts)] = got
    return got


class _Cand(object):
    """A method of the file a call may name, in the form of the parser's bindings."""
    __slots__ = ("node", "kind", "name", "symbol")

    def __init__(self, node, kind, name):
        self.node = node
        self.kind = kind
        self.name = name
        self.symbol = None


def line_of(starts, offset):
    """The line (from 1) of `offset`, given the offsets `starts` each line begins at."""
    return bisect.bisect_right(starts, offset)


def net_pattern(p):
    """A .NET regular expression written as Python's `re` reads it the same way, or None where the two differ in a
    way this does not translate. The reading judges patterns by Python's rules: .NET's `\\z` is Python's `\\Z`, and
    .NET's `\\Z` (the end, or before a final newline) is Python's `$`; character class subtraction, `\\G` and
    Unicode categories have no counterpart."""
    out = []
    i = 0
    n = len(p)
    inclass = False
    while i < n:
        c = p[i]
        if c == "\\":
            if i + 1 >= n:
                return None
            d = p[i + 1]
            if d in "pPG":
                return None
            if not inclass:
                if d == "z":
                    out.append("\\Z")
                    i += 2
                    continue
                if d == "Z":
                    out.append("$")
                    i += 2
                    continue
                if d == "k":
                    m = re.match(r"\\k(?:<(\w+)>|'(\w+)')", p[i:])
                    if m is None:
                        return None
                    out.append("(?P=%s)" % (m.group(1) or m.group(2)))
                    i += m.end()
                    continue
            out.append(p[i:i + 2])
            i += 2
            continue
        if inclass:
            if c == "-" and i + 1 < n and p[i + 1] == "[":
                return None             # [a-z-[aeiou]]: subtraction
            if c == "]":
                inclass = False
            out.append(c)
            i += 1
            continue
        if c == "[":
            inclass = True
            out.append(c)
            i += 1
            if i < n and p[i] == "^":
                out.append("^")
                i += 1
            if i < n and p[i] == "]":
                out.append("]")
                i += 1
            continue
        if p.startswith("(?<", i) and i + 3 < n and p[i + 3] not in "=!":
            out.append("(?P<")
            i += 3
            continue
        if p.startswith("(?'", i):
            m = re.match(r"\(\?'(\w+)'", p[i:])
            if m is None:
                return None
            out.append("(?P<%s>" % m.group(1))
            i += m.end()
            continue
        out.append(c)
        i += 1
    if inclass:
        return None
    return "".join(out)


def decode_string(text):
    """The value of a C# string or character literal, as written (`"a\\n"`, `@"a""b"`, `\"\"\"raw\"\"\"`,
    `"x"u8`, `'c'`). None when it is not one of those."""
    s = text
    if s.endswith(("u8", "U8")):
        s = s[:-2]
    if s.startswith("'") and s.endswith("'") and len(s) >= 2:
        return _unescape(s[1:-1])
    if s.startswith('"""'):
        return _raw(s)
    if s.startswith('@"') and s.endswith('"'):
        return s[2:-1].replace('""', '"')
    if s.startswith('"') and s.endswith('"') and len(s) >= 2:
        return _unescape(s[1:-1])
    return None


def _unescape(s):
    if "\\" not in s:
        return s
    out = []
    i = 0
    n = len(s)
    while i < n:
        c = s[i]
        if c != "\\" or i + 1 >= n:
            out.append(c)
            i += 1
            continue
        d = s[i + 1]
        if d in _ESC:
            out.append(_ESC[d])
            i += 2
        elif d == "u" and re.match(r"[0-9a-fA-F]{4}", s[i + 2:i + 6]):
            out.append(chr(int(s[i + 2:i + 6], 16)))
            i += 6
        elif d == "U" and re.match(r"[0-9a-fA-F]{8}", s[i + 2:i + 10]):
            cp = int(s[i + 2:i + 10], 16)
            out.append(chr(min(cp, 0x10FFFF)))
            i += 10
        elif d == "x":
            m = re.match(r"[0-9a-fA-F]{1,4}", s[i + 2:])
            if not m:
                raise _Unread("bad escape")
            out.append(chr(int(m.group(0), 16)))
            i += 2 + len(m.group(0))
        else:
            raise _Unread("bad escape")
    return "".join(out)


def _raw(s):
    m = re.match(r'("{3,})', s)
    q = m.group(1)
    if not s.endswith(q) or len(s) < 2 * len(q):
        raise _Unread("raw string")
    body = s[len(q):-len(q)]
    lines = _EOL.split(body)
    if len(lines) == 1:
        return body
    # multi-line: the first and last lines are the delimiters' own; the last one's blanks are every line's indent
    indent = lines[-1]
    if indent.strip():
        raise _Unread("raw string")
    out = []
    for ln in lines[1:-1]:
        if ln.startswith(indent):
            out.append(ln[len(indent):])
        elif not ln.strip():
            out.append("")
        else:
            raise _Unread("raw string")
    return "\n".join(out)


def _interp_text(raw, kind, dollars):
    """A piece of literal text of an interpolated string as it reads."""
    if kind == "raw":
        return raw
    if kind == "verbatim":
        raw = raw.replace('""', '"')
    else:
        raw = _unescape(raw)
    return raw.replace("{{", "{").replace("}}", "}")


def parse_composite(fmt, nargs):
    """A composite format string (`string.Format`): [text, (index, alignment, format) ...] pieces, or None when it
    is not one .NET would accept with `nargs` arguments."""
    out = []
    buf = []
    i = 0
    n = len(fmt)
    while i < n:
        c = fmt[i]
        if c == "{":
            if i + 1 < n and fmt[i + 1] == "{":
                buf.append("{")
                i += 2
                continue
            j = fmt.find("}", i)
            if j < 0:
                return None
            m = re.match(r"\s*(\d+)\s*(?:,\s*(-?\d+)\s*)?(?::(.*))?\Z", fmt[i + 1:j], re.S)
            if not m or int(m.group(1)) >= nargs or (m.group(3) is not None and "{" in m.group(3)):
                return None
            if buf:
                out.append("".join(buf))
                buf = []
            out.append((int(m.group(1)), m.group(2), m.group(3)))
            i = j + 1
        elif c == "}":
            if i + 1 < n and fmt[i + 1] == "}":
                buf.append("}")
                i += 2
                continue
            return None
        else:
            buf.append(c)
            i += 1
    if buf:
        out.append("".join(buf))
    return out


# The namespaces an ASP.NET Core project imports for every file (the web SDK's implicit usings). A file is read
# with them, as its project compiles it; a name the file binds itself still comes first.
IMPLICIT_USINGS = ("System", "System.Collections.Generic", "System.IO", "System.Linq", "System.Net.Http",
                   "System.Net.Http.Json", "System.Threading", "System.Threading.Tasks", "Microsoft.AspNetCore.Builder",
                   "Microsoft.AspNetCore.Hosting", "Microsoft.AspNetCore.Http", "Microsoft.AspNetCore.Routing",
                   "Microsoft.Extensions.Configuration", "Microsoft.Extensions.DependencyInjection",
                   "Microsoft.Extensions.Hosting", "Microsoft.Extensions.Logging")
PREFIX = "".join("global using %s;" % u for u in IMPLICIT_USINGS) + "\n"


class _Cls(object):
    """What the front end knows of a type declared in the file."""
    __slots__ = ("node", "name", "outer", "inner", "scope", "kind", "static", "base", "lib_bases", "methods",
                 "ctors", "props", "controller", "page", "bind_all", "full", "primary", "enum_members", "parts",
                 "fields", "tostring", "hub", "action_base", "partial", "formattable")

    def __init__(self, node, name):
        self.node = node
        self.name = name
        self.outer = self.inner = self.scope = None
        self.kind = node.kind
        self.static = False
        self.base = None            # a _Cls of the file this one derives from
        self.lib_bases = ()         # library types it derives from (dotted)
        self.methods = {}           # id(declaration) -> the member's name in the reading
        self.ctors = []             # instance constructors, in order
        self.props = {}             # id(property declaration) -> (getter name or None, setter name or None)
        self.controller = self.page = self.bind_all = False
        self.hub = False            # a SignalR hub: its public methods are called by clients
        self.action_base = False    # a type of the file a controller derives from: its public methods are actions
        self.partial = False        # declared `partial`: other parts, out of sight, may call any member
        self.full = None            # the dotted name the resolver types it by
        self.primary = None         # a primary constructor's parameter list
        self.enum_members = set()
        self.parts = [node]         # partial declarations
        self.fields = {}            # id(parser binding of a primary constructor parameter) -> member name
        self.tostring = None        # the name of its own ToString() override, when it has one
        self.formattable = None     # ... of its ToString(format, provider) (IFormattable's)


class _Ctx(object):
    """The function being lowered."""
    __slots__ = ("scope", "cls", "static", "outs", "refs", "labels", "breaks", "node", "module", "slot_inits",
                 "hoist")

    def __init__(self, scope, cls=None, static=False, node=None, module=False):
        self.scope = scope
        self.cls = cls
        self.static = static
        self.outs = None            # out/ref parameters handed back in a tuple with the result
        self.refs = ()
        self.labels = 0
        self.breaks = []            # the label a `break` in a switch section leaves by, innermost last
        self.node = node
        self.module = module
        self.slot_inits = []        # statements that start the function: what its start informations hold
        self.hoist = []             # statements to run before the statement being lowered (see slots_for)


def _words(text):
    return set(re.findall(r"[A-Za-z_]+", text))


class _Lowerer(object):
    def __init__(self, tree, text, path, facts, shift):
        self.tree = tree
        self.src = text                 # the text as parsed (with the implicit usings in front)
        self.shift = shift              # ... whose length the file's own offsets are behind
        self.path = path
        self.facts = facts
        orig = text[shift:]
        self.line_starts = [0] + [m.end() for m in _EOL.finditer(orig)]
        self.bindings = []
        self.scopes = [ir.Scope(0, "module", None)]
        self.bmap = {}                  # id(parser binding) -> IR binding
        self.imports = {}               # ref -> IR binding of its import
        self.import_names = {}
        self.classes = {}               # id(type declaration) -> _Cls
        self.by_full = {}               # dotted type name -> _Cls
        self.by_name = {}               # simple name -> [_Cls]
        self.statics = {}               # id(parser binding of a static field or property) -> IR binding
        self.parents = {}
        self.uses = {}                  # id(parser binding) -> a type a use of it has
        self.handler_lambdas = set()    # id(lambda) handed to Map*
        self.handler_methods = set()    # id(method declaration) handed to Map*
        self.services = set()           # types the file registers as services
        self.ctx = _Ctx(0, module=True)
        self.module_stmts = []          # module statements made while lowering members (static fields)
        self.temps = 0
        self.unread_lines = []
        self.cond_stack = []
        self.cond_nodes = []
        self.key_nodes = {}         # id(declaration) -> (declaration, "local" or another kind)
        self.slots = {}             # key -> (program, arguments, list) variables of a start information
        self.slot_keys = {}         # those variables -> the keys that name the object
        self.once_memo = {}
        self.declared_names = None
        self.method_names = None
        self.group_uses = None
        self.reflected_memo = None
        self.delegate_memo = None
        self.decls_by_name = None
        self.writes_memo = None
        self.callers_memo = None
        self.sql_file_memo = None
        self.getter_names = None
        self.exec_sites = {}            # command key -> [(names a text runs as SQL, sink's place, command, offset)]
        self.extra_sites = {}           # place -> sinks added beside the one there (see extra_site)
        self.usings_ok = None
        self.start_escapes = set()  # keys of start informations handed on where the reading does not follow
        self.list_used = set()      # id of the slots whose argument list is added to
        self.mnames = {}
        self.namespaces = list(IMPLICIT_USINGS)
        self.aliases = {}

    # -- places --------------------------------------------------------------------------------------------------
    def pos(self, offset):
        o = max(0, offset - self.shift)
        i = bisect.bisect_right(self.line_starts, o) - 1
        return i + 1, o - self.line_starts[i]

    def place(self, site):
        if type(site) is tuple:
            return site
        if type(site) is ir.Node:
            return (site.line, site.col, site.end_line, site.end_col)
        a = self.pos(site.start)
        b = self.pos(site.end)
        return (a[0], a[1], b[0], b[1])

    def node(self, site, kind, **fields):
        line, col, eline, ecol = self.place(site)
        if (eline, ecol) < (line, col):
            eline, ecol = line, col
        return ir.Node(kind, line, col, eline, ecol, **fields)

    def text_of(self, n):
        return self.src[n.start:n.end]

    # -- bindings ------------------------------------------------------------------------------------------------
    def new_binding(self, name, kind, scope, line=1):
        b = ir.Binding(len(self.bindings), name, kind, scope, line)
        self.bindings.append(b)
        return b.id

    def new_scope(self, kind, parent):
        s = ir.Scope(len(self.scopes), kind, parent)
        self.scopes.append(s)
        return s.id

    def temp(self, site, scope=None):
        self.temps += 1
        name = "$t%d" % self.temps
        b = self.new_binding(name, "temp", self.ctx.scope if scope is None else scope, self.place(site)[0])
        return b

    def name_node(self, site, b):
        return self.node(site, "Name", id=self.bindings[b].name, binding=b)

    def local_binding(self, pb, kind="local"):
        """The IR variable of a parser binding of a local, a parameter or a pattern variable."""
        key = id(pb)
        b = self.bmap.get(key)
        if b is None:
            line = self.pos(pb.start)[0] if pb.start is not None else 1
            b = self.bmap[key] = self.new_binding(pb.name, kind, self.ctx.scope, line)
        return b

    def builtin(self, site, name):
        return self.node(site, "Name", id=name, binding=None)

    def import_ref(self, site, ref):
        """A name bound to an import of the library thing known by the dotted `ref`."""
        b = self.imports.get(ref)
        if b is None:
            mod, _dot, last = ref.rpartition(".")
            base = last or ref
            name = base
            k = self.import_names.get(base, 0)
            if k:
                name = "%s`%d" % (base, k + 1)
            self.import_names[base] = k + 1
            b = self.imports[ref] = self.new_binding(name, "import", 0)
        return self.name_node(site, b)

    def unknown(self, site, why):
        return self.node(site, "Unknown", why=why)

    def unread_stmt(self, site, why):
        self.unread_lines.append((self.place(site)[0], why))
        return self.node(site, "UnknownStmt", why="unread: " + why)

    def const(self, site, value, typ="str"):
        return self.node(site, "Const", value=value, type=typ)

    def arg(self, site, value, name=None, spread=""):
        return self.node(site, "Arg", value=value, name=name, spread=spread)

    def call(self, site, func, args, new=False, optional=False):
        return self.node(site, "Call", func=func, args=[a if a.kind == "Arg" else self.arg(a, a) for a in args],
                         new=new, optional=optional)

    def member(self, site, obj, name, optional=False):
        return self.node(site, "Member", obj=obj, name=name, optional=optional)

    def derived(self, site, sources, why):
        return self.node(site, "Derived", sources=[s for s in sources if s is not None], why=why)

    def seq(self, site, exprs):
        return exprs[0] if len(exprs) == 1 else self.node(site, "Sequence", exprs=exprs)

    def assign_expr(self, site, target, value, aug=None):
        return self.node(site, "AssignExpr", target=target, value=value, aug=aug)

    def assign(self, site, target, value, aug=None, decl=None):
        return self.node(site, "Assign", targets=[target], value=value, aug=aug, decl=decl)

    def expr_stmt(self, site, value):
        if value.kind == "Assign":
            return value                # (a statement the expression was lowered to: see builder_call)
        if value.kind == "Sequence" and len(value.exprs) == 1:
            value = value.exprs[0]
        return self.node(site, "Expr", value=value)

    # -- types ---------------------------------------------------------------------------------------------------
    def typ(self, n):
        """The plain name of the static type of expression `n`, or None (also for a type parameter: the parser
        gives its bare name, which says nothing of the value)."""
        if n is None:
            return None
        r = cs.type_of(n)
        if r and _type_parameter_like(r):
            return None
        return norm_type(r)

    def decl_type(self, t):
        """The dotted type a written type node stands for, as the parser resolves it (an alias followed), for what
        a value's text can be; None when it is not resolved, or is (or is made of) a type parameter. Never by its
        spelling: `using Guid = System.String;` makes `Guid` text."""
        if t is None:
            return None
        for x in cs.walk(t):
            if x.kind in ("IdentifierName", "GenericName"):
                bl = x.binding
                bl = bl if isinstance(bl, list) else ([bl] if bl is not None else [])
                if any(getattr(b, "kind", None) == "type_parameter" for b in bl):
                    return None
        r = cs.type_of(t)
        if not r or _type_parameter_like(r):
            return None
        return norm_type(r)

    def lineage(self, t, depth=0):
        """`t` and every type it derives from or implements (dotted names, generic arity as `#n`)."""
        out = []
        todo = [t]
        seen = set()
        while todo and len(out) < 64:
            x = todo.pop()
            if not x:
                continue
            key = generic_key(x)
            if key in seen:
                continue
            seen.add(key)
            out.append(key)
            c = self.by_full.get(key)
            if c is not None:
                if c.base is not None:
                    todo.append(c.base.full)
                todo.extend(c.lib_bases)
                continue
            rec = self.facts.types.get("global::" + key) if self.facts else None
            if rec is not None:
                for b in [rec.get("base")] + list(rec.get("ifaces", ())):
                    if b and b != "object":
                        todo.append(norm_type(b))
        return out

    def derives(self, t, names):
        return t is not None and any(k in names for k in self.lineage(t))

    def is_enum(self, t):
        if t is None:
            return False
        c = self.by_full.get(t)
        if c is not None:
            return c.kind == "EnumDeclaration"
        rec = self.facts.types.get("global::" + t) if self.facts else None
        return rec is not None and rec.get("k") == "Enum"

    def text_kind(self, t):
        """How a value of static type `t` is written as text: "num", "unum", "lim", "text", "sb" or None."""
        if t is None:
            return None
        if t in SIGNED_TYPES:
            return "num"
        if t in UNSIGNED_TYPES:
            return "unum"
        if t in LIMITED_TYPES or self.is_enum(t):
            return "lim"
        if t in TEXT_TYPES:
            return "text"
        if t == STRING_BUILDER:
            return "sb"
        return None

    def qualify(self, text):
        """A type as written (`Guid`, `List<string>`, `int?`) as the dotted name it binds to, when it is a keyword
        type, a type of the file or a library type the file's namespaces bring; else None."""
        if not text:
            return None
        t = text.strip().rstrip("?").strip()
        if t.startswith("global::"):
            t = t[8:]
        if t in KEYWORD_TYPES:
            return t
        if t.endswith("[]"):
            return None
        base = t.split("<", 1)[0].strip()
        key = generic_key(t)
        c = self.by_full.get(key)
        if c is not None:
            return c.full
        cands = self.by_name.get(base.rsplit(".", 1)[-1], ())
        if cands and "." not in base:
            return cands[0].full
        if not self.facts:
            return None
        if "global::" + key in self.facts.types:
            return key
        for ns in self.namespaces:
            if "global::" + ns + "." + key in self.facts.types:
                return ns + "." + key
        return None

    def binding_type(self, pb):
        """The dotted static type of a parser variable (its uses' type, else what its declared type names)."""
        if pb is None or isinstance(pb, list):
            return None
        t = self.uses.get(id(pb))
        if t:
            return t
        t = self.qualify(pb.expanded_type or pb.type)
        if t in _RUNTIME_KEYWORDS:
            t = _RUNTIME_KEYWORDS[t]
        return t

    # -- modifiers and attributes --------------------------------------------------------------------------------
    def modifiers(self, decl):
        """The modifier words written before a declaration's type or name."""
        stop = decl.identifier.start if decl.identifier is not None else decl.end
        for c in decl.children:
            if c.kind != "AttributeList" and c.start < stop:
                stop = c.start
                break
        pos = decl.start
        out = set()
        for c in decl.children:
            if c.kind == "AttributeList" and c.end <= stop:
                out |= _words(self.src[pos:c.start])
                pos = c.end
        out |= _words(self.src[pos:stop])
        return out

    def attributes(self, decl):
        """The names of the attributes on a declaration, without `Attribute` and namespaces."""
        out = set()
        for c in decl.children:
            if c.kind == "AttributeList":
                for a in c.children:
                    if a.kind == "Attribute":
                        t = a.child("type") or (a.children[0] if a.children else None)
                        if t is None:
                            continue
                        name = self.text_of(t).rsplit(".", 1)[-1].strip()
                        if name.endswith("Attribute"):
                            name = name[:-9]
                        out.add(name)
        return out

    def attribute_args(self, decl, name):
        for c in decl.children:
            if c.kind == "AttributeList":
                for a in c.children:
                    if a.kind == "Attribute":
                        t = a.child("type") or (a.children[0] if a.children else None)
                        if t is not None and self.text_of(t).rsplit(".", 1)[-1].strip() in (name, name + "Attribute"):
                            al = a.child("arguments") or next(
                                (x for x in a.children if x.kind == "AttributeArgumentList"), None)
                            return [x for x in (al.children if al is not None else ()) if x.kind == "AttributeArgument"]
        return None

    # -- the file ------------------------------------------------------------------------------------------------
    def prepare(self):
        """Parent links, the types the file declares, the services it registers and its handlers."""
        parents = self.parents
        stack = [self.tree]
        while stack:
            n = stack.pop()
            for c in n.children:
                parents[id(c)] = n
                stack.append(c)
        self.namespaces = list(IMPLICIT_USINGS)
        self.aliases = {}
        for n in cs.walk(self.tree):
            k = n.kind
            if k == "UsingDirective" and n.start >= self.shift:
                t = n.child("type") or n.child("name")
                words = _words(self.src[n.start:t.start if t is not None else n.end])
                if t is None:
                    continue
                target = re.sub(r"\s+", "", self.text_of(t)).replace("global::", "")
                if n.identifier is not None or "=" in self.src[n.start:n.end]:
                    name = n.identifier.value if n.identifier is not None else None
                    if name:
                        self.aliases[name] = target
                elif "static" not in words:
                    self.namespaces.append(target)
            elif k in ("NamespaceDeclaration", "FileScopedNamespaceDeclaration"):
                t = n.child("name")
                if t is not None:
                    self.namespaces.append(re.sub(r"\s+", "", self.text_of(t)))
            elif k in _TYPE_DECLS and k != "DelegateDeclaration":
                self.declare_type(n)
        for c in list(self.classes.values()):
            self.type_bases(c)
        for c in list(self.classes.values()):
            self.type_roles(c)
        for c in list(self.classes.values()):
            x = c.base if c.controller else None
            seen = set()
            while x is not None and id(x) not in seen and len(seen) < 32:
                seen.add(id(x))
                x.action_base = True        # MVC takes a controller's inherited public methods for actions
                x = x.base
        # services the file registers (`AddScoped<IRepo, Repo>()`, `AddDbContext<Db>()`): never request input
        for n in cs.walk(self.tree):
            if n.kind == "GenericName" and n.identifier is not None and n.identifier.value.startswith(
                    ("Add", "TryAdd")):
                b = n.binding
                b = b[0] if isinstance(b, list) and b else b
                sym = norm_symbol(getattr(b, "symbol", None)) if b is not None and not isinstance(b, list) else None
                if sym and sym.startswith(("Microsoft.Extensions.DependencyInjection.",
                                           "Microsoft.EntityFrameworkCore.")):
                    tl = n.child("type_arguments")
                    for t in (tl.children if tl is not None else ()):
                        q = self.type_name(t)
                        if q:
                            self.services.add(q)
            elif n.kind == "InvocationExpression":
                self.note_map(n)
                self.note_service(n)

    def note_service(self, n):
        """`services.AddSingleton(new Provider(..))`, `AddScoped(typeof(Repo))`, `AddSingleton(sp => new X(..))`:
        the types a registration names by its arguments are services too."""
        f = self.strip(n.child("expression"))
        nm = f.child("name") if f is not None and f.kind == "SimpleMemberAccessExpression" else None
        if nm is None or nm.identifier is None or not nm.identifier.value.startswith(("Add", "TryAdd")):
            return
        b = nm.binding
        b = b[0] if isinstance(b, list) and b else b
        sym = norm_symbol(getattr(b, "symbol", None)) if b is not None else None
        if not (sym and sym.startswith("Microsoft.Extensions.DependencyInjection.")):
            return
        al = n.child("arguments")
        for a in (al.children if al is not None else ()):
            if a.kind != "Argument":
                continue
            for m in cs.walk(a):
                if m.kind in ("ObjectCreationExpression", "TypeOfExpression"):
                    t = m.child("type")
                    q = self.type_name(t) if t is not None else None
                    if q:
                        self.services.add(q)

    def type_full(self, n):
        names = []
        p = n
        while p is not None:
            if p.kind in _TYPE_DECLS and p.identifier is not None:
                names.append(p.identifier.value)
            elif p.kind in ("NamespaceDeclaration", "FileScopedNamespaceDeclaration"):
                t = p.child("name")
                if t is not None:
                    names.append(re.sub(r"\s+", "", self.text_of(t)))
            p = self.parents.get(id(p))
        full = ".".join(reversed(names))
        fs = [x for x in self.tree.children if x.kind == "FileScopedNamespaceDeclaration"]
        if fs and not any(p.kind == "FileScopedNamespaceDeclaration" for p in self.ancestors(n)):
            t = fs[0].child("name")
            if t is not None and fs[0].start < n.start:
                full = re.sub(r"\s+", "", self.text_of(t)) + "." + full
        return full

    def ancestors(self, n):
        out = []
        p = self.parents.get(id(n))
        while p is not None:
            out.append(p)
            p = self.parents.get(id(p))
        return out

    def declare_type(self, n):
        full = self.type_full(n)
        c = self.by_full.get(full)
        if c is not None:                    # another part of a partial type
            c.parts.append(n)
            self.classes[id(n)] = c
            return
        c = _Cls(n, n.identifier.value if n.identifier is not None else "$anon")
        c.full = full
        mods = self.modifiers(n)
        c.static = "static" in mods
        self.classes[id(n)] = c
        self.by_full[full] = c
        self.by_name.setdefault(c.name, []).append(c)
        if n.kind == "EnumDeclaration":
            for m in n.children:
                if m.kind == "EnumMemberDeclaration" and m.identifier is not None:
                    c.enum_members.add(m.identifier.value)

    def type_name(self, t):
        """The dotted name a written type stands for (None when unknown)."""
        if t is None:
            return None
        b = t.binding
        if isinstance(b, list):
            b = b[0] if b else None
        if b is not None and getattr(b, "kind", None) == "type" and b.node is not None:
            c = self.classes.get(id(b.node))
            if c is not None:
                return c.full
        text = re.sub(r"\s+", "", self.text_of(t))
        if text in self.aliases:
            text = self.aliases[text]
        return self.qualify(text)

    def type_bases(self, c):
        lib = []
        for part in c.parts:
            bl = part.child("bases")
            for sb in (bl.children if bl is not None else ()):
                t = sb.child("type") or (sb.children[0] if sb.children else None)
                if t is None:
                    continue
                b = t.binding
                if isinstance(b, list):
                    b = b[0] if b else None
                if b is not None and getattr(b, "kind", None) == "type" and b.node is not None \
                        and id(b.node) in self.classes:
                    base = self.classes[id(b.node)]
                    if base.kind != "InterfaceDeclaration" and c.base is None and base is not c:
                        c.base = base
                    elif base.kind == "InterfaceDeclaration":
                        lib.append(base.full)
                    continue
                q = self.type_name(t)
                if q is None:
                    text = re.sub(r"\s+", "", self.text_of(t))
                    q = "?" + text
                lib.append(q)
            pl = part.child("parameters")
            if pl is not None and c.primary is None:
                c.primary = pl
        c.lib_bases = tuple(lib)

    def inherited_attrs(self, c):
        """The attributes on a type and on every type of the file it derives from (the framework's attributes
        that make a role are all inherited)."""
        attrs = set()
        seen = set()
        x = c
        while x is not None and id(x) not in seen and len(seen) < 32:
            seen.add(id(x))
            for part in x.parts:
                attrs |= self.attributes(part)
            x = x.base
        return attrs

    def file_attribute(self, name):
        """Does the file declare an attribute class of this name (so `[name]` is not the framework's)?"""
        return bool(self.by_name.get(name) or self.by_name.get(name + "Attribute"))

    def type_roles(self, c):
        line = self.lineage(c.full)
        attrs = self.inherited_attrs(c)
        c.partial = any("partial" in self.modifiers(part) for part in c.parts)
        unresolved = [k for k in line if k.startswith("?")]
        if c.kind in ("ClassDeclaration", "RecordDeclaration") and not c.static:
            if "NonController" in attrs and not self.file_attribute("NonController"):
                pass
            elif any(k in CONTROLLER_BASES for k in line) or "ApiController" in attrs or "Controller" in attrs:
                c.controller = True
            elif any(k.endswith("Controller") or k.endswith("ControllerBase") for k in unresolved):
                c.controller = True         # a base the facts do not hold, named as one (a library's)
            elif c.name.lower().endswith("controller"):
                c.controller = True         # MVC matches the suffix without case, whatever the base
            # a page: by its base or [PageModel] (inherited), or a base out of sight (which may be a PageModel)
            if any(k in PAGE_BASES for k in line) or "PageModel" in attrs or unresolved:
                c.page = True
            if any(k in HUB_BASES for k in line) or any(re.match(r"\?(?:[\w.]*\.)?Hub(?:#1)?\Z", k)
                                                         for k in unresolved):
                c.hub = True
            c.bind_all = "BindProperties" in attrs

    def note_map(self, n):
        """A minimal-API registration: what it hands over as the handler is called with request input."""
        f = n.child("expression")
        if f is None or f.kind not in ("SimpleMemberAccessExpression", "MemberBindingExpression"):
            return
        name = f.child("name")
        if name is None or name.identifier is None or name.identifier.value not in MAP_METHODS:
            return
        b = name.binding
        bs = b if isinstance(b, list) else [b]
        ok = False
        for x in bs:
            sym = norm_symbol(getattr(x, "symbol", None)) if x is not None else None
            if sym and sym.startswith("Microsoft.AspNetCore."):
                ok = True
        if not ok and b is not None:
            return
        if not ok:
            # an extension the facts do not hold: the receiver must be one the framework's own, or one whose type
            # is not known (`app.MapGroup(..).MapGet(..).MapGet(..)`). Taking a handler for one only ever makes
            # what reaches a sink more the request's, never less.
            rec = f.child("expression")
            rt = self.typ(rec) if rec is not None else None
            if not ((rt is not None and rt.startswith("Microsoft.AspNetCore.")) or
                    (rec is not None and self.open_type(rec))):
                return
        al = n.child("arguments")
        for a in (al.children if al is not None else ()):
            e = a.child("expression") or (a.children[-1] if a.children else None)
            while e is not None and e.kind in _WRAPPERS | {"CastExpression"}:
                e = e.child("expression") or e.child("operand")
            if e is None:
                continue
            if e.kind in _LAMBDAS:
                self.handler_lambdas.add(id(e))
            elif e.kind in ("IdentifierName", "SimpleMemberAccessExpression", "GenericName"):
                nb = e.binding if e.kind != "SimpleMemberAccessExpression" else e.child("name").binding
                for x in (nb if isinstance(nb, list) else [nb]):
                    if x is not None and getattr(x, "node", None) is not None and \
                            x.kind in ("method", "local_function"):
                        self.handler_methods.add(id(x.node))

    # -- members -------------------------------------------------------------------------------------------------
    def member_decls(self, c):
        """The member declarations of a type, every part of it."""
        out = []
        for part in c.parts:
            for m in part.children:
                if m.role == "member" or m.kind in ("FieldDeclaration", "EventFieldDeclaration"):
                    out.append(m)
        return out

    def is_static(self, decl):
        mods = self.modifiers(decl)
        return "static" in mods or "const" in mods

    def method_key(self, decl):
        """(name, parameter types) of a method declaration."""
        pl = decl.child("parameters")
        types = []
        for p in (pl.children if pl is not None else ()):
            if p.kind == "Parameter":
                t = p.child("type")
                types.append(re.sub(r"\s+", "", self.text_of(t)) if t is not None else "?")
        return decl.identifier.value if decl.identifier is not None else "$m", tuple(types)

    def name_methods(self):
        """A name in the reading for every method of the file: its own name when no other method of the file has
        that name with other parameter types; else the name with a mark of its signature. A method that overrides
        (or implements) another has the same parameter types and so the same name in the reading."""
        sigs = {}
        decls = []
        for c in self.by_full.values():
            for m in self.member_decls(c):
                if m.kind in ("MethodDeclaration", "OperatorDeclaration", "ConversionOperatorDeclaration"):
                    k = self.method_key(m)
                    sigs.setdefault(k[0], set()).add(k[1])
                    decls.append((c, m, k))
        self.mnames = {}
        for c, m, k in decls:
            ss = sorted(sigs[k[0]])
            name = k[0] if len(ss) == 1 else "%s`%d" % (k[0], ss.index(k[1]) + 1)
            if self.is_static(m) and m.kind == "MethodDeclaration":
                # no call on an object reaches a static method: its name in the reading is not one a member
                # read on an object of an unknown type has (that read would keep its calls from being all in
                # sight)
                name += "`s"
            if k[0] == "ToString" and not k[1] and m.kind == "MethodDeclaration" and \
                    "override" not in self.modifiers(m) and not self.is_static(m):
                # a ToString() that hides object.ToString (`new`, or no `override`): what concatenation and
                # interpolation call is the override above it, so it has a name of its own in the reading
                name += "`new"
            self.mnames[id(m)] = name
            c.methods[id(m)] = name
            if k[0] == "ToString" and not k[1] and "`new" not in name and "`s" not in name:
                c.tostring = name
            if k[0] == "ToString" and len(k[1]) == 2 and not self.is_static(m):
                c.formattable = name

    def field_name(self, pb):
        return pb.name

    def owner_of(self, pb):
        """The _Cls a member's binding belongs to."""
        node = pb.node
        for p in self.ancestors(node):
            if p.kind in _TYPE_DECLS:
                return self.classes.get(id(p))
        return None

    def static_binding(self, pb):
        """The variable of the file that holds a static field (or auto-property) of a type."""
        key = (id(pb.node), pb.name)
        b = self.statics.get(key)
        if b is None:
            c = self.owner_of(pb)
            name = (c.name + "." if c is not None else "") + pb.name
            b = self.statics[key] = self.new_binding(name, "local", 0, self.pos(pb.start)[0] if pb.start else 1)
        return b

    def prop_kind(self, decl):
        """How a property declaration is read: "field" (an auto-property: a stored value), "computed" (a getter
        with a body), or "init" for a record's positional property."""
        if decl.kind == "Parameter":
            return "field"
        if decl.child("body") is not None and decl.child("body").kind == "ArrowExpressionClause":
            return "computed"
        al = decl.child("accessors")
        if al is None:
            return "field"
        for a in al.children:
            if a.child("body") is not None:
                return "computed"
        return "field"

    def accessor(self, decl, which):
        al = decl.child("accessors")
        for a in (al.children if al is not None else ()):
            if a.kind.startswith(which):
                return a
        return None

    def lower_type(self, c):
        """A type of the file: a class (its members methods and fields as the reading's classes have them), with
        its static fields as variables of the file."""
        if c.kind == "EnumDeclaration" or (c.kind == "InterfaceDeclaration" and not self.has_bodies(c)):
            return []
        site = c.node
        cscope = self.new_scope("class", 0)
        outer = self.new_binding(c.name, "class", 0, self.place(site)[0])
        inner = self.new_binding(c.name, "class", cscope, self.place(site)[0])
        c.outer, c.inner, c.scope = outer, inner, cscope
        return [(c, cscope, outer, inner)]

    def has_bodies(self, c):
        """Does a type hold code of its own: a member with a body (an interface's default methods), or a static
        field's initializer?"""
        for m in self.member_decls(c):
            for x in cs.walk(m):
                if x.kind in ("Block", "ArrowExpressionClause", "EqualsValueClause"):
                    return True
        return False

    def type_body(self, c):
        """The statements of a class body (run after every class is declared, so that each can name the others)."""
        cscope = c.scope
        saved = self.ctx
        self.ctx = _Ctx(cscope, c, False, c.node)
        body = []
        fields = []
        ctors = []
        static_inits = []
        for m in self.member_decls(c):
            k = m.kind
            try:
                if k in ("FieldDeclaration", "EventFieldDeclaration"):
                    static = self.is_static(m)
                    vd = m.child("declaration")
                    for d in (vd.children if vd is not None else ()):
                        if d.kind != "VariableDeclarator":
                            continue
                        init = d.child("initializer")
                        if static:
                            b = self.static_key_binding(d, d.identifier.value, c)
                            if init is not None:
                                self.ctx = _Ctx(0, c, True, m, module=True)
                                v = self.ex(init.child("value") or init.children[0])
                                self.ctx = _Ctx(cscope, c, False, c.node)
                                static_inits.append(self.assign(d, self.name_node(d, b), v))
                        else:
                            v = self.field_init(d, init, c)
                            fields.append(self.assign(d, self.member(d, self.node(d, "This"), d.identifier.value), v))
                elif k == "PropertyDeclaration":
                    pk = self.prop_kind(m)
                    static = self.is_static(m)
                    if c.kind == "InterfaceDeclaration" and pk == "field" and not static:
                        continue            # the implementer's to give: no value of the interface's own
                    name = m.identifier.value
                    attrs = self.attributes(m)
                    if pk == "field":
                        init = m.child("initializer")
                        if static:
                            b = self.static_key_binding(m, name, c)
                            if init is not None:
                                self.ctx = _Ctx(0, c, True, m, module=True)
                                v = self.ex(init.child("value") or init.children[0])
                                self.ctx = _Ctx(cscope, c, False, c.node)
                                static_inits.append(self.assign(m, self.name_node(m, b), v))
                        else:
                            fields.append(self.assign(m, self.member(m, self.node(m, "This"), name),
                                                      self.field_init(m, init, c)))
                            if self.bound_property(c, m, attrs):
                                # model binding converts it to its type first (a number, a date, an enum ...)
                                rv = self.request_text(m, name)
                                tk = self.text_kind(self.decl_type(m.child("type")))
                                if self.element_class(m.child("type"))[0] is not None:
                                    rv = self.member_source(m, m.child("type"), rv, 0, True)
                                    tk = None
                                if tk in ("num", "unum", "lim"):
                                    rv = self.call(m, self.builtin(m, {"num": NUM, "unum": UNUM, "lim": LIM}[tk]),
                                                   [rv])
                                fields.append(self.assign(m, self.member(m, self.node(m, "This"), name), rv))
                    else:
                        body.extend(self.property_methods(c, m, static))
                elif k in ("MethodDeclaration", "OperatorDeclaration", "ConversionOperatorDeclaration"):
                    if m.child("body") is None:
                        continue            # abstract, partial or extern: no body to read
                    static = self.is_static(m)
                    handler = self.handler_kind(c, m, static)
                    fn = self.method(m, self.mnames.get(id(m), m.identifier.value if m.identifier else "$op"),
                                     c, static, handler)
                    body.append(self.store_method(m, c, self.mnames.get(id(m)) or fn.name, fn, static))
                elif k == "ConstructorDeclaration":
                    if self.is_static(m):
                        fn = self.method(m, "$cctor", c, True, None)
                        body.append(self.store_method(m, c, "$cctor", fn, True))
                        static_inits.append(self.expr_stmt(m, self.call(m, self.member(
                            m, self.name_node(m, c.outer), "$cctor"), [])))
                    else:
                        pass                # see list_ctors
                elif k == "DestructorDeclaration":
                    fn = self.method(m, "$dtor", c, False, None)
                    body.append(self.store_method(m, c, "$dtor", fn, False))
                elif k == "IndexerDeclaration":
                    body.extend(self.property_methods(c, m, False, indexer=True))
                elif k == "EventDeclaration":
                    body.extend(self.property_methods(c, m, self.is_static(m)))
            except _Unread as e:
                body.append(self.unread_stmt(m, str(e)))
        # a primary constructor's parameters are fields of each object (a record's are its properties)
        if c.primary is not None:
            for p in c.primary.children:
                if p.kind == "Parameter" and p.identifier is not None:
                    c.fields[(id(p), p.identifier.value)] = p.identifier.value
        elsewhere = self.open_stores(c, c.node)
        if elsewhere is not None:
            body.append(elsewhere)
        # the constructors: each a method of its own (`$ctor1` ...), called on the object `new` made
        for m, name in c.ctors:
            try:
                if m is c.primary:
                    fn = self.primary_ctor(c)
                else:
                    fn = self.method(m, name, c, False, None, ctor=True)     # (open_member: by its own words)
                body.append(self.store_method(m, c, name, fn, False))
            except _Unread as e:
                body.append(self.unread_stmt(m, str(e)))
        self.ctx = saved
        return fields + body, static_inits

    def list_ctors(self, c):
        """The instance constructors of a type, each with its name in the reading."""
        i = 0
        for m in self.member_decls(c):
            if m.kind == "ConstructorDeclaration" and not self.is_static(m):
                i += 1
                c.ctors.append((m, "$ctor%d" % i))
        if c.primary is not None and c.kind in ("ClassDeclaration", "StructDeclaration", "RecordDeclaration",
                                                 "RecordStructDeclaration"):
            c.ctors.append((c.primary, "$ctor0"))

    def static_key_binding(self, decl, name, c):
        key = (id(decl), name)
        b = self.statics.get(key)
        if b is None:
            b = self.statics[key] = self.new_binding(c.name + "." + name, "local", 0, self.place(decl)[0])
        return b

    def field_init(self, d, init, c):
        if init is not None:
            return self.ex(init.child("value") or init.children[0])
        return self.const(d, None, "undefined")

    def bound_property(self, c, m, attrs):
        """Does the framework set this property from the request: model binding (`[BindProperty]`,
        `[ModelBinder]`, `[FromQuery]` ..., or `[BindProperties]` on its type or a base), or a Blazor component's
        parameter (`[Parameter]`, `[SupplyParameterFromQuery]`, `[SupplyParameterFromForm]`)?"""
        if attrs & BIND_ATTRS or attrs & FROM_ATTRS:
            return True
        if c.bind_all and "BindNever" not in attrs:
            mods = self.modifiers(m)
            return "public" in mods and (self.accessor(m, "Set") is not None or self.accessor(m, "Init") is not None)
        return False

    def request_text(self, site, name):
        """Text of the request, as model binding hands it to a property or parameter called `name`."""
        req = self.call(site, self.builtin(site, REQ), [])
        return self.node(site, "Index", obj=self.member(site, req, "Form"), key=self.const(site, name),
                         optional=False)

    def store_method(self, m, c, name, fn, static):
        if static:
            target = self.member(m, self.name_node(m, c.inner), name)
        else:
            target = self.member(m, self.node(m, "This"), name)
        return self.assign(m, target, fn)

    def property_methods(self, c, m, static, indexer=False):
        """A property with a body: its getter `get_P` and setter `set_P` as methods."""
        out = []
        name = "this" if indexer else m.identifier.value
        body = m.child("body")
        if body is not None and body.kind == "ArrowExpressionClause":
            fn = self.function(m, "get_" + name, self.params_of(m) if indexer else [], body, c, static,
                               open_=self.open_member(c, m))
            out.append(self.store_method(m, c, "get_" + name, fn, static))
            return out
        bound = not indexer and self.bound_property(c, m, self.attributes(m))
        for which, prefix in (("Get", "get_"), ("Set", "set_"), ("Init", "set_"), ("Add", "add_"),
                              ("Remove", "remove_")):
            a = self.accessor(m, which)
            if a is None:
                continue
            ab = a.child("body")
            if ab is None:
                continue
            extra = ["value"] if prefix in ("set_", "add_", "remove_") else []
            mark = None
            if extra and bound:
                # the framework calls the setter with what the request holds (converted to the property's type)
                mark = self.bound_kind(m)
            fn = self.function(a, prefix + name, self.params_of(m) if indexer else [], ab, c, static,
                               value_param=bool(extra), open_=self.open_member(c, m, a), value_mark=mark)
            out.append(self.store_method(a, c, prefix + name, fn, static))
        return out

    def params_of(self, decl):
        pl = decl.child("parameters")
        return [p for p in (pl.children if pl is not None else ()) if p.kind == "Parameter"]

    def open_mark(self, decl):
        line, col, _el, _ec = self.place(decl)
        return self.builtin((line, col, line, col + 1), OPEN)

    def bound_kind(self, prop):
        """How the framework hands a bound property its value: "src", or "conv"/"convu" converted to a number,
        bool, Guid, date or enum first (as for a handler's parameter of that type)."""
        t = prop.child("type")
        tk = self.text_kind(self.decl_type(t))
        return {"num": "conv", "unum": "convu", "lim": "convu"}.get(tk, "src")

    def private_type(self, c):
        """Can no code in another file name type `c`: a `file` type, a nested type that is private (by the word,
        or by having no access word), or a type inside one?"""
        for part in c.parts:
            for p in [part] + self.ancestors(part):
                if p.kind not in _TYPE_DECLS:
                    continue
                mods = self.modifiers(p)
                if "file" in mods:
                    return True
                nested = any(a.kind in _TYPE_DECLS for a in self.ancestors(p))
                if nested and not (mods & {"public", "internal", "protected"}):
                    return True
        return False

    def may_implement(self, c):
        """May a public method of `c` implement an interface (or a member of a type out of sight)?"""
        seen = set()
        x = c
        while x is not None and id(x) not in seen and len(seen) < 32:
            seen.add(id(x))
            if x.lib_bases:
                return True
            x = x.base
        return False

    def handed_on(self, m):
        """Does the file use method `m` other than by calling it (a method group, a delegate; `nameof` aside)?"""
        got = self.group_uses
        if got is None:
            got = self.group_uses = set()
            for n in cs.walk(self.tree):
                if n.kind not in ("IdentifierName", "GenericName"):
                    continue
                bl = n.binding
                bl = bl if isinstance(bl, list) else ([bl] if bl is not None else [])
                decls = [b.node for b in bl if getattr(b, "kind", None) in ("method", "local_function") and
                         getattr(b, "node", None) is not None]
                if not decls:
                    continue
                p = self.parents.get(id(n))
                callee = n
                if p is not None and p.kind in ("SimpleMemberAccessExpression", "PointerMemberAccessExpression",
                                                "MemberBindingExpression") and p.child("name") is n:
                    callee = p
                    p = self.parents.get(id(p))
                if p is not None and p.kind == "InvocationExpression" and p.child("expression") is callee:
                    continue
                if any(a.kind == "InvocationExpression" and self.strip(a.child("expression")) is not None and
                       self.strip(a.child("expression")).kind == "IdentifierName" and
                       self.text_of(self.strip(a.child("expression"))) == "nameof" for a in self.ancestors(n)):
                    continue
                for d in decls:
                    got.add(id(d))
                    # (the declaration a binding names may be a part of it: its parameters' owner counts too)
                    pp = self.parents.get(id(d))
                    if pp is not None:
                        got.add(id(pp))
        return id(m) in got

    def open_member(self, c, m, accessor=None):
        """May code outside the file call member `m` of type `c` (`None`: its primary constructor), so that its
        parameters are not only what the file's own calls hand it? A member is closed only when it is private (by
        the word or by default), or public in a type no other file can name; and even then not when it overrides,
        is virtual, abstract, partial or extern, implements an interface explicitly, or the file hands it on as a
        method group or delegate. A partial type's other parts are out of sight: none of its members is closed."""
        if c is None:
            return False
        if c.partial or c.kind == "InterfaceDeclaration" or id(c) in self.reflected_classes():
            return True                     # (reflection may call any member of a type it reaches)
        if m is None:
            return not self.private_type(c)
        mods = self.modifiers(m)
        if mods & {"override", "virtual", "abstract", "partial", "extern"}:
            return True
        if m.child("ExplicitInterfaceSpecifier") is not None or self.handed_on(m):
            return True
        if accessor is not None:
            am = self.accessor_words(accessor)
            if "private" in am and "protected" not in am:
                return False
            if am & {"internal", "protected"}:
                mods = mods | am
        if mods & {"public", "internal", "protected"}:
            return not self.private_type(c) or self.may_implement(c)
        return False

    def accessor_words(self, a):
        text = self.src[a.start:a.end]
        mm = re.match(r"\s*(?:\[[^\]]*\]\s*)*((?:[a-z]+\s+)*)(?:get|set|init)\b", text)
        return _words(mm.group(1)) if mm else set()

    def handler_kind(self, c, m, static):
        """Is method `m` of `c` one the framework calls with request input: a controller action, a Razor Page
        handler, or a method handed to `Map*`? Its kind, or None."""
        if id(m) in self.handler_methods:
            return "map"
        if m.kind != "MethodDeclaration":
            return None
        mods = self.modifiers(m)
        attrs = self.attributes(m)
        if "JSInvokable" in attrs:
            return "js"                     # called from the browser's script, static or not
        if static:
            return None
        if ("NonAction" in attrs and not self.file_attribute("NonAction")) or \
                ("NonHandler" in attrs and not self.file_attribute("NonHandler")):
            return None
        own = "override" not in mods and "abstract" not in mods
        if attrs & ROUTE_ATTRS and own:
            return "action"
        public = "public" in mods
        if (c.controller or c.action_base) and public and own:
            return "action"
        if c.hub and public and own:
            return "hub"
        if c.page and public and own and m.identifier is not None and re.match(r"On.", m.identifier.value):
            return "page"                   # Razor Pages maps On<any verb>[Handler][Async]
        return None

    def method(self, m, name, c, static, handler, ctor=False):
        body = m.child("body")
        if body is None:
            body = next((x for x in m.children if x.kind in ("Block", "ArrowExpressionClause")), None)
        return self.function(m, name, self.params_of(m), body, c, static, handler=handler, ctor=ctor,
                             open_=self.open_member(c, m))

    def primary_ctor(self, c):
        """A primary constructor: its parameters stored as the object's fields (a record's as its properties)."""
        site = c.primary
        scope = self.new_scope("function", c.scope)
        saved = self.ctx
        self.ctx = _Ctx(scope, c, False, site)
        params = []
        body = []
        for p in c.primary.children:
            if p.kind != "Parameter" or p.identifier is None:
                continue
            b = self.decl_binding(p, p.identifier.value, "param")
            params.append(self.node(p, "Param", binding=b, default=None, form="plain"))
            body.append(self.assign(p, self.member(p, self.node(p, "This"), p.identifier.value),
                                    self.name_node(p, b)))
        base = self.base_call(c)
        if base is not None:
            body.append(base)
        self.ctx = saved
        decorators = [self.open_mark(site)] if self.open_member(c, None) else []
        return self.node(site, "Function", name="$ctor0", params=params, body=body, is_async=False,
                         generator=False, arrow=False, decorators=decorators, scope=scope)

    def base_call(self, c, init=None):
        """What a constructor's `: base(...)` / `: this(...)` runs first."""
        if init is None:
            for part in c.parts:
                bl = part.child("bases")
                for sb in (bl.children if bl is not None else ()):
                    if sb.kind == "PrimaryConstructorBaseType":
                        init = sb
        if init is None:
            return None
        al = init.child("arguments")
        args = [self.ex(self.arg_expr(a)) for a in (al.children if al is not None else ()) if a.kind == "Argument"]
        owner = c if init.kind == "ThisConstructorInitializer" else (
            c.base if c.base is not None and c.base.ctors is not None else None)
        targets = self.pick_ctors(owner, init) if owner is not None else []
        if targets:
            out = None
            base = init.kind != "ThisConstructorInitializer" and owner is not c and owner.outer is not None
            for i, target in enumerate(reversed(targets)):
                vals = args if i == 0 else [self.clone(v) for v in args]
                if base:
                    # the base type's own constructor, on this object: by name on `this` it would be this type's
                    # constructor of the same name (`$ctor1` of each)
                    one = self.call(init, self.member(init, self.name_node(init, owner.outer), target),
                                    [self.node(init, "This")] + vals)
                else:
                    one = self.call(init, self.member(init, self.node(init, "This"), target), vals)
                out = one if out is None else self.node(init, "Cond", test=self.unknown(init, "which constructor"),
                                                        body=one, orelse=out)
            return self.expr_stmt(init, out)
        if not args:
            return None
        return self.expr_stmt(init, self.derived(init, args, "the base type's constructor"))

    def pick_ctor(self, c, site):
        """The name of the constructor of `c` a call (`new`, `: this(...)`) with these arguments runs, when the
        arguments choose one; else None (see pick_ctors)."""
        fits = self.pick_ctors(c, site)
        return fits[0] if len(fits) == 1 else None

    def pick_ctors(self, c, site):
        """The names of the constructors of `c` the arguments of a call may run: those whose parameters their
        number fits, less those a written text or number argument cannot convert to. (The parser does not bind
        constructors.)"""
        if not c.ctors:
            return []
        al = site.child("arguments")
        argl = [a for a in (al.children if al is not None else ()) if a.kind == "Argument"]
        n = len(argl)
        fits = []
        for m, name in c.ctors:
            ps = self.params_of(m) if m.kind != "ParameterList" else [p for p in m.children if p.kind == "Parameter"]
            lo = len([p for p in ps if p.child("default") is None and "params" not in self.modifiers_param(p)])
            hi = len(ps) if not any("params" in self.modifiers_param(p) for p in ps) else 10 ** 6
            if not lo <= n <= hi:
                continue
            ok = True
            for a, p in zip(argl, ps):
                if self.arg_name(a) or "params" in self.modifiers_param(p):
                    break
                ak = self.text_kind(self.typ(self.arg_expr(a)))
                pk = self.text_kind(self.decl_type(p.child("type")))
                if (ak == "text" and pk in ("num", "unum", "lim")) or (pk == "text" and ak in ("num", "unum", "lim")):
                    ok = False
                    break
            if ok:
                fits.append(name)
        return fits

    def ctor_params(self, c, ctor):
        decl = next((m for m, name in c.ctors if name == ctor), None)
        return self.params_of(decl) if decl is not None and decl.kind != "ParameterList" else \
            [p for p in (decl.children if decl is not None else ()) if p.kind == "Parameter"]

    def modifiers_param(self, p):
        stop = p.identifier.start if p.identifier is not None else p.end
        t = p.child("type")
        if t is not None:
            stop = min(stop, t.start)
        pos = p.start
        for ch in p.children:
            if ch.kind == "AttributeList":
                pos = max(pos, ch.end)
        return _words(self.src[pos:stop])

    def decl_binding(self, node, name, kind="local"):
        key = (id(node), name)
        b = self.bmap.get(key)
        if b is None:
            b = self.bmap[key] = self.new_binding(name, kind, self.ctx.scope, self.place(node)[0])
        return b

    # -- functions -----------------------------------------------------------------------------------------------
    def function(self, decl, name, params, body, c, static, handler=None, ctor=False, value_param=False,
                 arrow=False, lam=False, open_=False, value_mark=None):
        parent = self.ctx.scope if (lam or c is None or self.ctx.cls is not c or not self.ctx.scope) else c.scope
        if not lam and c is not None and c.scope is not None:
            parent = c.scope
        scope = self.new_scope("function", parent)
        saved = self.ctx
        self.ctx = _Ctx(scope, c if c is not None else saved.cls, static if not lam else saved.static, decl)
        try:
            ps = []
            decorators = []
            prologue = []
            if open_:
                decorators.append(self.open_mark(decl))
            for p in params:
                pname = p.identifier.value if p.identifier is not None else "$p"
                b = self.decl_binding(p, pname, "param")
                dflt = p.child("default")
                dv = None
                if dflt is not None:
                    dv = self.ex(dflt.child("value") or dflt.children[0])
                ps.append(self.node(p, "Param", binding=b, default=dv, form="plain"))
                if handler is not None:
                    how = self.classify_param(p, handler)
                    if how is not None:
                        decorators.append(self.param_mark(p, how))
                    if how == "src":
                        prologue.extend(self.entry_models(p, b))
            if value_param:
                b = self.decl_binding(decl, "value", "param")
                ps.append(self.node(decl, "Param", binding=b, default=None, form="plain"))
                if value_mark is not None:
                    decorators.append(self.param_mark(decl, value_mark))
            stmts = list(prologue)
            if ctor:
                init = next((x for x in decl.children if x.kind in ("BaseConstructorInitializer",
                                                                     "ThisConstructorInitializer")), None)
                if init is not None:
                    st = self.base_call(c, init)
                    if st is not None:
                        stmts.append(st)
                elif c is not None and c.base is not None and c.base.ctors:
                    target = self.pick_ctor(c.base, _NoArgs)
                    if target is not None and c.base.outer is not None:
                        # (on the base type by its own name: see base_call)
                        stmts.append(self.expr_stmt(decl, self.call(decl, self.member(
                            decl, self.name_node(decl, c.base.outer), target), [self.node(decl, "This")])))
            generator = False
            if body is None:
                pass
            elif body.kind == "Block":
                stmts.extend(self.block(body))
                generator = self.has_yield(body)
            else:
                e = body.child("expression") if body.kind == "ArrowExpressionClause" else body
                if e is None and body.children:
                    e = body.children[0]
                if e is not None:
                    rv = self.ex(e)
                    stmts.extend(self.ctx.hoist)
                    self.ctx.hoist = []
                    stmts.append(self.node(e, "Return", value=rv))
            if self.ctx.slot_inits:
                stmts = self.ctx.slot_inits + stmts
            is_async = "async" in (self.modifiers(decl) if decl.kind not in _LAMBDAS else
                                   _words(self.src[decl.start:decl.start + 6]))
        finally:
            self.ctx = saved
        return self.node(decl, "Function", name=name, params=ps, body=stmts, is_async=is_async,
                         generator=generator, arrow=arrow, decorators=decorators, scope=scope)

    def has_yield(self, body):
        stack = [body]
        while stack:
            n = stack.pop()
            if n.kind in ("YieldReturnStatement", "YieldBreakStatement"):
                return True
            for ch in n.children:
                if ch.kind not in _LAMBDAS and ch.kind != "LocalFunctionStatement":
                    stack.append(ch)
        return False

    def param_type(self, p):
        t = p.child("type")
        if t is None:
            return None, ""
        text = re.sub(r"\s+", "", self.text_of(t))
        return self.type_name(t), text

    def classify_param(self, p, handler):
        """What the framework hands a handler's parameter: "src" request text (or a model made of it), "conv" a
        number made of it (signed), "convu" a value of a type whose text is never the request's (a bool, a Guid, a
        date, an enum, an unsigned number), or None (a service, the request object, a cancellation token)."""
        attrs = self.attributes(p)
        if attrs & SERVICE_ATTRS:
            return None
        q, text = self.param_type(p)
        base = text.rstrip("?")
        elem = None
        m = re.match(r"(?:(?:System\.Collections\.Generic\.)?(?:List|IEnumerable|IList|ICollection|"
                     r"IReadOnlyList|IReadOnlyCollection|HashSet|ISet)<(.+)>|(.+)\[\])\Z", base)
        if m:
            elem = (m.group(1) or m.group(2)).rstrip("?")
        # converted to a number (a bool, a date ...) first: by the type it resolves to, never by its spelling
        rt = (self.decl_type(p.child("type")) or "").rstrip("?")
        relem = None
        m = re.match(r"(?:(?:System\.Collections\.Generic\.)?(?:List|IEnumerable|IList|ICollection|"
                     r"IReadOnlyList|IReadOnlyCollection|HashSet|ISet)<(.+)>|(.+)\[\])\Z", rt)
        if m:
            relem = norm_type((m.group(1) or m.group(2)).rstrip("?"))
            if relem is not None and _type_parameter_like(relem):
                relem = None
        for qt in ([rt] if m is None else [relem]):
            if not qt:
                continue
            kind = self.text_kind(qt)
            if kind == "num":
                return "conv"
            if kind in ("unum", "lim"):
                return "convu" if not self.is_enum(qt) else "conv"
        if attrs & FROM_ATTRS:
            return "src"
        if q is None:
            if base in ("string", "object", "dynamic") or elem in ("string", "object"):
                return "src"
            return "src"                    # a type the file does not declare and the facts do not hold
        if q in SERVICE_TYPES or q == HTTP_REQUEST:
            return None
        if q in REQUEST_PARTS or q in ("string", "object", "char"):
            return "src"
        if q in self.services or self.derives(q, (DBCONTEXT,)):
            return None
        c = self.by_full.get(q)
        if c is not None:
            if c.kind == "InterfaceDeclaration":
                return None
            return "src"                    # a model the framework binds from the request
        rec = self.facts.types.get("global::" + generic_key(q)) if self.facts else None
        if rec is not None:
            if q.startswith(("System.Collections.", "Microsoft.Extensions.Primitives.")):
                return "src"
            return None                     # a library type: a service the container hands over
        return "src"

    def param_mark(self, p, how):
        """The mark on a parameter that says what the framework hands it (see the C# tables' PARAM_SOURCES)."""
        line, col, _el, _ec = self.place(p)
        at = (line, col, line, col + 1)
        src = self.builtin(at, SRC)
        if how == "src":
            return src
        return self.call(at, src, [self.builtin(at, CONV if how == "conv" else CONVU)])

    # -- statements ----------------------------------------------------------------------------------------------
    def block(self, n):
        items = n.children if n.kind == "Block" else [n]
        out = []
        # a local function named before the line that declares it is defined first; any other where it stands
        # (what it reads of the function around it is then what that holds when it is defined)
        early = set()
        for st in items:
            if st.kind == "LocalFunctionStatement" and self.named_before(items, st):
                early.add(id(st))
                out.extend(self.local_function(st))
        for st in items:
            if st.kind != "LocalFunctionStatement":
                out.extend(self.stmt(st))
            elif id(st) not in early:
                out.extend(self.local_function(st))
        return out

    def named_before(self, items, st):
        """Is the local function `st` named anywhere in `items` before its own statement?"""
        for x in items:
            if x is st:
                return False
            for m in cs.walk(x):
                if m.kind == "IdentifierName" and m.identifier is not None and \
                        m.identifier.value == st.identifier.value:
                    for b in self.bindings_of(m):
                        if b.node is st:
                            return True
        return False

    def local_function(self, st):
        b = self.decl_binding(st, st.identifier.value, "function")
        try:
            fn = self.function(st, st.identifier.value, self.params_of(st), st.child("body") or next(
                (x for x in st.children if x.kind in ("Block", "ArrowExpressionClause")), None),
                self.ctx.cls, self.ctx.static, lam=True, arrow=True,
                handler="map" if id(st) in self.handler_methods else None)
        except _Unread as e:
            return [self.unread_stmt(st, str(e))]
        return [self.node(st, "Def", binding=b, value=fn)]

    def stmt(self, n):
        saved = self.ctx.hoist
        self.ctx.hoist = []
        try:
            out = self.stmt1(n)
        except _Unread as e:
            out = [self.unread_stmt(n, str(e))]
        pre = self.ctx.hoist
        self.ctx.hoist = saved
        return pre + out if pre else out

    def body_of(self, n):
        if n is None:
            return []
        if n.kind == "Block":
            return self.block(n)
        if n.kind == "LocalFunctionStatement":
            return self.local_function(n)
        return self.stmt(n)

    def stmt1(self, n):
        k = n.kind
        if k == "Block":
            return self.block(n)
        if k == "GlobalStatement":
            return self.stmt(n.children[0]) if n.children else []
        if k == "ExpressionStatement":
            e = n.child("expression") or (n.children[0] if n.children else None)
            return self.expr_statement(e) if e is not None else []
        if k == "LocalDeclarationStatement":
            return self.declaration(n.child("declaration"))
        if k == "IfStatement":
            test = self.ex(n.child("condition"))
            body = self.body_of(n.child("statement") or n.child("body"))
            els = n.child("else")
            orelse = []
            if els is not None:
                inner = els.child("statement") or (els.children[0] if els.children else None)
                orelse = self.body_of(inner)
            return [self.node(n, "If", test=test, body=body, orelse=orelse)]
        if k == "WhileStatement":
            self.ctx.breaks.append(None)
            try:
                body = self.body_of(n.child("statement") or n.child("body"))
            finally:
                self.ctx.breaks.pop()
            return [self.node(n, "While", test=self.ex(n.child("condition")), body=body, orelse=[],
                              post_test=False, update=[])]
        if k == "DoStatement":
            self.ctx.breaks.append(None)
            try:
                body = self.body_of(n.child("statement") or n.child("body"))
            finally:
                self.ctx.breaks.pop()
            return [self.node(n, "While", test=self.ex(n.child("condition")), body=body, orelse=[],
                              post_test=True, update=[])]
        if k == "ForStatement":
            out = []
            decl = n.child("declaration")
            if decl is not None:
                out.extend(self.declaration(decl))
            for x in n.children:
                if x.role == "initializer":
                    out.extend(self.expr_statement(x))
            cond = n.child("condition")
            test = self.ex(cond) if cond is not None else self.const(n, True, "bool")
            update = []
            for x in n.children:
                if x.role == "incrementor":
                    update.extend(self.expr_statement(x))
            self.ctx.breaks.append(None)
            try:
                body = self.body_of(n.child("statement") or n.child("body"))
            finally:
                self.ctx.breaks.pop()
            out.append(self.node(n, "While", test=test, body=body, orelse=[], post_test=False, update=update))
            return out
        if k in ("ForEachStatement", "ForEachVariableStatement"):
            it = self.ex(n.child("expression") or n.child("collection"))
            pre = []
            if k == "ForEachStatement":
                target = self.name_node(n, self.decl_binding(n, n.identifier.value)) if n.identifier else \
                    self.name_node(n, self.temp(n))
            else:
                tb = self.temp(n)
                target = self.name_node(n, tb)
                var = n.child("variable") or n.child("designation")
                pre = self.deconstruct(var, self.name_node(n, tb))
            self.ctx.breaks.append(None)
            try:
                body = pre + self.body_of(n.child("statement") or n.child("body"))
            finally:
                self.ctx.breaks.pop()
            form = "await" if re.match(r"await\b", self.src[n.start:n.start + 5]) else "each"
            return [self.node(n, "For", target=target, iter=it, body=body, orelse=[], form=form)]
        if k == "ReturnStatement":
            e = n.child("expression")
            return [self.node(n, "Return", value=self.ex(e) if e is not None else None)]
        if k == "ThrowStatement":
            e = n.child("expression")
            return [self.node(n, "Raise", value=self.ex(e) if e is not None else None, cause=None)]
        if k == "TryStatement":
            body = self.body_of(n.child("block") or n.child("body"))
            handlers = []
            final = []
            for x in n.children:
                if x.kind == "CatchClause":
                    handlers.append(self.catch(x))
                elif x.kind == "FinallyClause":
                    final = self.body_of(x.child("block") or x.child("body") or (x.children[0] if x.children else None))
            return [self.node(n, "Try", body=body, handlers=handlers, orelse=[], final=final)]
        if k == "UsingStatement":
            out = []
            decl = n.child("declaration")
            if decl is not None:
                out.extend(self.declaration(decl))
            e = n.child("expression")
            if e is not None:
                out.append(self.expr_stmt(e, self.ex(e)))
            out.extend(self.body_of(n.child("statement") or n.child("body")))
            return out
        if k in ("LockStatement",):
            e = n.child("expression")
            out = [self.expr_stmt(e, self.ex(e))] if e is not None else []
            return out + self.body_of(n.child("statement") or n.child("body"))
        if k in ("CheckedStatement", "UncheckedStatement", "UnsafeStatement"):
            return self.body_of(n.child("block") or (n.children[-1] if n.children else None))
        if k == "FixedStatement":
            out = []
            decl = n.child("declaration")
            if decl is not None:
                out.extend(self.declaration(decl))
            return out + self.body_of(n.child("statement") or n.child("body"))
        if k == "SwitchStatement":
            return self.switch(n)
        if k == "BreakStatement":
            lab = self.ctx.breaks[-1] if self.ctx.breaks else None
            return [self.node(n, "Break", label=lab)]
        if k == "ContinueStatement":
            return [self.node(n, "Continue", label=None)]
        if k == "YieldReturnStatement":
            e = n.child("expression")
            return [self.expr_stmt(n, self.node(n, "Yield", value=self.ex(e) if e is not None else None,
                                                delegate=False))]
        if k == "YieldBreakStatement":
            return [self.node(n, "Return", value=None)]
        if k == "EmptyStatement":
            return []
        if k == "LabeledStatement":
            inner = next((x for x in n.children), None)
            return [self.node(n, "Labeled", label="L$" + (n.identifier.value if n.identifier else "?"),
                              body=self.body_of(inner))]
        if k == "GotoStatement" or k == "GotoCaseStatement" or k == "GotoDefaultStatement":
            raise _Unread("goto")
        if k == "LocalFunctionStatement":
            return self.local_function(n)
        if k == "Unknown":
            raise _Unread("the parser could not read it (%s)" % getattr(n, "reason", "unknown"))
        if k in _TYPE_DECLS:
            return []                       # a type declared among the statements: lowered with the others
        raise _Unread("statement %s" % k)

    def catch(self, x):
        decl = x.child("declaration")
        typ = None
        b = None
        if decl is not None:
            t = decl.child("type")
            q = self.type_name(t) if t is not None else None
            typ = self.import_ref(t, q) if q else self.unknown(t or decl, "exception type")
            if decl.identifier is not None:
                b = self.decl_binding(decl, decl.identifier.value, "catch")
        body = []
        flt = x.child("filter")
        if flt is not None:
            cond = flt.child("condition") or (flt.children[0] if flt.children else None)
            if cond is not None:
                body.append(self.node(flt, "If", test=self.node(flt, "UnaryOp", op="not", operand=self.ex(cond)),
                                      body=[self.node(flt, "Raise", value=None, cause=None)], orelse=[]))
        body.extend(self.body_of(x.child("block") or x.child("body")))
        return self.node(x, "Handler", type=typ, binding=b, body=body)

    def declaration(self, vd):
        if vd is None:
            return []
        out = []
        for d in vd.children:
            if d.kind != "VariableDeclarator" or d.identifier is None:
                continue
            init = d.child("initializer")
            b = self.decl_binding(d, d.identifier.value)
            if init is None:
                continue
            v = init.child("value") or (init.children[0] if init.children else None)
            if v is None:
                continue
            out.append(self.assign(d, self.name_node(d, b), self.ex(v), decl="let"))
        return out

    def deconstruct(self, var, value):
        """`var (a, b) = value` / `(x, y) = value`: each part from the tuple, by position."""
        out = []
        parts = []
        if var is None:
            return out
        if var.kind == "DeclarationExpression":
            var = var.child("designation") or var
        if var.kind == "ParenthesizedVariableDesignation":
            parts = [x for x in var.children if x.kind.endswith("Designation")]
        elif var.kind == "TupleExpression":
            parts = [self.arg_expr(a) for a in var.children if a.kind == "Argument"]
        else:
            parts = [var]
        tb = self.temp(var)
        out.append(self.assign(var, self.name_node(var, tb), value))
        for i, p in enumerate(parts):
            item = self.node(p, "Index", obj=self.name_node(p, tb), key=self.const(p, i, "num"), optional=False)
            if p.kind == "SingleVariableDesignation":
                out.append(self.assign(p, self.name_node(p, self.decl_binding(p, p.identifier.value)), item))
            elif p.kind in ("ParenthesizedVariableDesignation", "TupleExpression"):
                out.extend(self.deconstruct(p, item))
            elif p.kind == "DiscardDesignation" or (p.kind == "IdentifierName" and p.binding is None
                                                    and p.identifier is not None and p.identifier.value == "_"):
                continue
            elif p.kind == "DeclarationExpression":
                out.extend(self.deconstruct(p, item))
            else:
                out.extend(self.store(p, item))
        return out

    def switch(self, n):
        """A switch statement: its sections as a chain of tests in a block a `break` leaves."""
        self.ctx.labels += 1
        label = "S$%d" % self.ctx.labels
        subj = n.child("condition") or n.child("expression")
        s0 = self.strip(subj)
        sb = self.bindings_of(s0) if s0 is not None and s0.kind == "IdentifierName" else []
        if sb and sb[0].kind in ("local", "parameter") and self.ex(s0).kind == "Name":
            # a variable: tested by its own name, so that what a case proves of it holds after the switch
            out = []
            subject = lambda site: self.ex(s0)
        else:
            tb = self.temp(n)
            out = [self.assign(subj, self.name_node(subj, tb), self.ex(subj))]
            subject = lambda site: self.name_node(site, tb)
        sections = [x for x in n.children if x.kind == "SwitchSection"]
        chain = []
        default = None
        self.ctx.breaks.append(label)
        try:
            for sec in sections:
                tests = []
                is_default = False
                pre = []
                for lab in sec.children:
                    if lab.kind == "DefaultSwitchLabel":
                        is_default = True
                    elif lab.kind == "CaseSwitchLabel":
                        v = lab.child("value") or (lab.children[0] if lab.children else None)
                        tests.append(self.node(lab, "Compare", op="==", left=subject(lab), right=self.ex(v)))
                    elif lab.kind == "CasePatternSwitchLabel":
                        pat = lab.child("pattern") or next((x for x in lab.children if x.kind.endswith("Pattern")),
                                                           None)
                        t = self.pattern(pat, subject(lab), lab)
                        wc = lab.child("WhenClause") or next((x for x in lab.children if x.kind == "WhenClause"), None)
                        if wc is not None:
                            cond = wc.child("condition") or wc.children[0]
                            t = self.node(lab, "BoolOp", op="and", values=[t, self.ex(cond)])
                        tests.append(t)
                body = []
                for st in sec.children:
                    if not st.kind.endswith("SwitchLabel"):
                        body.extend(self.body_of(st) if st.kind != "Block" else self.block(st))
                if is_default:
                    default = (tests, body, sec)
                    continue
                if not tests:
                    continue
                test = tests[0] if len(tests) == 1 else self.node(sec, "BoolOp", op="or", values=tests)
                chain.append((test, body, sec))
        finally:
            self.ctx.breaks.pop()
        orelse = default[1] if default is not None else []
        if default is not None and default[0]:
            # `case x: default:`: the other labels of the default's section are taken by it anyway
            pass
        for test, body, sec in reversed(chain):
            orelse = [self.node(sec, "If", test=test, body=body, orelse=orelse)]
        out.extend(orelse)
        return [self.node(n, "Labeled", label=label, body=out)]

    # -- expressions ---------------------------------------------------------------------------------------------
    def arg_expr(self, a):
        """The expression of an argument (past its name and `out`/`ref`)."""
        e = a.child("expression")
        if e is None:
            for ch in a.children:
                if ch.kind != "NameColon":
                    e = ch
        return e

    def arg_kind(self, a):
        t = a.identifier.value if a.identifier is not None else ""
        return t if t in ("out", "ref", "in") else ""

    def arg_name(self, a):
        nc = a.child("name") or a.child("NameColon")
        if nc is not None and nc.kind == "NameColon":
            idn = nc.children[0] if nc.children else None
            if idn is not None and idn.identifier is not None:
                return idn.identifier.value
        return None

    def strip(self, n):
        while n is not None and n.kind in _WRAPPERS:
            n = n.child("expression") or (n.children[0] if n.children else None)
        return n

    def ex(self, n):
        if n is None:
            return self.const((1, 0, 1, 0), None, "null")
        v = self.ex1(n)
        if n.kind not in ("ParenthesizedExpression", "SuppressNullableWarningExpression") and \
                self.typ(n) == HTTP_REQUEST:
            # the request object, however the expression reached it
            req = self.call(n, self.builtin(n, REQ), [])
            if v.kind in ("Call", "AssignExpr", "Await"):
                return self.seq(n, [v, req])
            return req
        return v

    def ex1(self, n):
        k = n.kind
        f = getattr(self, "x_" + k, None)
        if f is not None:
            return f(n)
        if k in _BIN:
            return self.binary(n, _BIN[k])
        if k in _CMP:
            got = self.user_operator_call(n, [n.child("left"), n.child("right")], _CMP[k])
            if got is not None:
                return got
            return self.node(n, "Compare", op=_CMP[k], left=self.ex(n.child("left")), right=self.ex(n.child("right")))
        if k in _ASSIGN:
            return self.assignment(n, _ASSIGN[k], expr=True)
        if k in _INC:
            t = n.child("operand") or (n.children[0] if n.children else None)
            return self.increment(n, t, _INC[k], expr=True)
        if k in _WRAPPERS:
            inner = n.child("expression") or n.child("operand") or (n.children[0] if n.children else None)
            return self.ex(inner)
        if k in _LAMBDAS:
            return self.lambda_(n)
        if k in ("ImplicitArrayCreationExpression", "ArrayCreationExpression", "CollectionExpression",
                 "StackAllocArrayCreationExpression", "ImplicitStackAllocArrayCreationExpression"):
            return self.array(n)
        if k in ("ArrayInitializerExpression", "CollectionInitializerExpression"):
            return self.node(n, "List", elts=[self.ex(x) for x in n.children])
        if k == "Unknown":
            raise _Unread("the parser could not read it (%s)" % getattr(n, "reason", "unknown"))
        return self.derived(n, [self.ex(x) for x in n.children if self.is_expr(x)], "C# " + k)

    def is_expr(self, x):
        return x.kind.endswith("Expression") or x.kind in ("IdentifierName", "GenericName", "Argument")

    # literals
    def x_StringLiteralExpression(self, n):
        v = decode_string(self.text_of(n))
        if v is None:
            raise _Unread("string literal")
        return self.const(n, v)

    x_Utf8StringLiteralExpression = x_StringLiteralExpression

    def x_CharacterLiteralExpression(self, n):
        v = decode_string(self.text_of(n))
        if v is None:
            raise _Unread("character literal")
        return self.const(n, v)

    def x_NumericLiteralExpression(self, n):
        t = self.text_of(n).replace("_", "")
        low = t.lower()
        try:
            if low.startswith("0x"):
                v = int(re.sub(r"[ul]+$", "", low[2:]), 16)
            elif low.startswith("0b"):
                v = int(re.sub(r"[ul]+$", "", low[2:]), 2)
            elif re.match(r"^\d+[ul]*$", low):
                v = int(re.sub(r"[ul]+$", "", low))
            else:
                v = float(re.sub(r"[fdm]$", "", low))
        except ValueError:
            v = 0
        return self.const(n, v, "num")

    def x_TrueLiteralExpression(self, n):
        return self.const(n, True, "bool")

    def x_FalseLiteralExpression(self, n):
        return self.const(n, False, "bool")

    def x_NullLiteralExpression(self, n):
        return self.const(n, None, "null")

    def x_DefaultLiteralExpression(self, n):
        t = self.typ(n)
        if t in SIGNED_TYPES or t in UNSIGNED_TYPES:
            return self.const(n, 0, "num")
        if t == "bool":
            return self.const(n, False, "bool")
        return self.const(n, None, "null")

    x_DefaultExpression = x_DefaultLiteralExpression

    def x_ThisExpression(self, n):
        return self.node(n, "This")

    def x_BaseExpression(self, n):
        return self.node(n, "This")         # a member read through `base`: the same object

    def x_TypeOfExpression(self, n):
        return self.unknown(n, "a type")

    def x_SizeOfExpression(self, n):
        return self.const(n, 4, "num")

    def x_ParenthesizedExpression(self, n):
        return self.ex(n.child("expression") or n.children[0])

    def x_AwaitExpression(self, n):
        e = n.child("expression") or n.children[0]
        return self.node(n, "Await", value=self.ex(e))

    def x_ThrowExpression(self, n):
        e = n.child("expression") or (n.children[0] if n.children else None)
        return self.call(n, self.builtin(n, THROW), [self.ex(e)] if e is not None else [])

    def x_ConditionalExpression(self, n):
        return self.node(n, "Cond", test=self.ex(n.child("condition")), body=self.ex(n.child("when_true")),
                         orelse=self.ex(n.child("when_false")))

    def x_LogicalAndExpression(self, n):
        return self.node(n, "BoolOp", op="and", values=[self.ex(n.child("left")), self.ex(n.child("right"))])

    def x_LogicalOrExpression(self, n):
        return self.node(n, "BoolOp", op="or", values=[self.ex(n.child("left")), self.ex(n.child("right"))])

    def x_CoalesceExpression(self, n):
        return self.node(n, "BoolOp", op="??", values=[self.ex(n.child("left")), self.ex(n.child("right"))])

    def unary(self, n, tok, op):
        x = n.child("operand") or n.children[0]
        got = self.user_operator_call(n, [x], tok)
        if got is not None:
            return got
        return self.node(n, "UnaryOp", op=op, operand=self.ex(x))

    def x_LogicalNotExpression(self, n):
        return self.unary(n, "!", "not")

    def x_UnaryMinusExpression(self, n):
        return self.unary(n, "-", "-")

    def x_UnaryPlusExpression(self, n):
        return self.unary(n, "+", "+")

    def x_BitwiseNotExpression(self, n):
        return self.unary(n, "~", "~")

    def x_CastExpression(self, n):
        x = n.child("expression") or n.child("operand") or n.children[-1]
        # a conversion a type of the file declares (on the operand's type or the target's) may be what runs
        got = self.user_operator_call(n, [x], None, kind="ConversionOperatorDeclaration", keep=True)
        if got is not None:
            return got
        v = self.ex(x)
        if self.may_wrap(self.typ(x), self.typ(n)):
            # an unchecked cast that may wrap a value round to a negative one (`(int)4294967295u` is -1): a number
            # made by an operation that may give a negative one (as `a - b` is)
            return self.node(n, "BinOp", op="-", left=v, right=self.const(n, 0, "num"))
        return v

    _INT_WIDTH = {"sbyte": 8, "byte": 8, "short": 16, "ushort": 16, "char": 16, "int": 32, "uint": 32, "long": 64,
                  "ulong": 64, "nint": 64, "nuint": 64, "System.Int128": 128, "System.UInt128": 128}
    _SIGNED_INTS = frozenset(("sbyte", "short", "int", "long", "nint", "System.Int128"))

    def may_wrap(self, src, dst):
        """May an unchecked cast from type `src` to the signed integer type `dst` give a negative number from one
        that is not (an unsigned value as wide or wider, a wider signed one, a floating number out of range, or a
        value of a type not known)?"""
        if dst is None:
            return False
        dst = dst[:-1] if dst.endswith("?") else dst
        if dst not in self._SIGNED_INTS:
            return False
        if src is None:
            return True
        src = src[:-1] if src.endswith("?") else src
        if src in ("float", "double", "decimal", "System.Half"):
            return True
        ws, wd = self._INT_WIDTH.get(src), self._INT_WIDTH[dst]
        if ws is None:
            return not self.is_enum(src)
        if src in self._SIGNED_INTS:
            return ws > wd
        return ws >= wd

    def x_AsExpression(self, n):
        return self.ex(n.child("left") or n.children[0])

    def x_IsExpression(self, n):
        return self.derived(n, [self.ex(n.child("left") or n.children[0])], "a type test")

    def x_TupleExpression(self, n):
        return self.node(n, "Tuple", elts=[self.ex(self.arg_expr(a)) for a in n.children if a.kind == "Argument"])

    def x_AnonymousObjectCreationExpression(self, n):
        entries = []
        for i, d in enumerate(x for x in n.children if x.kind == "AnonymousObjectMemberDeclarator"):
            ne = d.child("NameEquals")
            e = d.child("expression") or next((x for x in d.children if x.kind != "NameEquals"), None)
            if ne is not None and ne.children and ne.children[0].identifier is not None:
                key = ne.children[0].identifier.value
            else:
                key = self.text_of(e).rsplit(".", 1)[-1] if e is not None else str(i)
            entries.append(self.node(d, "Entry", key=self.const(d, key), value=self.ex(e), spread=False))
        return self.node(n, "Dict", entries=entries)

    def x_InterpolatedStringExpression(self, n):
        return self.interpolated(n)

    def x_ElementAccessExpression(self, n):
        obj = n.child("expression")
        al = n.child("arguments")
        keys = [self.ex(self.arg_expr(a)) for a in (al.children if al is not None else ()) if a.kind == "Argument"]
        b = self.indexer_of(n)
        if b is not None:
            return b
        key = keys[0] if len(keys) == 1 else self.node(n, "Tuple", elts=keys)
        return self.node(n, "Index", obj=self.ex(obj), key=key, optional=False)

    def indexer_of(self, n):
        return None

    def x_ElementBindingExpression(self, n):
        al = n.child("arguments")
        keys = [self.ex(self.arg_expr(a)) for a in (al.children if al is not None else ()) if a.kind == "Argument"]
        key = keys[0] if len(keys) == 1 else self.node(n, "Tuple", elts=keys)
        return self.node(n, "Index", obj=self.cond_receiver(n), key=key, optional=True)

    def x_RangeExpression(self, n):
        return self.derived(n, [self.ex(x) for x in n.children], "a range")

    def x_IndexExpression(self, n):
        return self.derived(n, [self.ex(x) for x in n.children], "an index from the end")

    def x_PredefinedType(self, n):
        return self.unknown(n, "a type")

    def x_QualifiedName(self, n):
        return self.unknown(n, "a type")

    def x_SwitchExpression(self, n):
        subj = n.child("governing_expression") or n.children[0]
        tb = self.temp(subj)
        arms = [x for x in n.children if x.kind == "SwitchExpressionArm"]
        first = self.assign_expr(subj, self.name_node(subj, tb), self.ex(subj))
        out = None
        for arm in reversed(arms):
            pat = arm.child("pattern")
            val = self.ex(arm.child("expression"))
            test = self.pattern(pat, self.name_node(arm, tb), arm)
            wc = next((x for x in arm.children if x.kind == "WhenClause"), None)
            if wc is not None:
                test = self.node(arm, "BoolOp", op="and", values=[test, self.ex(wc.child("condition") or
                                                                             wc.children[0])])
            if out is None:
                # no arm matched: the expression throws
                out = self.node(arm, "Cond", test=test, body=val,
                                orelse=self.call(arm, self.builtin(arm, THROW), []))
            else:
                out = self.node(arm, "Cond", test=test, body=val, orelse=out)
        if out is None:
            out = self.call(n, self.builtin(n, THROW), [])
        return self.seq(n, [first, out])

    def x_IsPatternExpression(self, n):
        left = n.child("left") or n.children[0]
        pat = n.child("right") or n.child("pattern") or n.children[-1]
        lv = self.ex(left)
        if lv.kind in ("Name",) or (lv.kind == "Member" and lv.obj.kind in ("This", "Name")):
            return self.pattern(pat, lv, n)
        tb = self.temp(left)
        return self.seq(n, [self.assign_expr(left, self.name_node(left, tb), lv),
                            self.pattern(pat, self.name_node(left, tb), n)])

    def pattern(self, pat, subj, site):
        """A pattern tested against `subj` (a name or a member read: it may be read again): a test, with what its
        designations bind assigned as part of it."""
        if pat is None:
            return self.const(site, True, "bool")
        k = pat.kind
        if k == "ConstantPattern":
            e = pat.children[0] if pat.children else None
            return self.node(pat, "Compare", op="==", left=subj, right=self.ex(e))
        if k == "DiscardPattern":
            return self.const(pat, True, "bool")
        if k in ("DeclarationPattern", "VarPattern"):
            d = pat.child("designation") or next((x for x in pat.children if x.kind.endswith("Designation")), None)
            parts = []
            if k == "DeclarationPattern":
                parts.append(self.derived(pat, [subj], "a type test"))
            if d is not None and d.kind == "SingleVariableDesignation":
                b = self.decl_binding(d, d.identifier.value)
                parts.append(self.node(pat, "BoolOp", op="or", values=[
                    self.assign_expr(d, self.name_node(d, b), subj), self.const(pat, True, "bool")]))
            elif d is not None and d.kind == "ParenthesizedVariableDesignation":
                st = self.deconstruct(d, subj)
                for s in st:
                    parts.append(self.node(pat, "BoolOp", op="or", values=[
                        self.assign_expr(s, s.targets[0], s.value), self.const(pat, True, "bool")]))
            if not parts:
                return self.const(pat, True, "bool")
            return parts[0] if len(parts) == 1 else self.node(pat, "BoolOp", op="and", values=parts)
        if k == "TypePattern":
            return self.derived(pat, [subj], "a type test")
        if k == "RelationalPattern":
            m = re.match(r"\s*(<=|>=|<|>)", self.text_of(pat))
            e = pat.children[0] if pat.children else None
            return self.node(pat, "Compare", op=m.group(1) if m else "<", left=subj, right=self.ex(e))
        if k in ("AndPattern", "OrPattern"):
            l = pat.child("left") or pat.children[0]
            r = pat.child("right") or pat.children[-1]
            return self.node(pat, "BoolOp", op="and" if k == "AndPattern" else "or",
                             values=[self.pattern(l, subj, site), self.pattern(r, subj, site)])
        if k == "NotPattern":
            inner = pat.child("pattern") or pat.children[0]
            return self.node(pat, "UnaryOp", op="not", operand=self.pattern(inner, subj, site))
        if k == "ParenthesizedPattern":
            return self.pattern(pat.child("pattern") or pat.children[0], subj, site)
        if k == "RecursivePattern":
            parts = []
            if pat.child("type") is not None:
                parts.append(self.derived(pat, [subj], "a type test"))
            for clause in pat.children:
                if clause.kind == "PropertyPatternClause":
                    for sp in clause.children:
                        if sp.kind != "Subpattern":
                            continue
                        nc = next((x for x in sp.children if x.kind in ("NameColon", "ExpressionColon")), None)
                        inner = next((x for x in sp.children if x.kind.endswith("Pattern")), None)
                        if nc is None or inner is None:
                            continue
                        idn = nc.children[0] if nc.children else None
                        sub = self.member(nc, subj, idn.identifier.value) if idn is not None and \
                            idn.identifier is not None else self.unknown(nc, "a member")
                        parts.append(self.pattern(inner, sub, site))
                elif clause.kind == "PositionalPatternClause":
                    i = 0
                    for sp in clause.children:
                        inner = next((x for x in sp.children if x.kind.endswith("Pattern")), None)
                        if inner is not None:
                            parts.append(self.pattern(inner, self.node(sp, "Index", obj=subj, key=self.const(
                                sp, i, "num"), optional=False), site))
                        i += 1
            d = pat.child("designation") or next((x for x in pat.children if x.kind == "SingleVariableDesignation"),
                                                  None)
            if d is not None and d.identifier is not None:
                b = self.decl_binding(d, d.identifier.value)
                parts.append(self.node(pat, "BoolOp", op="or", values=[
                    self.assign_expr(d, self.name_node(d, b), subj), self.const(pat, True, "bool")]))
            if not parts:
                return self.derived(pat, [subj], "a pattern")
            return parts[0] if len(parts) == 1 else self.node(pat, "BoolOp", op="and", values=parts)
        if k == "ListPattern":
            return self.derived(pat, [subj], "a list pattern")
        return self.derived(pat, [subj], "a pattern")

    def lambda_(self, n):
        params = []
        for ch in n.children:
            if ch.kind == "Parameter":
                params.append(ch)
            elif ch.kind == "ParameterList":
                params.extend(p for p in ch.children if p.kind == "Parameter")
        body = n.child("body") or n.child("block")
        if body is None:
            body = next((x for x in reversed(n.children) if x.kind not in ("Parameter", "ParameterList")), None)
        handler = "map" if id(n) in self.handler_lambdas else None
        return self.function(n, None, params, body, self.ctx.cls, self.ctx.static, handler=handler, arrow=True,
                             lam=True)

    def array(self, n):
        init = None
        for ch in n.children:
            if ch.kind in ("ArrayInitializerExpression", "InitializerExpression", "CollectionInitializerExpression"):
                init = ch
        if n.kind == "CollectionExpression":
            elts = []
            for ch in n.children:
                if ch.kind == "ExpressionElement":
                    elts.append(self.ex(ch.children[0]))
                elif ch.kind == "SpreadElement":
                    elts.append(self.node(ch, "Spread", value=self.ex(ch.children[0])))
            return self.node(n, "List", elts=elts)
        if init is None:
            sizes = []
            for ch in n.children:
                for x in cs.walk(ch):
                    if self.is_expr(x) and x.kind not in ("IdentifierName", "GenericName", "PredefinedType"):
                        sizes.append(self.ex(x))
                        break
            return self.seq(n, sizes + [self.node(n, "List", elts=[])]) if sizes else self.node(n, "List", elts=[])
        return self.node(n, "List", elts=[self.ex(x) for x in init.children])

    def binary(self, n, op):
        left = n.child("left")
        right = n.child("right")
        tl, tr = self.typ(left), self.typ(right)
        got = self.user_operator_call(n, [left, right], op)
        if got is not None:
            return got
        if op == "+" and self.typ(n) == "string" or (op == "+" and (tl == "string" or tr == "string")):
            return self.node(n, "BinOp", op="+", left=self.textual(left, self.ex(left)),
                             right=self.textual(right, self.ex(right)))
        if op != "+" and not (self.numeric_type(tl) and self.numeric_type(tr)):
            # arithmetic only on numbers: on operands whose types do not resolve to numbers, an operator of a type
            # out of sight may make anything of them
            return self.derived(n, [self.ex(left), self.ex(right)], "an operator on values not known to be numbers")
        return self.node(n, "BinOp", op=op, left=self.ex(left), right=self.ex(right))

    def user_operator_call(self, n, operands, tok, kind="OperatorDeclaration", keep=False):
        """An operator (or conversion, `kind`) that a type of the file declares, applied to `operands`: a call of
        its body; any of them the operands' types may choose. None when no type of the file declares one.
        `keep`: the operand itself is one more alternative (a cast the file's conversions may not be what makes)."""
        ops = self.user_operators([self.typ(x) for x in operands] + ([self.typ(n)] if kind != "OperatorDeclaration"
                                                                      else []), tok, len(operands), kind)
        if not ops:
            return None
        vals = [self.ex(x) for x in operands]
        at = -1
        if len(operands) == 2 and operands[0] is not None and operands[1] is not None:
            at = self.src.find(tok, operands[0].end, operands[1].start)
        a = self.pos(at if at >= 0 else n.start)
        b = self.pos(n.end)
        site = (a[0], a[1], b[0], b[1])     # (not at the left operand's place: a call keyed there would be
                                            # taken for a call the left operand makes)
        out = None
        first = []
        if len(ops) > 1 or keep:
            for i, v in enumerate(vals):
                if v.kind not in ("Name", "This", "Const"):
                    tb = self.temp(operands[i])
                    first.append(self.assign_expr(operands[i], self.name_node(operands[i], tb), v))
                    vals[i] = self.name_node(operands[i], tb)
        if keep:
            out = self.clone(vals[0])
        for c, mname in reversed(ops):
            one = self.call(site, self.member(site, self.name_node(site, c.outer), mname),
                            [self.clone(v) for v in vals])
            out = one if out is None else self.node(site, "Cond", test=self.unknown(site, "which operator"),
                                                    body=one, orelse=out)
        return self.seq(n, first + [out]) if first else out

    def numeric_type(self, t):
        """Is `t` a type C#'s own operators apply to as numbers (a number, char, bool, an enum, or a date or time,
        whose library operators give the same)?"""
        if t is None:
            return False
        t = t[:-1] if t.endswith("?") else t
        return self.text_kind(t) in ("num", "unum", "lim") or t in ("char", "System.Char", "bool", "System.Boolean")

    def user_operators(self, types, tok, arity, kind="OperatorDeclaration"):
        """The operators `tok` (of `arity` parameters) the file's types among `types`, or their bases, declare:
        [(class, name in the reading)]. For conversions (`kind`), `tok` is None: every conversion."""
        out = []
        for t in types:
            if not t:
                continue
            c = self.by_full.get(re.sub(r"<.*", "", t[:-1] if t.endswith("?") else t))
            seen = set()
            while c is not None and id(c) not in seen and len(seen) < 32:
                seen.add(id(c))
                for m in self.member_decls(c):
                    if m.kind == kind and m.identifier is not None and (tok is None or m.identifier.value == tok) \
                            and len(self.params_of(m)) == arity and m.child("body") is not None:
                        pair = (c, self.mnames.get(id(m), tok))
                        if not any(p[0] is c and p[1] == pair[1] for p in out):
                            out.append(pair)
                c = c.base
        return out

    # text
    def textual(self, node, v, formatted=False, invariant=False):
        """`v`, the value of expression `node`, as the text C# makes of it where text is wanted. `formatted`: in an
        interpolated string or a composite format, where a value that is ISpanFormattable gives the text its
        TryFormat writes, one that is IFormattable the text of its ToString(format, provider), not of ToString().
        `invariant`: written with the invariant culture's rules (else a number or a date is written by the current
        culture's, which the file may set: see culture_text)."""
        if node is None:
            return v
        s = self.strip(node)
        if s is not None and s.kind in ("StringLiteralExpression", "NumericLiteralExpression", "TrueLiteralExpression",
                                        "FalseLiteralExpression", "NullLiteralExpression",
                                        "InterpolatedStringExpression", "CharacterLiteralExpression"):
            return v
        t = self.typ(node)
        kind = self.text_kind(t)
        if kind == "num":
            return self.culture_text(node, t, self.call(node, self.builtin(node, NUM), [v]), invariant)
        if kind == "unum":
            return self.culture_text(node, t, self.call(node, self.builtin(node, UNUM), [v]), invariant)
        if kind == "lim":
            if self.is_enum(t):
                return self.call(node, self.builtin(node, NUM), [v])
            return self.culture_text(node, t, self.call(node, self.builtin(node, LIM), [v]), invariant)
        if kind == "sb":
            return self.call(node, self.member(node, self.const(node, ""), "join"), [v])
        if t is not None:
            c = self.by_full.get(re.sub(r"<.*", "", t))
            if c is not None and c.kind != "EnumDeclaration":
                if formatted and "System.ISpanFormattable" in self.lineage(c.full):
                    got = self.span_text(node, c, v)
                    if got is not None:
                        return got
                if formatted and "System.IFormattable" in self.lineage(c.full):
                    got = self.own_text(node, c, v, "formattable")
                    if got is not None:
                        return got
                    return self.seq(node, [v, self.unknown(node, "the text an IFormattable of the file gives")])
                got = self.own_text(node, c, v, "tostring")
                if got is not None:
                    return got
                return self.seq(node, [v, self.unknown(node, "the text of an object of the file")])
            if t.startswith("System.ValueTuple") or t.startswith("("):
                return self.derived(node, [v], "the text of a tuple")
        return v

    def span_text(self, node, c, v):
        """The text an ISpanFormattable of the file writes by its TryFormat (which an interpolated string or a
        composite format calls before any ToString): made of what that method reads of the object (each field or
        property it names), as far as this reading goes. None when no type of the chain declares a TryFormat with
        a body."""
        x = c
        seen = 0
        while x is not None and seen < 16:
            seen += 1
            for m in self.member_decls(x):
                if m.kind == "MethodDeclaration" and m.identifier is not None and m.identifier.value == "TryFormat" \
                        and m.child("body") is not None and len(self.params_of(m)) == 4:
                    reads = []
                    names = set()
                    for y in cs.walk(m.child("body")):
                        if y.kind != "IdentifierName" or y.identifier is None:
                            continue
                        for b in self.bindings_of(y):
                            if b.kind in ("field", "property") and b.name not in names:
                                oc, decl, static = self.member_decl_info(b)
                                if static:
                                    continue
                                names.add(b.name)
                                if decl is not None and decl.kind == "PropertyDeclaration" and \
                                        self.prop_kind(decl) == "computed":
                                    reads.append(self.call(node, self.member(node, self.clone(v), "get_" + b.name),
                                                           []))
                                else:
                                    reads.append(self.member(node, self.clone(v), b.name))
                    return self.seq(node, [v, self.derived(node, reads + [self.unknown(
                        node, "the text an ISpanFormattable of the file writes")], "the text TryFormat writes")])
            x = x.base
        return None

    # Types whose text the current culture writes (numbers, dates; not TimeSpan's default text, bool, Guid or enums)
    _CULTURED = frozenset(("sbyte", "short", "int", "long", "nint", "float", "double", "decimal", "byte", "ushort",
                           "uint", "ulong", "nuint", "System.Numerics.BigInteger", "System.Half", "System.Int128",
                           "System.UInt128", "System.DateTime", "System.DateTimeOffset", "System.DateOnly",
                           "System.TimeOnly"))
    _CULTURE_SETTERS = frozenset(("CurrentCulture", "DefaultThreadCurrentCulture"))

    def invariant_provider(self, e):
        """Is `e` the invariant culture or its format information (by what the parser bound it to)?"""
        e = self.strip(e)
        if e is None or e.kind not in ("SimpleMemberAccessExpression", "IdentifierName"):
            return False
        nm = e.child("name") if e.kind == "SimpleMemberAccessExpression" else e
        for b in self.bindings_of(nm):
            sym = norm_symbol(b.symbol or "") if b.kind == "library" else ""
            if sym in ("System.Globalization.CultureInfo.InvariantCulture",
                       "System.Globalization.NumberFormatInfo.InvariantInfo",
                       "System.Globalization.DateTimeFormatInfo.InvariantInfo"):
                return True
        return False

    def culture_text(self, node, t, v, invariant):
        """`v`, the text of a number or a date the current culture writes: where the file sets a culture or format
        information anywhere, also what that may make of it (the request's text where the request may choose any
        of it, else a text not known). A culture set in another file is not seen."""
        if invariant or (t[:-1] if t and t.endswith("?") else t) not in self._CULTURED:
            return v
        src = self.culture_source()
        if src is None:
            return v
        other = self.request_text(node, "culture") if src == "request" else \
            self.unknown(node, "a number or a date written by a culture the file sets")
        return self.node(node, "Cond", test=self.unknown(node, "the culture's rules"), body=v, orelse=other)

    def culture_source(self):
        """Does the file set the current culture or format information: None (no), "request" (from what the
        request sends, or by request localisation), or "file"."""
        got = getattr(self, "_culture", 0)
        if got != 0:
            return got
        got = None
        for x in cs.walk(self.tree):
            hit = None
            if x.kind == "IdentifierName" and x.identifier is not None and x.identifier.value in (
                    "UseRequestLocalization", "AddRequestLocalization", "RequestLocalizationOptions",
                    "RequestCultureProvider", "CookieRequestCultureProvider", "QueryStringRequestCultureProvider",
                    "AcceptLanguageHeaderRequestCultureProvider"):
                got = "request"
                break
            if x.kind in ("ObjectCreationExpression", "ImplicitObjectCreationExpression") and \
                    (self.typ(x) or "").endswith(("NumberFormatInfo", "DateTimeFormatInfo")):
                hit = x
            elif x.kind in _ASSIGN:
                left = self.strip(x.child("left"))
                nm = left.child("name") if left is not None and left.kind == "SimpleMemberAccessExpression" else left
                name = nm.identifier.value if nm is not None and nm.identifier is not None else ""
                path = self.text_of(left) if left is not None else ""
                if name in self._CULTURE_SETTERS or re.search(r"\b(?:NumberFormat|DateTimeFormat)\s*\.", path) or \
                        (left is not None and left.kind == "SimpleMemberAccessExpression" and (self.typ(
                            left.child("expression")) or "").endswith(("NumberFormatInfo", "DateTimeFormatInfo"))):
                    hit = x.child("right")
            if hit is not None:
                got = got or "file"
                for y in cs.walk(hit):
                    if (y.kind == "IdentifierName" and y.identifier is not None and y.identifier.value in (
                            "Request", "HttpContext", "Cookies", "Headers", "Query", "Form", "RouteValues")) or \
                            self.typ(y) == HTTP_REQUEST or (y.kind == "IdentifierName" and any(
                                b.kind == "parameter" for b in self.bindings_of(y))):
                        got = "request"
                        break
                if got == "request":
                    break
        self._culture = got
        return got

    def own_text(self, node, c, v, which):
        """The text an object of type `c` gives by its own ToString() override (`which` "tostring") or its
        ToString(format, provider) ("formattable"): the one `c` or a base of the file declares, or that of a type
        of the file derived from `c` (which the object may be); called on it by name in the reading of each.
        None when no type of the chain declares one."""
        owner = None
        x = c
        seen = 0
        while x is not None and seen < 16:
            if getattr(x, which) is not None and x.outer is not None:
                owner = x
                break
            x = x.base
            seen += 1
        if owner is None:
            return None
        alts = [owner]
        for c2 in self.classes.values():
            if c2 not in alts and c2.outer is not None and getattr(c2, which) is not None and \
                    c2.full and c.full and c2.full != c.full and generic_key(c.full) in self.lineage(c2.full):
                alts.append(c2)
        extra = [self.const(node, None, "null"), self.const(node, None, "null")] if which == "formattable" else []
        calls = [self.call(node, self.member(node, self.name_node(node, x.outer), getattr(x, which)),
                           [self.clone(v)] + [self.clone(e) for e in extra]) for x in alts]
        # and by name on the object itself (a value made of the request reads as the request's whatever it holds)
        calls.append(self.call(node, self.member(node, v, getattr(owner, which)), [self.clone(e) for e in extra]))
        out = calls[-1]
        for call in reversed(calls[:-1]):
            out = self.node(node, "Cond", test=self.unknown(node, "which type the object is"), body=call, orelse=out)
        return out

    def find_tostring(self, c, which="tostring"):
        seen = 0
        while c is not None and seen < 16:
            if getattr(c, which) is not None:
                return getattr(c, which)
            c = c.base
            seen += 1
        return None

    def interpolated(self, n, opaque=False):
        """An interpolated string as text. `opaque`: each hole whose text is not fixed by its type reads as not
        known (for a call that may bind the holes or may write them into the text)."""
        start = self.src[n.start:n.start + 8]
        m = re.match(r'(\$+)(@?)("+)|@(\$+)("+)', start)
        if m is None:
            raise _Unread("interpolated string")
        dollars = len(m.group(1) or m.group(4))
        quotes = m.group(3) or m.group(5)
        verbatim = bool(m.group(2)) or bool(m.group(4))
        kind = "raw" if len(quotes) >= 3 else ("verbatim" if verbatim else "regular")
        indent = None
        if kind == "raw":
            body = self.src[n.start:n.end]
            last = _EOL.split(body)
            if len(last) > 1:
                tail = last[-1]
                indent = tail[:len(tail) - len(tail.lstrip())]
        parts = []
        texts = [ch for ch in n.children if ch.kind == "InterpolatedStringText"]
        for ch in n.children:
            if ch.kind == "InterpolatedStringText":
                raw = self.text_of(ch)
                if kind == "raw":
                    if indent is not None:
                        lines = _EOL.split(raw)
                        out = []
                        for i, ln in enumerate(lines):
                            if (i > 0 or ch.start == 0 or self.src[ch.start - 1] in "\r\n") and ln.startswith(indent):
                                ln = ln[len(indent):]
                            out.append(ln)
                        raw = "\n".join(out)
                        if ch is texts[0] and raw.startswith("\n"):
                            raw = raw[1:]
                        if ch is texts[-1]:
                            raw = re.sub(r"\n[ \t]*\Z", "", raw)
                    text = raw
                else:
                    text = _interp_text(raw, kind, dollars)
                if text:
                    parts.append(self.const(ch, text))
            elif ch.kind == "Interpolation":
                e = ch.child("expression") or ch.children[0]
                v = self.textual(e, self.ex(e), formatted=True)
                if opaque and not self.typed_text(v):
                    v = self.seq(ch, [v, self.unknown(ch, "a hole of a call whose binding is not known")])
                al = next((x for x in ch.children if x.kind == "InterpolationAlignmentClause"), None)
                if al is not None:
                    v = self.seq(ch, [self.ex(al.children[0]), v]) if al.children else v
                parts.append(self.node(ch, "FormatValue", value=v, conversion=None, spec=None))
        if not parts:
            return self.const(n, "")
        return self.node(n, "Concat", parts=parts)

    def typed_text(self, v):
        """Is `v` a constant, or a value whose text its type limits (see textual)?"""
        if v.kind == "Const":
            return True
        return v.kind == "Call" and v.func.kind == "Name" and v.func.binding is None and v.func.id in (NUM, UNUM, LIM)

    # names
    def bindings_of(self, n):
        b = n.binding
        if b is None:
            return []
        return b if isinstance(b, list) else [b]

    def x_IdentifierName(self, n):
        return self.name_value(n, None)

    x_GenericName = x_IdentifierName

    def name_value(self, n, recv):
        """The value of a simple name, or of the name after a dot (`recv` the expression before it, or None)."""
        bs = self.bindings_of(n)
        name = n.identifier.value if n.identifier is not None else "?"
        if not bs:
            if self.declared_method(name):
                # a method group the parser left unbound: any method of the file of that name may be the one
                # handed on (each is then reachable from where the reading does not see)
                out = self.member(n, self.ex(recv), name) if recv is not None and not self.is_type_ref(recv) \
                    else self.unknown(n, "a name the file does not declare: " + name)
                for x in cs.walk(self.tree):
                    if x.kind == "MethodDeclaration" and x.identifier is not None and x.identifier.value == name:
                        obj, name2, _static = self.method_target(n, _Cand(x, "method", name),
                                                                  recv if recv is not None and
                                                                  not self.is_type_ref(recv) else None)
                        out = self.node(n, "Cond", test=self.unknown(n, "which method"),
                                        body=self.member(n, obj, name2), orelse=out)
                return out
            if recv is not None:
                rv = self.ex(recv)
                if self.is_type_ref(recv) or not self.declared_getter(name):
                    return self.member(n, rv, name)
                # a property a type of the file computes, on an object whose type the parser did not resolve
                # (such as what a user-defined operator gives): its getter may be what runs
                first = None
                if rv.kind not in ("Name", "This"):
                    tb = self.temp(recv)
                    first = self.assign_expr(recv, self.name_node(recv, tb), rv)
                    rv = self.name_node(recv, tb)
                out = self.node(n, "Cond", test=self.unknown(n, "which member"),
                                body=self.call(n, self.member(n, self.clone(rv), "get_" + name), []),
                                orelse=self.member(n, rv, name))
                return self.seq(n, [first, out]) if first is not None else out
            if name == "_":
                return self.unknown(n, "a discard")
            return self.unknown(n, "a name the file does not declare: " + name)
        b = bs[0]
        k = b.kind
        if k in ("local", "parameter", "range_variable"):
            if k == "parameter" and self.primary_field(b) is not None:
                return self.member(n, self.node(n, "This"), b.name)
            return self.name_node(n, self.decl_binding(b.node, b.name, "param" if k == "parameter" else "local"))
        if k == "local_function":
            return self.name_node(n, self.decl_binding(b.node, b.name, "function"))
        if k in ("field", "property", "event"):
            return self.member_value(n, b, recv)
        if k == "method":
            obj, name2, static = self.method_target(n, b, recv)
            return self.member(n, obj, name2)
        if k == "library":
            return self.library_value(n, bs, recv)
        if k == "static_import":
            return self.unknown(n, "a member a `using static` brings")
        return self.unknown(n, "a %s" % k)

    def primary_field(self, b):
        """For a parameter of a primary constructor (read as a field of the object): its _Cls, else None."""
        node = b.node
        if node is None or node.kind != "Parameter":
            return None
        pl = self.parents.get(id(node))
        owner = self.parents.get(id(pl)) if pl is not None else None
        if owner is not None and owner.kind in ("ClassDeclaration", "StructDeclaration", "RecordDeclaration",
                                                "RecordStructDeclaration"):
            return self.classes.get(id(owner))
        return None

    def member_decl_info(self, b):
        """(owner _Cls, declaration, static) of a field, property or event binding."""
        node = b.node
        c = self.owner_of(b)
        if node is None:
            return c, None, False
        if node.kind == "VariableDeclarator":
            fd = self.parents.get(id(self.parents.get(id(node))))
            return c, node, fd is not None and self.is_static(fd)
        if node.kind == "EnumMemberDeclaration":
            return c, node, True
        if node.kind == "Parameter":
            return c, node, False
        return c, node, self.is_static(node)

    def member_value(self, n, b, recv):
        c, decl, static = self.member_decl_info(b)
        name = b.name
        if decl is not None and decl.kind == "EnumMemberDeclaration":
            return self.const(n, name)
        obj = None
        if not static:
            obj = self.ex(recv) if recv is not None else self.node(n, "This")
        if decl is not None and decl.kind in ("PropertyDeclaration",) and self.prop_kind(decl) == "computed":
            if self.has_getter(decl):
                if static and c is not None and c.outer is not None:
                    return self.call(n, self.member(n, self.name_node(n, c.outer), "get_" + name), [])
                if static:
                    return self.unknown(n, "a static property")
                got = self.call(n, self.member(n, obj, "get_" + name), [])
                if self.overridable(decl, c):
                    got = self.node(n, "Cond", test=self.unknown(n, "an override out of sight"), body=got,
                                    orelse=self.unknown(n, "an override in another file"))
                return got
            return self.unknown(n, "a property with no getter")
        if static:
            if recv is not None and recv.kind not in ("IdentifierName", "GenericName", "QualifiedName",
                                                      "PredefinedType", "AliasQualifiedName",
                                                      "SimpleMemberAccessExpression"):
                v = self.ex(recv)
                return self.seq(n, [v, self.name_node(n, self.static_key_binding(decl, name, c))])
            if c is None:
                return self.unknown(n, "a static member")
            got = self.name_node(n, self.static_key_binding(decl, name, c))
            if decl is not None and decl.kind in ("VariableDeclarator", "PropertyDeclaration") and \
                    self.open_static(decl, c):
                got = self.node(n, "Cond", test=self.unknown(n, "state code in another file may change"),
                                body=got, orelse=self.unknown(n, "set by code in another file"))
            return got
        got = self.member(n, obj, name)
        if decl is not None and decl.kind == "PropertyDeclaration" and self.overridable(decl, c):
            got = self.node(n, "Cond", test=self.unknown(n, "an override out of sight"), body=got,
                            orelse=self.unknown(n, "an override in another file"))
        return got

    def has_getter(self, decl):
        body = decl.child("body")
        if body is not None and body.kind == "ArrowExpressionClause":
            return True
        a = self.accessor(decl, "Get")
        return a is not None and a.child("body") is not None

    def method_target(self, n, b, recv):
        """(object, name in the reading, static) of a method of the file named at `n`."""
        decl = b.node
        c = self.owner_of(b)
        static = decl is not None and self.is_static(decl)
        name = self.mnames.get(id(decl), b.name)
        if static:
            if c is not None and c.outer is not None:
                return self.name_node(n, c.outer), name, True
            return self.unknown(n, "a static method"), name, True
        obj = self.ex(recv) if recv is not None else self.node(n, "This")
        return obj, name, False

    def library_value(self, n, bs, recv):
        """A library member read (not called)."""
        b = bs[0]
        sym = norm_symbol(b.symbol)
        name = b.name
        if sym in TEXT_CONSTANTS_CS:
            return self.const(n, TEXT_CONSTANTS_CS[sym])
        static = b.is_static or (recv is not None and self.is_type_ref(recv))
        if static:
            if recv is not None and not self.is_type_ref(recv):
                return self.seq(n, [self.ex(recv), self.import_ref(n, sym)])
            return self.import_ref(n, sym)
        obj = self.ex(recv) if recv is not None else self.node(n, "This")
        return self.member(n, obj, name)

    def is_type_ref(self, n):
        """Does expression `n` name a type or a namespace (not a value)?"""
        n = self.strip(n)
        if n is None:
            return False
        if n.kind in ("PredefinedType", "QualifiedName", "AliasQualifiedName"):
            return True
        if n.kind in ("IdentifierName", "GenericName"):
            bs = self.bindings_of(n)
            if not bs:
                return self.typ(n) is None
            return bs[0].kind in ("type", "namespace", "alias", "type_parameter")
        if n.kind == "SimpleMemberAccessExpression":
            nm = n.child("name")
            bs = self.bindings_of(nm)
            if not bs:
                return self.typ(n) is None and self.is_type_ref(n.child("expression"))
            return bs[0].kind in ("type", "namespace", "alias")
        return False

    def x_SimpleMemberAccessExpression(self, n):
        recv = n.child("expression")
        nm = n.child("name")
        return self.name_value(nm, recv)

    x_PointerMemberAccessExpression = x_SimpleMemberAccessExpression

    def x_MemberBindingExpression(self, n):
        nm = n.child("name")
        bs = self.bindings_of(nm)
        name = nm.identifier.value if nm.identifier is not None else "?"
        obj = self.cond_receiver(n)
        if bs and bs[0].kind in ("field", "property") and not self.member_decl_info(bs[0])[2]:
            decl = self.member_decl_info(bs[0])[1]
            if decl is not None and decl.kind == "PropertyDeclaration" and self.prop_kind(decl) == "computed":
                return self.call(n, self.member(n, obj, "get_" + name, optional=True), [], optional=False)
        return self.member(n, obj, name, optional=True)

    def x_ConditionalAccessExpression(self, n):
        recv = n.child("expression")
        rest = n.child("when_not_null")
        rv = self.ex(recv)
        if rv.kind not in ("Name", "This") and not (rv.kind == "Member" and rv.obj.kind in ("Name", "This")):
            tb = self.temp(recv)
            first = self.assign_expr(recv, self.name_node(recv, tb), rv)
            self.cond_stack.append(self.name_node(recv, tb))
            self.cond_nodes.append(recv)
            try:
                out = self.ex(rest)
            finally:
                self.cond_stack.pop()
                self.cond_nodes.pop()
            return self.seq(n, [first, out])
        self.cond_stack.append(rv)
        self.cond_nodes.append(recv)
        try:
            return self.ex(rest)
        finally:
            self.cond_stack.pop()
            self.cond_nodes.pop()

    def cond_receiver(self, n):
        if not self.cond_stack:
            return self.unknown(n, "a conditional access")
        r = self.cond_stack[-1]
        return self.node(n, r.kind, **dict(r.f))

    # assignment
    def expr_statement(self, e):
        e = self.strip(e)
        if e is None:
            return []
        k = e.kind
        if k in _ASSIGN:
            return self.assignment(e, _ASSIGN[k], expr=False)
        if k in _INC:
            t = e.child("operand") or (e.children[0] if e.children else None)
            return self.increment(e, t, _INC[k], expr=False)
        if k == "InvocationExpression" and self.conditional_call(e):
            # a method marked [Conditional]: the compiler drops its calls unless the symbol is defined, so what
            # it checks proves nothing after it
            return [self.node(e, "If", test=self.unknown(e, "a call the compiler may leave out ([Conditional])"),
                              body=[self.expr_stmt(e, self.ex(e))], orelse=[])]
        return [self.expr_stmt(e, self.ex(e))]

    def conditional_call(self, e):
        """Is `e` a call of a method marked [Conditional] (by the attribute's resolved type, through any alias)?
        A call left unbound counts when any method of the file of its name is so marked."""
        f = self.strip(e.child("expression"))
        if f is None:
            return False
        nm = f if f.kind in ("IdentifierName", "GenericName") else (
            f.child("name") if f.kind in ("SimpleMemberAccessExpression", "MemberBindingExpression") else None)
        if nm is None:
            return False
        decls = [b.node for b in self.bindings_of(nm) if b.kind == "method" and b.node is not None]
        if not decls and not self.bindings_of(nm) and nm.identifier is not None:
            decls = [d for d in self.method_decls_named(nm.identifier.value)]
        for d in decls:
            while d is not None and d.kind != "MethodDeclaration":
                d = self.parents.get(id(d))
            if d is not None and self.is_conditional(d):
                return True
        return False

    def method_decls_named(self, name):
        got = self.decls_by_name
        if got is None:
            got = self.decls_by_name = {}
            for x in cs.walk(self.tree):
                if x.kind == "MethodDeclaration" and x.identifier is not None:
                    got.setdefault(x.identifier.value, []).append(x)
        return got.get(name, [])

    def is_conditional(self, decl):
        for c in decl.children:
            if c.kind != "AttributeList":
                continue
            for a in c.children:
                if a.kind != "Attribute":
                    continue
                t = a.child("type") or (a.children[0] if a.children else None)
                if t is None:
                    continue
                nm = t if t.kind in ("IdentifierName", "GenericName") else (
                    t.child("right") or t.child("name") if t.kind in ("QualifiedName", "AliasQualifiedName") else t)
                for x in (t, nm):
                    q = norm_type(cs.type_of(x)) if x is not None else None
                    if q == "System.Diagnostics.ConditionalAttribute":
                        return True
        return False

    def increment(self, n, t, op, expr):
        tv = self.target(t)
        one = self.const(n, 1, "num")
        if tv is None:
            v = self.derived(n, [self.ex(t)], "an increment")
            return v if expr else [self.expr_stmt(n, v)]
        if tv[0] == "setter":
            _, obj, setter, getter = tv
            new = self.node(n, "BinOp", op=op, left=getter, right=one)
            call = self.call(n, self.member(n, obj, setter), [new])
            return call if expr else [self.expr_stmt(n, call)]
        if expr:
            return self.assign_expr(n, tv[1], one, aug=op)
        return [self.assign(n, tv[1], one, aug=op)]

    def target(self, t):
        """How expression `t` is assigned to: ("plain", an IR target) or ("setter", object, setter name, getter
        read); None when it cannot be."""
        t = self.strip(t)
        if t is None:
            return None
        k = t.kind
        if k in ("IdentifierName", "GenericName", "SimpleMemberAccessExpression", "MemberBindingExpression"):
            nm = t if k in ("IdentifierName", "GenericName") else t.child("name")
            recv = t.child("expression") if k == "SimpleMemberAccessExpression" else None
            bs = self.bindings_of(nm)
            if not bs:
                if nm.identifier is not None and nm.identifier.value == "_":
                    return ("plain", self.name_node(t, self.temp(t)))
                if k == "IdentifierName":
                    return None
                obj = self.ex(recv) if recv is not None else self.cond_receiver(t)
                return ("plain", self.member(t, obj, nm.identifier.value))
            b = bs[0]
            if b.kind in ("local", "parameter", "range_variable"):
                if b.kind == "parameter" and self.primary_field(b) is not None:
                    return ("plain", self.member(t, self.node(t, "This"), b.name))
                return ("plain", self.name_node(t, self.decl_binding(b.node, b.name,
                                                                      "param" if b.kind == "parameter" else "local")))
            if b.kind in ("field", "property", "event"):
                c, decl, static = self.member_decl_info(b)
                if decl is not None and decl.kind == "PropertyDeclaration" and self.prop_kind(decl) == "computed":
                    a = self.accessor(decl, "Set") or self.accessor(decl, "Init")
                    if a is None or a.child("body") is None:
                        return None
                    if static:
                        obj = self.name_node(t, c.outer) if c is not None and c.outer is not None else None
                        if obj is None:
                            return None
                    else:
                        obj = self.ex(recv) if recv is not None else (
                            self.cond_receiver(t) if k == "MemberBindingExpression" else self.node(t, "This"))
                    getter = self.call(t, self.member(t, obj, "get_" + b.name), []) if self.has_getter(decl) else \
                        self.unknown(t, "a property with no getter")
                    return ("setter", obj, "set_" + b.name, getter)
                if static:
                    if c is None or decl is None:
                        return None
                    return ("plain", self.name_node(t, self.static_key_binding(decl, b.name, c)))
                obj = self.ex(recv) if recv is not None else (
                    self.cond_receiver(t) if k == "MemberBindingExpression" else self.node(t, "This"))
                return ("plain", self.member(t, obj, b.name))
            if b.kind == "library":
                if b.is_static:
                    return None
                obj = self.ex(recv) if recv is not None else (
                    self.cond_receiver(t) if k == "MemberBindingExpression" else self.node(t, "This"))
                return ("plain", self.member(t, obj, b.name))
            return None
        if k == "ElementAccessExpression":
            al = t.child("arguments")
            keys = [self.ex(self.arg_expr(a)) for a in (al.children if al is not None else ()) if a.kind == "Argument"]
            key = keys[0] if len(keys) == 1 else self.node(t, "Tuple", elts=keys)
            return ("plain", self.node(t, "Index", obj=self.ex(t.child("expression")), key=key, optional=False))
        if k == "ElementBindingExpression":
            al = t.child("arguments")
            keys = [self.ex(self.arg_expr(a)) for a in (al.children if al is not None else ()) if a.kind == "Argument"]
            key = keys[0] if len(keys) == 1 else self.node(t, "Tuple", elts=keys)
            return ("plain", self.node(t, "Index", obj=self.cond_receiver(t), key=key, optional=False))
        return None

    def store(self, t, value):
        """Statements that store IR value `value` into C# target `t`."""
        tv = self.target(t)
        if tv is None:
            return [self.expr_stmt(t, self.derived(t, [self.ex(t), value], "a store not modelled"))]
        if tv[0] == "setter":
            return [self.expr_stmt(t, self.call(t, self.member(t, tv[1], tv[2]), [value]))]
        return [self.assign(t, tv[1], value)]

    def assignment(self, n, aug, expr):
        left = self.strip(n.child("left"))
        right = n.child("right")
        if left is not None and left.kind in ("TupleExpression", "DeclarationExpression") and aug is None:
            stmts = self.deconstruct(left, self.ex(right))
            if expr:
                return self.seq(n, [self.assign_expr(s, s.targets[0], s.value) if s.kind == "Assign" else
                                    s.value for s in stmts])
            return stmts
        if aug is None and left is not None and left.kind == "SimpleMemberAccessExpression" and \
                left.child("name") is not None and left.child("name").identifier is not None and \
                left.child("name").identifier.value == "StartInfo" and self.typ(left.child("expression")) == PROCESS:
            k = self.key_of(left.child("expression"))
            extra = self.start_info_store(n, (k, "StartInfo"), right) if k is not None else []
            if extra:
                value = self.ex(right)
                tv = self.target(left)
                st = self.assign_expr(n, tv[1], value) if tv is not None and tv[0] != "setter" else value
                v = self.seq(n, extra + [st])
                return v if expr else [self.expr_stmt(n, v)]
        sink = self.property_sink(left, right, n, aug)
        if sink is not None:
            if expr:
                return self.seq(n, [self.assign_expr(s, s.targets[0], s.value) if s.kind == "Assign" else s.value
                                    for s in sink])
            return sink
        t = self.typ(left)
        if aug == "+" and (t == "string" or self.typ(right) == "string"):
            value = self.textual(right, self.ex(right))
        elif aug is not None and left is not None and self.is_event(left):
            v = self.derived(n, [self.ex(right)], "an event handler")
            return v if expr else [self.expr_stmt(n, v)]
        else:
            value = self.ex(right)
        tv = self.target(left)
        if tv is None:
            v = self.derived(n, [self.ex(left), value], "a store not modelled")
            return v if expr else [self.expr_stmt(n, v)]
        if tv[0] == "setter":
            _, obj, setter, getter = tv
            if aug is not None:
                value = self.node(n, "BinOp", op=aug if aug != "??" else "+", left=getter, right=value) \
                    if aug != "??" else self.node(n, "BoolOp", op="??", values=[getter, value])
            call = self.call(n, self.member(n, obj, setter), [value])
            return call if expr else [self.expr_stmt(n, call)]
        if expr:
            return self.assign_expr(n, tv[1], value, aug=aug)
        return [self.assign(n, tv[1], value, aug=aug)]

    def is_event(self, n):
        nm = n if n.kind in ("IdentifierName", "GenericName") else n.child("name")
        bs = self.bindings_of(nm) if nm is not None else []
        if bs and bs[0].kind == "event":
            return True
        t = self.typ(n)
        return bool(t) and (t.startswith("System.EventHandler") or t.startswith("System.Action") or
                            t.startswith("System.Func"))

    # calls
    def nameof(self, args):
        if not args:
            return "nameof"
        e = self.arg_expr(args[0])
        text = re.sub(r"\s+", "", self.text_of(e)) if e is not None else ""
        text = re.sub(r"<.*?>", "", text)
        return text.rsplit(".", 1)[-1]

    def x_InvocationExpression(self, n):
        return self.exec_store(n, self.invocation(n))

    def invocation(self, n):
        f = self.strip(n.child("expression"))
        al = n.child("arguments")
        args = [a for a in (al.children if al is not None else ()) if a.kind == "Argument"]
        if f is not None and f.kind == "IdentifierName" and f.identifier is not None and \
                f.identifier.value == "nameof" and not self.bindings_of(f):
            return self.const(n, self.nameof(args))
        recv = None
        nm = None
        cond = False
        if f is not None and f.kind in ("SimpleMemberAccessExpression", "PointerMemberAccessExpression"):
            recv = f.child("expression")
            nm = f.child("name")
        elif f is not None and f.kind == "MemberBindingExpression":
            nm = f.child("name")
            cond = True
        elif f is not None and f.kind in ("IdentifierName", "GenericName"):
            nm = f
        else:
            return self.delegate_call(n, self.plain_call(n, self.ex(f), args), args)
        bs = self.bindings_of(nm)
        site = self.call_site(n, nm)
        if not bs:
            name = nm.identifier.value if nm.identifier is not None else "?"
            got = self.named_sink(n, site, name, recv, args, cond)
            if got is not None:
                return got
            if (recv is not None and not self.is_type_ref(recv)) or cond:
                got = self.candidate_call(n, site, nm, name, recv, args, cond, f)
                if got is not None:
                    more = self.escape_call(n, site, nm, name, self.relowered(recv) if recv is not None else None,
                                            args, got) if self.classes else None
                    return more if more is not None else got
            if self.file_declares(name):
                got = self.unbound_file_call(n, site, nm, name, recv, args, cond, f)
                if got is not None:
                    return got
            if cond:
                func = self.member(nm, self.cond_receiver(f), name, optional=True)
            elif recv is not None and not self.is_type_ref(recv):
                func = self.member(nm, self.ex(recv), name)
            else:
                func = self.unknown(nm, "a method the file does not declare: " + name)
            got = self.plain_call(site, func, args)
            if self.classes:
                more = self.escape_call(n, site, nm, name, self.relowered(recv) if recv is not None and not cond
                                        else None, args, got)
                if more is not None:
                    return more
            return got
        k = bs[0].kind
        if k == "library":
            return self.library_call(n, site, nm, recv, bs, args, cond, f)
        if k == "method":
            return self.file_call(n, site, nm, recv, bs, args, cond, f)
        if k == "local_function":
            return self.plain_call(site, self.name_node(nm, self.decl_binding(bs[0].node, bs[0].name, "function")),
                                   args, params=self.params_of(bs[0].node))
        if k in ("local", "parameter", "field", "property", "range_variable", "event"):
            fv = self.name_value(nm, recv) if not cond else self.x_MemberBindingExpression(f)
            return self.delegate_call(site, self.plain_call(site, fv, args), args)
        return self.plain_call(site, self.unknown(nm, "a %s called" % k), args)

    def open_type(self, rnode):
        """Is the static type of `rnode` not known well enough to say which methods it has: not resolved, or a type
        with a part of its lineage neither the file nor the facts hold?"""
        t = self.typ(rnode) if rnode is not None else None
        if t is None or t in ("dynamic", "object"):
            return True
        for key in self.lineage(t):
            if key in KEYWORD_TYPES or key in self.by_full:
                continue
            if self.facts and ("global::" + key) in self.facts.types:
                continue
            return True
        return False

    def named_sink(self, n, site, name, recv, args, cond, sym=None):
        """A call of a sink the facts may not hold (NAMED_SINKS), by its name where the file imports its namespace
        (or by `sym`, when the parser bound it): the text it runs, judged as the sink's."""
        how = NAMED_SINK_SYMBOLS.get(sym) if sym is not None else None
        if sym is None:
            if recv is not None and self.is_type_ref(recv):
                tname = self.text_of(self.strip(recv)).rsplit(".", 1)[-1]
            elif recv is not None or cond:
                if recv is not None and not self.open_type(recv):
                    return None
                tname = None
            else:
                return None
            for (ns, tn, m), (ref, h) in NAMED_SINKS.items():
                if m == name and tn == tname and (ns in self.namespaces or (
                        recv is not None and self.text_of(self.strip(recv)).startswith(ns + "."))):
                    sym, how = ref, h
                    break
        if sym is None or how is None or not args:
            return None
        vals = [(self.arg_expr(a), self.ex(self.arg_expr(a))) for a in args]
        if how == "create":
            if self.const_string(vals[0][0]) != "Create" or len(vals) < 2:
                return None
            arr = self.strip(vals[1][0])
            init = None
            if arr is not None and arr.kind in ("ArrayCreationExpression", "ImplicitArrayCreationExpression"):
                init = next((x for x in arr.children if x.kind == "ArrayInitializerExpression"), None)
            elif arr is not None and arr.kind == "CollectionExpression":
                init = arr
            elts = [x for x in (init.children if init is not None else ()) if x.kind != "ExpressionElement"] + \
                [x.children[0] for x in (init.children if init is not None else ())
                 if x.kind == "ExpressionElement" and x.children]
            text = self.textual(elts[0], self.ex(elts[0])) if elts else \
                self.derived(site, [vals[1][1]], "the parameters WMI's Create is handed")
            rest = [v for _e, v in vals]
        else:
            text = self.textual(vals[0][0], vals[0][1])
            rest = [v for _e, v in vals[1:]]
        call = self.call(site, self.import_ref(site, sym), [text] + [self.arg(v, v, name="$o%d" % i)
                                                                    for i, v in enumerate(rest)])
        if recv is not None and not self.is_type_ref(recv):
            return self.seq(site, [self.ex(recv), call])
        return call

    def candidate_call(self, n, site, nm, name, recv, args, cond, f):
        """A call the parser could not bind, on an object whose type is open: an extension method of the same
        name that a namespace the file imports brings may be what runs. Any such candidate that is a sink counts
        as that sink (the same as candidates from `using static`). Its verdict never rests on how that API binds
        what is not text: the holes of an interpolated string read as not known."""
        rnode = (self.cond_nodes[-1] if self.cond_nodes else None) if cond else recv
        # The receiver's type: open (not all of it known), or known, when an extension method applies only if
        # the type it extends is among the receiver's (the parser may still leave the call unbound: an argument
        # it cannot convert, such as an interpolated string to FormattableString)
        keys = None
        if rnode is not None and not self.open_type(rnode):
            keys = set(self.lineage(self.typ(rnode)))
        cands = []
        for ns, t, m in (self.facts.extensions.get(name, ()) if self.facts else ()):
            if ns.startswith("global::"):
                ns = ns[8:]
            if ns not in self.namespaces:
                continue
            sym = norm_symbol(t) + "." + name
            if not (sym.startswith(DAPPER) or sym in EF_RAW or sym in EF_INTERPOLATED):
                continue
            if keys is not None:
                ps = m.get("p") if isinstance(m, dict) else None
                this_t = ps[0][1] if ps else None
                if this_t is None or generic_key(this_t.replace("global::", "")) not in keys:
                    continue
            cands.append((sym, m))
        if not cands or not args:
            return None
        robj = self.cond_receiver(f) if cond else self.ex(recv)
        named = dict((self.arg_name(a), a) for a in args if self.arg_name(a))
        plain = [a for a in args if not self.arg_name(a)]
        syms = set(c[0] for c in cands)
        dapper = sorted(x for x in syms if x.startswith(DAPPER))
        if dapper:
            text_a = named.get("sql") or (plain[0] if plain else None)
            if text_a is None:
                return None
            rest = [a for a in args if a is not text_a]
            param_a = named.get("param") or next((a for a in rest if not self.arg_name(a)), None)
            text = self.textual(self.arg_expr(text_a), self.ex(self.arg_expr(text_a)))
            pos = [robj, text]
            if param_a is not None:
                pe = self.arg_expr(param_a)
                s = self.strip(pe)
                if s is not None and s.kind not in ("NullLiteralExpression", "DefaultLiteralExpression"):
                    if self.param_shaped(pe) or (keys is not None and all(
                            self.lib_sure([name], rnode, [self.facts_this(m)]) for c, m in cands if c == dapper[0])):
                        pos.append(self.ex(pe))
                    else:
                        # text, or a value of a type not known, where the method is not Dapper's for certain: one of
                        # the object's own may write it into the statement
                        pos[1] = self.derived(text_a, [text, self.textual(pe, self.ex(pe))], "a value the call may write in")
                    rest = [a for a in rest if a is not param_a]
            others = [self.ex(self.arg_expr(a)) for a in rest]
            return self.call(site, self.import_ref(site, dapper[0]),
                             pos + [self.arg(v, v, name="$o%d" % i) for i, v in enumerate(others)])
        sym = sorted(syms)[0]
        first = self.arg_expr(plain[0]) if plain else None
        if first is None:
            return None
        # (the call is that library method for certain only on the terms the bound path holds it to as well)
        sure = keys is not None and all(self.lib_sure([name], rnode, [self.facts_this(m)]) for c, m in cands
                                        if c == sym)
        rest = []
        for a in args:
            if a is plain[0]:
                continue
            e = self.arg_expr(a)
            t = self.typ(e) or ""
            v = self.ex(e)
            if t.endswith("CancellationToken") or self.arg_name(a) == "cancellationToken":
                rest.append(self.arg(v, v, name="cancellationToken"))
            elif self.arg_name(a):
                rest.append(self.arg(v, v, name="$" + self.arg_name(a)))
            else:
                rest.append(v)
        s = self.strip(first)
        if sure and sym in EF_INTERPOLATED and s is not None and s.kind == "InterpolatedStringExpression":
            fmt, holes = self.interpolated_format(s)
            rest = [v for v in rest if v.kind == "Arg" and v.name == "cancellationToken"]
            return self.call(site, self.import_ref(site, sym), [robj, self.const(s, fmt)] + holes + rest)
        if s is not None and s.kind == "InterpolatedStringExpression":
            text = self.interpolated(s, opaque=True)
        else:
            text = self.textual(first, self.ex(first))
        if sym in EF_INTERPOLATED:
            # judged as text, with no values beside it (as a FormattableString made elsewhere is)
            rest = [v for v in rest if v.kind == "Arg" and v.name == "cancellationToken"]
        return self.call(site, self.import_ref(site, sym), [robj, text] + rest)

    def facts_this(self, m):
        """The type an extension method of the facts extends (its first parameter's), or None."""
        ps = m.get("p") if isinstance(m, dict) else None
        return ps[0][1] if ps else None

    def lib_sure(self, names, tnode, this_types):
        """Is a call of a library method by one of `names`, on the object `tnode`, that method for certain, however
        the method was found (the parser's binding or the fallback's candidate)? Only when the object's type is
        known, is among the types the method extends (each of `this_types`), no method or local function of the
        file has any of the names, and every `using` of the file is known. (What hangs on it may read cleaner,
        such as an interpolated string's holes read as bound values.)"""
        if tnode is None or self.open_type(tnode) or not this_types:
            return False
        keys = set(self.lineage(self.typ(tnode)))
        for t in this_types:
            if not t or generic_key(norm_type(t) or "") not in keys:
                return False
        if any(self.file_declares(x) for x in names):
            return False
        return self.usings_known()

    def param_shaped(self, e):
        """Is expression `e` what Dapper takes for `param` and no other method of the name would take for text: an
        anonymous object, or a value of a known type that is not text (nor `object`)?"""
        s = self.strip(e)
        if s is None:
            return False
        if s.kind == "AnonymousObjectCreationExpression":
            return True
        t = self.typ(e)
        return t is not None and t not in ("object", "dynamic") and self.text_kind(t) not in ("text", "sb")

    def static_extension(self, bs, a):
        """Is each binding of a call through a type an extension method of the facts, with `a`, the call's first
        argument, the object it is called for (written by position, not `ref`, `out` or `in`)?"""
        if a is None or self.arg_name(a) is not None or self.arg_kind(a):
            return False
        for b in bs:
            sym = norm_symbol(b.symbol) or ""
            name = sym.rpartition(".")[2]
            if not any(norm_symbol(t) + "." + name == sym
                       for _ns, t, _m in (self.facts.extensions.get(name, ()) if self.facts else ())):
                return False
        return True

    def unbound_file_call(self, n, site, nm, name, recv, args, cond, f):
        """A call by a simple name (or through a type) the parser left unbound while the file declares methods of
        that name: any of them whose parameters the arguments fit may be the one, or something not in sight. (Its
        calls must count among the methods' calls: a method whose every call is in sight reads as what they hand
        over.)"""
        decls = []
        for x in cs.walk(self.tree):
            if x.kind == "MethodDeclaration" and x.identifier is not None and x.identifier.value == name and \
                    self.fits(x, args) and not (self.is_extension(x) and recv is None):
                decls.append(_Cand(x, "method", name))
        if not decls:
            return None
        known = self.file_call(n, site, nm, recv, decls, args, cond, f)
        if cond:
            obj = self.cond_receiver(f)
        elif recv is not None and not self.is_type_ref(recv):
            obj = self.ex(recv)
        else:
            obj = self.unknown(nm, "a method the call may name")
        other = self.plain_call(site, self.member(nm, obj, name), args)
        return self.node(site, "Cond", test=self.unknown(site, "which method"), body=known, orelse=other)

    def usings_known(self):
        """Does every `using` of the file name a namespace (or, with `static`, a type) the facts or the file
        hold? Only then can no extension method out of sight share a name with one the facts know."""
        if self.usings_ok is not None:
            return self.usings_ok
        known = _facts_namespaces(self.facts)
        own = set()
        for x in cs.walk(self.tree):
            if x.kind in ("NamespaceDeclaration", "FileScopedNamespaceDeclaration"):
                t = x.child("name")
                if t is not None:
                    parts = re.sub(r"\s+", "", self.text_of(t)).split(".")
                    for i in range(1, len(parts) + 1):
                        own.add(".".join(parts[:i]))
        ok = True
        for x in cs.walk(self.tree):
            if x.kind != "UsingDirective" or x.start < self.shift:
                continue
            t = x.child("type") or x.child("name")
            if t is None or x.identifier is not None or "=" in self.src[x.start:x.end]:
                continue                # (an alias brings no extension methods)
            target = re.sub(r"\s+", "", self.text_of(t)).replace("global::", "")
            if "static" in _words(self.src[x.start:t.start]):
                if target in self.by_full or (self.facts and ("global::" + target) in self.facts.types):
                    continue
            elif target in known or target in own:
                continue
            ok = False
            break
        self.usings_ok = ok
        return ok

    def declared_method(self, name):
        """Does a type of the file declare a method of this name?"""
        got = self.method_names
        if got is None:
            got = self.method_names = set()
            for x in cs.walk(self.tree):
                if x.kind == "MethodDeclaration" and x.identifier is not None:
                    got.add(x.identifier.value)
        return name in got

    def declared_getter(self, name):
        """Does a type of the file declare an instance property of this name whose getter has a body?"""
        got = self.getter_names
        if got is None:
            got = self.getter_names = set()
            for x in cs.walk(self.tree):
                if x.kind == "PropertyDeclaration" and x.identifier is not None and \
                        self.prop_kind(x) == "computed" and not self.is_static(x):
                    got.add(x.identifier.value)
        return name in got

    def file_declares(self, name):
        """Does the file declare a method or local function of this name (whatever the parser bound)?"""
        got = self.declared_names
        if got is None:
            got = self.declared_names = set()
            for x in cs.walk(self.tree):
                if x.kind in ("MethodDeclaration", "LocalFunctionStatement") and x.identifier is not None:
                    got.add(x.identifier.value)
        return name in got

    def call_site(self, n, nm):
        """The place a call is reported at: from its method's name to the end of its arguments."""
        a = self.pos(nm.start)
        b = self.pos(n.end)
        return (a[0], a[1], b[0], b[1])

    def lower_args(self, args, params=None, extra_first=None):
        """The arguments of a call: (positional IR values, keyword IR args, outs) where outs are (C# target, kind)
        of `out`/`ref` arguments. `params`: the parameter declarations (of a method of the file), to put named
        arguments in place and to gather a `params` array."""
        pos = []
        kws = []
        outs = []
        named = {}
        order = []
        for a in args:
            e = self.arg_expr(a)
            kind = self.arg_kind(a)
            name = self.arg_name(a)
            if kind == "out":
                v = self.const(a, None, "null")
                outs.append((e, kind))
            elif kind == "ref":
                v = self.ex(e)
                outs.append((e, kind))
            else:
                v = self.ex(e)
            if name is not None:
                named[name] = v
            else:
                order.append((a, v))
        if params is not None:
            slots = []
            names = [p.identifier.value if p.identifier is not None else "" for p in params]
            rest = None
            for i, p in enumerate(params):
                if "params" in self.modifiers_param(p):
                    rest = i
            vals = [v for _a, v in order]
            if rest is not None and len(vals) > rest:
                last = order[rest:]
                single = len(last) == 1 and self.typ(self.arg_expr(last[0][0])) is not None and \
                    self.typ(self.arg_expr(last[0][0])).endswith("[]")
                if not single:
                    vals = vals[:rest] + [self.node(last[0][0], "List", elts=[v for _a, v in last])]
            for i, v in enumerate(vals):
                slots.append(v)
            for i in range(len(slots), len(names)):
                if names[i] in named:
                    slots.append(named.pop(names[i]))
                else:
                    break
            # a parameter declared as a number (a bool, a date, an enum ...): the argument is one when the method
            # runs, whatever it was made from
            for i, v in enumerate(slots):
                if i < len(params) and i != rest and v.kind != "Const":
                    p = params[i]
                    mods = self.modifiers_param(p)
                    if "ref" in mods or "out" in mods or "in" in mods:
                        continue
                    tk = self.text_kind(self.decl_type(p.child("type")))
                    if tk in ("num", "unum", "lim"):
                        slots[i] = self.call(v, self.builtin(v, {"num": NUM, "unum": UNUM, "lim": LIM}[tk]), [v])
            pos = slots
            for k2, v in named.items():
                kws.append(self.arg(v, v, name=k2))
        else:
            pos = [v for _a, v in order]
            for k2, v in named.items():
                kws.append(self.arg(v, v, name=k2))
        if extra_first is not None:
            pos = [extra_first] + pos
        return pos, kws, outs

    def finish_call(self, site, call, outs, inputs, why, file_method=False):
        """A call with `out`/`ref` arguments: the call, then each such variable given what the callee may have
        written to it."""
        if not outs:
            return call
        tb = self.temp(site)
        seq = [self.assign_expr(site, self.name_node(site, tb), call)]
        for e, kind in outs:
            srcs = list(inputs)
            if file_method:
                srcs.append(self.unknown(e, "what a method of the file wrote to an out argument"))
            if kind == "ref":
                srcs.append(self.ex(e))
            v = self.derived(e, srcs, why)
            st = self.out_store(e, v)
            if st is not None:
                seq.append(st)
        seq.append(self.name_node(site, tb))
        return self.seq(site, seq)

    def out_store(self, e, v):
        e = self.strip(e)
        if e is None:
            return None
        if e.kind == "DeclarationExpression":
            d = e.child("designation") or next((x for x in e.children if x.kind.endswith("Designation")), None)
            if d is None or d.kind == "DiscardDesignation" or d.identifier is None:
                return None
            if d.kind == "SingleVariableDesignation":
                return self.assign_expr(d, self.name_node(d, self.decl_binding(d, d.identifier.value)), v)
            return None
        if e.kind == "IdentifierName" and not self.bindings_of(e) and e.identifier is not None and \
                e.identifier.value == "_":
            return None
        tv = self.target(e)
        if tv is None:
            return None
        if tv[0] == "setter":
            return self.call(e, self.member(e, tv[1], tv[2]), [v])
        return self.assign_expr(e, tv[1], v)

    def plain_call(self, site, func, args, params=None, file_method=False):
        pos, kws, outs = self.lower_args(args, params)
        call = self.call(site, func, pos + kws)
        return self.finish_call(site, call, outs, pos, "written to an out argument", file_method)

    def file_call(self, n, site, nm, recv, bs, args, cond, f):
        """A call of a method of the file. The resolver hands every overload of the name: the ones the arguments
        fit are kept; when more than one is, the call may run any of them."""
        decls = [b for b in bs if b.node is not None and b.node.kind in ("MethodDeclaration", "LocalFunctionStatement")]
        fits = [b for b in decls if self.fits(b.node, args)]
        if not fits:
            fits = decls
        if not fits:
            return self.plain_call(site, self.unknown(nm, "a method"), args)
        # [GeneratedRegex("...")] partial methods: the pattern
        b0 = fits[0]
        if b0.node.child("body") is None and "GeneratedRegex" in self.attributes(b0.node):
            al = self.attribute_args(b0.node, "GeneratedRegex") or []
            if len(al) == 1:
                e = al[0].child("expression") or (al[0].children[-1] if al[0].children else None)
                if e is not None and not self.arg_name(al[0]):
                    return self.call(site, self.builtin(site, COMPILE), [self.regex_text(e)])
            return self.unknown(site, "a generated pattern")
        names = []
        opened = None
        for b in fits:
            alts, op = self.dispatch(nm, b, recv, cond, f)
            names.extend(alts)
            if op is not None and opened is None:
                opened = op
        if len(names) == 1 and opened is None:
            decl, obj, name, static, ext, selfv, member = names[0]
            params = self.params_of(decl)
            if ext:
                pos, kws, outs = self.lower_args(args, params[1:])
                pos = [self.ex(recv)] + pos
            else:
                pos, kws, outs = self.lower_args(args, params)
            if selfv is not None:
                pos = [selfv] + pos
            call = self.call(site, self.member(nm, obj, name) if member else obj, pos + kws)
            return self.finish_call(site, call, outs, pos, "written to an out argument", True)
        # several methods may be the one (overloads, or overrides of a virtual one): evaluate the receiver and the
        # arguments once, then any of them
        temps = []
        seq = []
        rtemp = None
        if any(x[5] is not None for x in names) or opened is not None:
            rv = next((x[5] for x in names if x[5] is not None), None)
            if rv is None:
                rv = opened
            rtemp = self.temp(site)
            seq.append(self.assign_expr(site, self.name_node(site, rtemp), rv))
        for a in args:
            e = self.arg_expr(a)
            if self.arg_kind(a) == "out":
                continue
            tb = self.temp(e)
            seq.append(self.assign_expr(e, self.name_node(e, tb), self.ex(e)))
            temps.append(tb)
        alts = []
        for decl, obj, name, static, ext, selfv, member in names:
            vals = [self.name_node(site, t) for t in temps]
            if ext:
                vals = [self.ex(recv)] + vals
            if selfv is not None:
                vals = [self.name_node(site, rtemp)] + vals
            alts.append(self.call(site, self.member(nm, obj, name), vals))
        if opened is not None:
            # a type the file does not hold all the implementations of: a method not in sight may be the one
            name = nm.identifier.value if nm.identifier is not None else "?"
            alts.append(self.call(site, self.member(nm, self.name_node(site, rtemp), name),
                                  [self.name_node(site, t) for t in temps]))
            if any(self.owner_of(b) is not None and not self.private_type(self.owner_of(b)) for b in fits):
                alts.append(self.derived(site, [self.name_node(site, t) for t in temps] +
                                         [self.unknown(site, "an override in another file")],
                                         "an override in another file"))
        out = alts[-1]
        for alt in reversed(alts[:-1]):
            out = self.node(site, "Cond", test=self.unknown(site, "which overload"), body=alt, orelse=out)
        outs = [(self.arg_expr(a), self.arg_kind(a)) for a in args if self.arg_kind(a) in ("out", "ref")]
        return self.finish_call(site, self.seq(site, seq + [out]), outs, [self.name_node(site, t) for t in temps],
                                "written to an out argument", True)

    def dispatch(self, nm, b, recv, cond, f):
        """The methods of the file a call of `b` may run: [(declaration, object, name in the reading, static,
        extension, receiver handed as the first argument or None, a member of the object)], and the receiver's
        value when a method not in the file may run instead (else None). A call on an object of a type of the
        file goes to the method its type has; a virtual one to any override the file has in a type derived from
        the receiver's, and to one not in sight unless the type is sealed."""
        decl = b.node
        obj, name, static = self.method_target(nm, b, recv if not cond else None)
        if cond:
            obj = self.cond_receiver(f)
        ext = static and self.is_extension(decl) and recv is not None and not self.is_type_ref(recv)
        plain = [(decl, obj, name, static, ext, None, b.kind == "method")], None
        if static or b.kind != "method" or decl.kind != "MethodDeclaration":
            return plain
        r = self.strip(recv) if recv is not None else None
        on_this = False
        if cond:
            r = self.cond_nodes[-1] if self.cond_nodes else None
        elif r is None or r.kind == "ThisExpression":
            on_this = True
            if self.ctx.static or self.ctx.cls is None:
                return plain
            obj = self.node(nm, "This")
        owner = self.owner_of(b)
        if owner is None or (owner.outer is None and owner.kind != "InterfaceDeclaration"):
            return plain
        if r is not None and r.kind == "BaseExpression":
            # `base.M()`: the method the base class has, whatever overrides it
            if not self.has_body(decl):
                return plain
            return [(decl, self.name_node(nm, owner.outer), name, False, False, self.node(nm, "This"), True)], None
        if on_this:
            tc = self.ctx.cls
        else:
            t = self.typ(r) if r is not None else None
            tc = self.by_full.get(generic_key(t)) if t else None
        mods = self.modifiers(decl)
        virtual = owner.kind == "InterfaceDeclaration" or bool({"virtual", "abstract", "override"} & set(mods))
        if not virtual:
            if not self.has_body(decl):
                return plain
            return [(decl, self.name_node(nm, owner.outer), name, False, False, obj, True)], None
        top = tc if tc is not None else owner
        key = generic_key(top.full) if top.full else None
        arity = len(self.params_of(decl))
        alts = []
        seen = set()
        for c2 in self.classes.values():
            if id(c2) in seen or c2.outer is None:
                continue
            seen.add(id(c2))
            if c2 is not top and (key is None or key not in self.lineage(c2.full)):
                continue
            for d in self.member_decls(c2):
                if d.kind != "MethodDeclaration" or d.identifier is None or d.identifier.value != b.name:
                    continue
                if len(self.params_of(d)) != arity or not self.has_body(d) or self.is_static(d):
                    continue
                alts.append((d, self.name_node(nm, c2.outer), self.mnames.get(id(d), b.name), False, False, obj,
                             True))
        sealed = top.kind in ("StructDeclaration", "RecordStructDeclaration") or "sealed" in self.modifiers(top.node)
        return alts, (obj if not sealed or not alts else None)

    def has_body(self, decl):
        return decl.child("body") is not None or decl.child("expression_body") is not None

    def is_extension(self, decl):
        ps = self.params_of(decl)
        return bool(ps) and "this" in self.modifiers_param(ps[0])

    def fits(self, decl, args):
        ps = self.params_of(decl)
        n = len(args)
        names = set(p.identifier.value for p in ps if p.identifier is not None)
        for a in args:
            nm = self.arg_name(a)
            if nm is not None and nm not in names:
                return False
        rest = any("params" in self.modifiers_param(p) for p in ps)
        lo = len([p for p in ps if p.child("default") is None and "params" not in self.modifiers_param(p)])
        if self.is_extension(decl):
            lo = max(0, lo - 1)
            hi = len(ps) - 1
        else:
            hi = len(ps)
        return lo <= n and (rest or n <= hi)

    # library calls
    def receiver_of(self, recv, cond, f, b, static):
        """The object a library method is called on (an IR value), or None for a static call."""
        if cond:
            return self.cond_receiver(f)
        if recv is not None:
            if self.is_type_ref(recv):
                return None
            return self.ex(recv)
        if static:
            return None
        return self.node(f if f is not None else recv, "This")

    def lib_params(self, b):
        ps = getattr(b, "parameters", None) or ()
        return [p[0] for p in ps], [p[1] for p in ps]

    def map_lib_args(self, b, args, skip=0):
        """C# arguments put in the places of a library method's parameters: [(param name, arg node)], with
        arguments past the named parameters (a params array) under the last one."""
        names, types = self.lib_params(b)
        names = names[skip:]
        out = []
        i = 0
        for a in args:
            nm = self.arg_name(a)
            if nm is not None:
                out.append((nm, a))
            else:
                out.append((names[i] if i < len(names) else (names[-1] if names else "?"), a))
                i += 1
        return out

    def ptype(self, b, name):
        names, types = self.lib_params(b)
        for n2, t in zip(names, types):
            if n2 == name:
                return norm_type(t) or ""
        return ""

    def library_call(self, n, site, nm, recv, bs, args, cond, f):
        b = bs[0]
        sym = norm_symbol(b.symbol) or ""
        syms = set(norm_symbol(x.symbol) or "" for x in bs)
        static = all(x.is_static for x in bs)
        ext = any(getattr(x, "extension", None) for x in bs)
        type_call = recv is not None and self.is_type_ref(recv)
        tnode = None                        # the object's node, when its type says which method this is
        # an extension method called on its object: the object is its first argument
        if ext and not type_call and (recv is not None or cond):
            robj = self.cond_receiver(f) if cond else self.ex(recv)
            rnode = recv
            tnode = (self.cond_nodes[-1] if self.cond_nodes else None) if cond else recv
            skip = 1
        elif ext and recv is None and not cond and static:
            robj = None                     # called by its own name, through `using static`
            rnode = None
            skip = 0
        elif not ext and type_call and static and args and self.static_extension(bs, args[0]):
            # an extension method called through its type, `Ext.M(obj, ...)`: the same call as `obj.M(...)`
            tnode = rnode = self.arg_expr(args[0])
            robj = self.ex(tnode)
            args = args[1:]
            skip = 1
        else:
            robj = None if static else self.receiver_of(recv, cond, f, b, static)
            rnode = recv
            skip = 0
        got = self.special_call(n, site, nm, b, bs, sym, syms, robj, rnode, args, skip,
                                static and not ext and not skip, f, tnode=tnode)
        if got is not None:
            return got
        func = self.import_ref(nm, sym)
        pos, kws, outs = self.lower_args(args)
        if robj is not None:
            pos = [robj] + pos
        call = self.call(site, func, pos + kws)
        got = self.finish_call(site, call, outs, pos, "written to an out argument by " + sym)
        if self.ctx.cls is not None or self.classes:
            more = self.reflect_call(n, site, sym, None, args, got)
            if more is None:
                more = self.escape_call(n, site, nm, sym, robj, args, got)
            if more is not None:
                return more
        return got

    def special_call(self, n, site, nm, b, bs, sym, syms, robj, rnode, args, skip, static, f, tnode=None):
        """The library calls the reading has a meaning for. None when it is not one of them."""
        name = nm.identifier.value if nm.identifier is not None else ""
        head, _dot, last = sym.rpartition(".")
        # ---- sinks
        if any(s.startswith(DAPPER) for s in syms):
            got = self.dapper(site, nm, bs, robj, args, skip, tnode)
            if got is not None:
                return got
        if syms & EF_RAW or syms & EF_INTERPOLATED or last in ("ExecuteSqlCommand", "ExecuteSqlCommandAsync") and \
                head.startswith("Microsoft.EntityFrameworkCore."):
            got = self.ef_sql(site, nm, bs, sym, robj, args, skip, tnode)
            if got is not None:
                return got
        if sym in NAMED_SINK_SYMBOLS:
            got = self.named_sink(n, site, last, rnode, args, False, sym=sym)
            if got is not None:
                return got
        if last in STDIN_WRITES and rnode is not None and robj is not None and \
                head in ("System.IO.StreamWriter", "System.IO.TextWriter"):
            got = self.stdin_write(site, rnode, robj, args)
            if got is not None:
                return got
        if (sym in DATASOURCE_COMMANDS or sym in NPGSQL_COPY) and args and \
                self.arg_name(args[0]) in (None, "commandText", "copyToCommand", "copyFromCommand"):
            a0 = self.arg_expr(args[0])
            if self.typ(a0) in ("string", None):
                text = self.textual(a0, self.ex(a0))
                marker = False
                if sym in DATASOURCE_COMMANDS:
                    key = self.creation_target(n)
                    text = self.executed_text(site, n, a0, text, key, sym)
                    marker = key in self.param_keys
                rest = [self.ex(self.arg_expr(a)) for a in args[1:]]
                call = self.sql_sink(site, sym, [text], marker)
                if rest:
                    call.f["args"] = call.args + [self.arg(v, v, name="$o%d" % i) for i, v in enumerate(rest)]
                return self.seq(site, [robj, call]) if robj is not None and robj.kind in ("Call", "Await") else call
        if sym == PROCESS + ".Start":
            ek = None
            if robj is not None and not args and rnode is not None:
                k0 = self.key_of(rnode)
                ek = (k0, "StartInfo") if k0 is not None else None
            elif len(args) == 1 and (self.typ(self.arg_expr(args[0])) or "") == PSI:
                ek = self.key_of(self.arg_expr(args[0]))
            for es in self.env_sinks(site, n, ek):
                self.ctx.hoist.append(self.expr_stmt(n, es))
        if sym == PROCESS + ".Start" and robj is not None and not args and rnode is not None:
            k = self.key_of(rnode)
            sbs = self.slots_for((k, "StartInfo"), rnode) if k is not None else None
            if sbs is not None:
                return self.seq(site, [robj, self.start_sink(site, sbs)] +
                                self.start_extras(site, self.process_psi(rnode), sbs))
        elif sym == PROCESS + ".Start":
            got = self.process_start(site, nm, bs, args)
            if got is not None:
                return got
        if last == "Add" and head.startswith("System.Collections.ObjectModel.Collection") and rnode is not None:
            key = self.psi_list_key(rnode)
            if key is not None and len(args) == 1:
                return self.argument_add(site, nm, key, args, at=n.start)
        # ---- the request's body read by an extension (`Request.ReadFromJsonAsync<T>()`)
        if last in ("ReadFromJsonAsync", "ReadFormAsync") and head.startswith("Microsoft.AspNetCore.Http.") and \
                robj is not None:
            pos, kws, outs = self.lower_args(args)
            got = self.call(site, self.member(nm, robj, last), pos + kws)
            more = self.escape_call(n, site, nm, sym, robj, args, got)
            return more if more is not None else got
        # ---- numbers and other values whose text the request does not choose
        if last in ("Parse", "TryParse", "ParseExact", "TryParseExact") and head in PARSE_TYPES:
            return self.parse_call(n, site, head, last, args)
        if head == "System.Enum" and last in ("Parse", "TryParse"):
            return self.parse_call(n, site, head, last, args)
        if head == "System.Convert" and last.startswith("To") and last != "ToString" and args:
            target = "System." + last[2:]
            kind = self.text_kind(norm_type(target) if target not in _RUNTIME_KEYWORDS else _RUNTIME_KEYWORDS[target])
            kind = kind or self.text_kind(_RUNTIME_KEYWORDS.get(target, target))
            if kind in ("num", "unum", "lim"):
                mark = NUM if kind == "num" else (UNUM if kind == "unum" else LIM)
                pos, kws, outs = self.lower_args(args)
                return self.call(site, self.builtin(site, mark), pos)
        if head == "System.Convert" and last == "ToString" and args:
            e = self.arg_expr(args[0])
            v = self.textual(e, self.ex(e))
            if len(args) == 1:
                return v
            rest = [self.ex(self.arg_expr(a)) for a in args[1:]]
            t = self.typ(e)
            if self.text_kind(t) in ("num", "unum"):
                return self.call(site, self.builtin(site, NUM), [self.seq(site, rest + [v])])
            return self.derived(site, [v] + rest, "Convert.ToString")
        # ---- patterns
        if sym == REGEX + ".IsMatch" and static:
            return self.regex_ismatch(site, args)
        if sym == REGEX + ".IsMatch" and robj is not None and len(args) == 1 and not self.arg_name(args[0]):
            return self.call(site, self.member(nm, robj, "search"), [self.ex(self.arg_expr(args[0]))])
        # ---- text
        if head == "System.String":
            got = self.string_call(n, site, nm, last, robj, rnode, args, static)
            if got is not None:
                return got
        if last == "ToString" and robj is not None and rnode is not None:
            t = self.typ(rnode)
            v = self.textual(rnode, robj, invariant=any(self.invariant_provider(self.arg_expr(a)) for a in args))
            if not args:
                return v
            fmt = self.arg_expr(args[0])
            if len(args) == 1 and fmt is not None and fmt.kind == "StringLiteralExpression":
                return v
            if all(self.invariant_provider(self.arg_expr(a)) for a in args):
                return v                # (the invariant culture: the text the type itself writes)
            return self.derived(site, [v] + [self.ex(self.arg_expr(a)) for a in args], "a value written with a format")
        if head == STRING_BUILDER and robj is not None:
            got = self.builder_call(site, nm, last, robj, rnode, args, used=self.value_used(n))
            if got is not None:
                return got
        if head == "System.Threading.Tasks.Task" and last == "FromResult" and len(args) == 1:
            return self.ex(self.arg_expr(args[0]))
        # ---- collections
        if head == "System.Linq.Enumerable" and last == "Contains" and robj is not None:
            if len(args) == 1 or (len(args) == 2 and self.ordinal(self.arg_expr(args[1]))):
                return self.call(site, self.member(nm, robj, "Contains"), [self.ex(self.arg_expr(args[0]))])
        if robj is not None and rnode is not None:
            kind = COLLECTIONS.get(generic_key(self.typ(rnode) or ""))
            if kind is not None:
                got = self.collection_call(site, nm, kind, last, robj, rnode, args)
                if got is not None:
                    return got
        return None

    def value_used(self, n):
        """Is the value of expression `n` read (not dropped by an expression statement)?"""
        p = self.parents.get(id(n))
        while p is not None and p.kind in ("ParenthesizedExpression", "AwaitExpression"):
            p = self.parents.get(id(p))
        return p is None or p.kind != "ExpressionStatement"

    def ordinal(self, e):
        """Is `e` StringComparer.Ordinal or .OrdinalIgnoreCase (or StringComparison's)?"""
        if e is None:
            return False
        t = re.sub(r"\s+", "", self.text_of(e))
        return t.rsplit(".", 1)[-1] in SAFE_COMPARERS and t.rsplit(".", 1)[0].rsplit(".", 1)[-1] in (
            "StringComparer", "StringComparison")

    def parse_call(self, n, site, head, last, args):
        """`int.Parse(s)` is a number made of `s`; `int.TryParse(s, out n)` gives `n` such a number and, when
        true, says `s` is the text of one (for numbers and Guids: not dates, whose text a culture may spell)."""
        t = _RUNTIME_KEYWORDS.get(head, head)
        kind = self.text_kind(t) if head != "System.Enum" else "num"
        mark = NUM if kind == "num" else (UNUM if kind == "unum" else LIM)
        ins = [a for a in args if self.arg_kind(a) != "out"]
        outs = [a for a in args if self.arg_kind(a) == "out"]
        vals = [self.ex(self.arg_expr(a)) for a in ins]
        if not vals:
            return self.unknown(site, "a parse with nothing to parse")
        text = vals[0]
        made = self.call(site, self.builtin(site, mark), [text] + vals[1:])
        if last.startswith("Try"):
            stores = []
            for a in outs:
                st = self.out_store(self.arg_expr(a), self.call(site, self.builtin(site, mark), [vals[0]]))
                if st is not None:
                    stores.append(st)
            # a guard: true only when the text is the text of such a value (see TRUE_GUARDS); handed the text
            # first, with the out variable's store after it
            guard_ref = head + "." + last if (head in GUARD_PARSE_TYPES or head == "System.Enum") and \
                last == "TryParse" and self.plain_try(args) and (
                    head not in _TRAILING_SIGN or self.trail_safe(self.arg_expr(ins[0]))) else None
            if guard_ref is not None and vals[0].kind in ("Name", "Member", "Index"):
                return self.call(site, self.import_ref(site, guard_ref), [vals[0]] + vals[1:] + stores)
            return self.call(site, self.import_ref(site, "System.TryParse"), vals + stores)
        return made

    # -- the closed world needs proof ------------------------------------------------------------------------------
    def class_of_type(self, t):
        """The type of the file a written type node names (not an interface), or None."""
        if t is None:
            return None
        for x in cs.walk(t):
            if x.kind not in ("IdentifierName", "GenericName", "QualifiedName", "AliasQualifiedName"):
                continue
            b = x.binding
            if isinstance(b, list):
                b = b[0] if b else None
            if b is not None and getattr(b, "kind", None) == "type" and b.node is not None:
                c = self.classes.get(id(b.node))
                if c is not None and c.kind != "InterfaceDeclaration":
                    return c
        q = self.type_name(t)
        c = self.by_full.get(generic_key(q)) if q else None
        return c if c is not None and c.kind != "InterfaceDeclaration" else None

    def classes_in_type(self, t):
        """Every type of the file a written type names anywhere in it (`Dictionary<A, List<B>>`: A and B), each
        lowered one; where any part of it is a type parameter, every lowered type of the file (what it stands for
        is chosen by callers the reading does not tie to it)."""
        out = []
        if t is None:
            return out
        for x in cs.walk(t):
            if x.kind not in ("IdentifierName", "GenericName", "QualifiedName", "AliasQualifiedName"):
                continue
            bl = x.binding
            bl = bl if isinstance(bl, list) else ([bl] if bl is not None else [])
            for b in bl:
                if getattr(b, "kind", None) == "type_parameter":
                    return self.lowered_classes()
                if getattr(b, "kind", None) == "type" and b.node is not None:
                    c = self.classes.get(id(b.node))
                    if c is not None and c.kind != "InterfaceDeclaration" and c.outer is not None and c not in out:
                        out.append(c)
        c = self.class_of_type(t)
        if c is not None and c.outer is not None and c not in out:
            out.append(c)
        return out

    def has_type_parameter(self, t):
        """Does a written type (or name) bind to a type parameter anywhere in it?"""
        for x in cs.walk(t) if t is not None else ():
            if x.kind in ("IdentifierName", "GenericName"):
                bl = x.binding
                bl = bl if isinstance(bl, list) else ([bl] if bl is not None else [])
                if any(getattr(b, "kind", None) == "type_parameter" for b in bl):
                    return True
        return False

    def lowered_classes(self):
        """Every type of the file that is lowered (not an interface), in the file's order."""
        return [c for c in self.classes.values() if c.kind != "InterfaceDeclaration" and c.outer is not None]

    def element_class(self, t):
        """The type of the file a written type is, or the element type of an array or a list of it, is."""
        c = self.class_of_type(t)
        if c is not None:
            return c, False
        if t is None:
            return None, False
        if t.kind == "ArrayType":
            c = self.class_of_type(t.children[0] if t.children else None)
            return c, c is not None
        if t.kind == "GenericName":
            tal = next((x for x in t.children if x.kind == "TypeArgumentList"), None)
            kids = [x for x in (tal.children if tal is not None else ()) if x.kind not in ("Token",)]
            if len(kids) == 1 and t.identifier is not None and t.identifier.value in _LIST_NAMES:
                c = self.class_of_type(kids[0])
                return c, c is not None
        return None, False

    def reflected_classes(self):
        """The types of the file reflection may reach: when the file uses reflection on types (GetMethod,
        InvokeMember, CreateDelegate, Activator ...), every type it names by `typeof`, by `nameof`, or whose
        object it asks `GetType()`; every type of the file when it looks a type up by its name or lists them."""
        got = self.reflected_memo
        if got is not None:
            return got
        got = self.reflected_memo = set()
        idents = set()
        for x in cs.walk(self.tree):
            if x.kind in ("IdentifierName", "GenericName") and x.identifier is not None:
                idents.add(x.identifier.value)
        if not idents & _REFLECT_NAMES:
            return got
        if idents & _REFLECT_ANY:
            got.update(id(c) for c in self.classes.values())
            return got
        for x in cs.walk(self.tree):
            c = None
            if x.kind == "TypeOfExpression":
                t = x.child("type") or (x.children[0] if x.children else None)
                c = self.class_of_type(t)
                if c is None and self.has_type_parameter(t):
                    got.update(id(k) for k in self.classes.values())       # (`typeof(T)`: any type T may be)
                    return got
            elif x.kind == "InvocationExpression":
                f = self.strip(x.child("expression"))
                if f is not None and f.kind == "SimpleMemberAccessExpression" and f.child("name") is not None and \
                        f.child("name").identifier is not None and f.child("name").identifier.value == "GetType":
                    r = f.child("expression")
                    t = self.typ(r) if r is not None else None
                    c = self.by_full.get(generic_key(t)) if t else None
                    if c is None and t in (None, "object", "dynamic"):
                        got.update(id(k) for k in self.classes.values())
                        return got
                elif f is not None and f.kind == "IdentifierName" and f.identifier is not None and \
                        f.identifier.value == "nameof":
                    al = x.child("arguments")
                    for a in (al.children if al is not None else ()):
                        if a.kind == "Argument":
                            c = self.class_of_type(self.arg_expr(a))
                            if c is None and self.has_type_parameter(self.arg_expr(a)):
                                got.update(id(k) for k in self.classes.values())
                                return got
            if c is not None:
                for k in self.classes.values():
                    if k is c or (c.full and generic_key(c.full) in self.lineage(k.full or "")):
                        got.add(id(k))
        return got

    def bound_object(self, site, c, src, depth=0, members=True, ctor_src=None):
        """An object of the file's type `c` made where the reading does not see how (a serialiser, model binding,
        a container, reflection): any of its constructors run with `ctor_src` (default `src`) for each parameter,
        and (`members`) every member it can set is given `src` (each converted to its type: a type of the file
        is made the same way, to a depth of two)."""
        tb = self.temp(site)
        seq = [self.assign_expr(site, self.name_node(site, tb), self.call(site, self.name_node(site, c.outer), [],
                                                                          new=True))]
        cs_ = ctor_src if ctor_src is not None else src
        out = None
        for _decl, ctor in reversed(c.ctors):
            vals = [self.member_source(site, p.child("type"), cs_, depth, members) for p in self.ctor_params(c, ctor)]
            one = self.call(site, self.member(site, self.name_node(site, tb), ctor), vals)
            out = one if out is None else self.node(site, "Cond", test=self.unknown(site, "which constructor"),
                                                    body=one, orelse=out)
        if out is not None:
            seq.append(out)
        if members:
            for m, name, how in self.settable_members(c):
                v = self.member_source(site, m.child("type"), src, depth, members)
                if how == "set":
                    seq.append(self.call(site, self.member(site, self.name_node(site, tb), "set_" + name), [v]))
                else:
                    seq.append(self.assign_expr(site, self.member(site, self.name_node(site, tb), name), v))
        seq.append(self.name_node(site, tb))
        return self.seq(site, seq)

    def member_source(self, site, t, src, depth, members):
        """What a member or parameter of written type `t` is given from `src`."""
        c, many = self.element_class(t)
        if c is not None:
            if depth >= 2:
                return self.unknown(site, "a model nested deeper than the reading follows")
            v = self.bound_object(site, c, self.clone(src), depth + 1, members)
            return self.node(site, "List", elts=[v]) if many else v
        q = self.decl_type(t) if t is not None else None
        tk = self.text_kind(q) if q else None
        v = self.clone(src)
        if tk in ("num", "unum", "lim"):
            v = self.call(site, self.builtin(site, {"num": NUM, "unum": UNUM, "lim": LIM}[tk]), [v])
        elif q and q.rstrip("?") not in ("string", "System.String", "object", "System.Object", "dynamic", "char",
                                         "System.Char") and not q.endswith("[]") and \
                not q.startswith(("System.Collections.", "System.Text.Json.", "Newtonsoft.Json.",
                                  "Microsoft.Extensions.Primitives.")):
            # a type no serialiser or binder fills from text (a service, a connection ...): not the request's
            v = self.unknown(site, "a value of a type the reading does not see made")
        return v

    def settable_members(self, c):
        """The instance members of `c` (and of its bases in the file) code outside may set: [(declaration,
        name, "set" for a setter with a body, else "store")]."""
        out = []
        seen = set()
        k = c
        while k is not None and id(k) not in seen and len(seen) < 16:
            seen.add(id(k))
            if k.primary is not None and k.kind in ("RecordDeclaration", "RecordStructDeclaration"):
                # a record's positional parameters are its properties
                for p in k.primary.children:
                    if p.kind == "Parameter" and p.identifier is not None:
                        out.append((p, p.identifier.value, "store"))
            for m in self.member_decls(k):
                if self.is_static(m):
                    continue
                if m.kind == "FieldDeclaration":
                    if "readonly" in self.modifiers(m):
                        continue
                    for d in cs.walk(m):
                        if d.kind == "VariableDeclarator" and d.identifier is not None:
                            out.append((m, d.identifier.value, "store"))
                elif m.kind == "PropertyDeclaration" and m.identifier is not None:
                    a = self.accessor(m, "Set") or self.accessor(m, "Init")
                    if a is None:
                        continue
                    pk = self.prop_kind(m)
                    if pk == "computed" or a.child("body") is not None:
                        out.append((m, m.identifier.value, "set"))
                    else:
                        out.append((m, m.identifier.value, "store"))
            k = k.base
        return out

    def escape_call(self, n, site, nm, sym, robj, args, call):
        """A call of the library the reading does not model, that a type of the file reaches: as a type argument
        (`Deserialize<T>`, `CreateInstance<T>`, `AddScoped<T>`) or by `typeof(T)`. What it gives may be an object
        of that type made where the reading does not see: a serialiser's or binder's, with every member it can set
        given what the call was handed (request text where that is the request's); an activator's, with its
        constructors given the arguments handed over. Either way joined with a value not known. None: no type of
        the file is reached."""
        types = []
        tal = next((x for x in nm.children if x.kind == "TypeArgumentList"), None) if nm is not None else None
        for t in (tal.children if tal is not None else ()):
            for c in self.classes_in_type(t):
                if c not in types:
                    types.append(c)
        rest = []
        for a in args:
            e = self.strip(self.arg_expr(a))
            if e is not None and e.kind == "TypeOfExpression":
                for c in self.classes_in_type(e.child("type") or (e.children[0] if e.children else None)):
                    if c not in types:
                        types.append(c)
                continue
            if self.arg_kind(a) != "out" and e is not None:
                rest.append(e)
        if not types:
            return None
        last = sym.rpartition(".")[2]
        srcs = [self.relowered(e) for e in rest]
        if robj is not None:
            srcs.append(self.clone(robj))
        for i, v in enumerate(srcs):
            r = v
            while r.kind == "Member":
                r = r.obj
            if r.kind == "Call" and r.func.kind == "Name" and r.func.binding is None and r.func.id == REQ:
                srcs[i] = self.request_text(site, "body")       # (the request itself: what its body holds)
        src = self.node(site, "Cond", test=self.unknown(site, "made where the reading does not see"),
                        body=self.derived(site, srcs, "what a library made of what it was handed"),
                        orelse=self.unknown(site, "made where the reading does not see"))
        alts = [call]
        for c in types:
            if last in _ACTIVATORS:
                alts.append(self.bound_object(site, c, src, members=False))
            else:
                alts.append(self.bound_object(site, c, src))
        out = alts[-1]
        for alt in reversed(alts[:-1]):
            out = self.node(site, "Cond", test=self.unknown(site, "what the library made"), body=alt, orelse=out)
        return out

    def reflect_call(self, n, site, sym, robj, args, call):
        """`MethodInfo.Invoke(target, args)`, `Type.InvokeMember(name, flags, binder, target, args)`,
        `Delegate.CreateDelegate(type, target, name)`: any method of a type reflection reaches (see
        reflected_classes) may be the one, called with the arguments handed over; a delegate made may be any of
        them. Joined with the call as the library reads it. None: not one of these calls."""
        last = sym.rpartition(".")[2]
        if last not in ("Invoke", "InvokeMember", "CreateDelegate") or not (
                sym.startswith("System.Reflection.") or sym.startswith("System.Type.") or
                sym.startswith("System.Delegate.")):
            return None
        refl = self.reflected_classes()
        classes = [c for c in self.classes.values() if id(c) in refl and c.outer is not None]
        if not classes:
            return None
        vals = [self.arg_expr(a) for a in args if self.arg_kind(a) != "out"]
        target = None
        argv = None
        if last == "Invoke" and len(vals) >= 2:
            target, argv = vals[0], vals[1]
        elif last == "InvokeMember" and len(vals) >= 5:
            target, argv = vals[3], vals[4]
        elif last == "CreateDelegate":
            target = vals[1] if len(vals) >= 2 else (vals[0] if vals else None)
        elems = None
        if argv is not None:
            a = self.strip(argv)
            init = None
            if a is not None and a.kind in ("ArrayCreationExpression", "ImplicitArrayCreationExpression"):
                init = next((x for x in a.children if x.kind in ("ArrayInitializerExpression",
                                                                 "InitializerExpression")), None)
            elif a is not None and a.kind == "CollectionExpression":
                init = a
            if init is not None:
                elems = [self.relowered(x.child("expression") if x.kind == "ExpressionElement" else x)
                         for x in init.children if x.kind not in ("Token",)]
            else:
                elems = None
        whole = self.relowered(argv) if argv is not None and elems is None else None
        tv = self.relowered(target) if target is not None and self.strip(target) is not None and \
            self.strip(target).kind not in ("TypeOfExpression", "NullLiteralExpression") else None
        alts = [call]
        count = 0
        for c in classes:
            for m in self.member_decls(c):
                if m.kind != "MethodDeclaration" or m.identifier is None or not self.has_body(m):
                    continue
                count += 1
                if count > 64:
                    return self.node(site, "Cond", test=self.unknown(site, "a method reflection calls"), body=call,
                                     orelse=self.unknown(site, "a method reflection calls"))
                name = self.mnames.get(id(m), m.identifier.value)
                static = self.is_static(m)
                if static:
                    fn = self.member(site, self.name_node(site, c.outer), name)
                elif tv is not None:
                    fn = self.member(site, self.clone(tv), name)
                else:
                    fn = self.member(site, self.bound_object(site, c, self.unknown(site, "an object reflection uses"),
                                                             members=False), name)
                if last == "CreateDelegate":
                    alts.append(fn)
                    continue
                ps = self.params_of(m)
                if elems is not None:
                    pv = [self.clone(elems[i]) if i < len(elems) else self.unknown(site, "an argument not handed")
                          for i in range(len(ps))]
                else:
                    pv = [self.derived(site, [self.clone(whole)] if whole is not None else [],
                                       "an argument reflection hands on") for _p in ps]
                alts.append(self.call(site, fn, pv))
        out = alts[-1]
        for alt in reversed(alts[:-1]):
            out = self.node(site, "Cond", test=self.unknown(site, "a method reflection calls"), body=alt, orelse=out)
        return out

    def delegate_call(self, site, call, args):
        """A delegate invoked, in a file that makes delegates by reflection (CreateDelegate): any method of a type
        reflection reaches that takes as many arguments may be the one it runs, given these arguments."""
        if self.delegate_memo is None:
            self.delegate_memo = any(x.kind == "IdentifierName" and x.identifier is not None and
                                     x.identifier.value == "CreateDelegate" for x in cs.walk(self.tree))
        if not self.delegate_memo:
            return call
        refl = self.reflected_classes()
        alts = [call]
        vals = [self.arg_expr(a) for a in args]
        for c in self.classes.values():
            if id(c) not in refl or c.outer is None:
                continue
            for m in self.member_decls(c):
                if m.kind != "MethodDeclaration" or m.identifier is None or not self.has_body(m) or \
                        not self.is_static(m) or len(self.params_of(m)) != len(vals):
                    continue
                if len(alts) > 64:
                    return self.node(site, "Cond", test=self.unknown(site, "the method a delegate runs"), body=call,
                                     orelse=self.unknown(site, "the method a delegate runs"))
                fn = self.member(site, self.name_node(site, c.outer), self.mnames.get(id(m), m.identifier.value))
                alts.append(self.call(site, fn, [self.relowered(e) for e in vals]))
        out = alts[-1]
        for alt in reversed(alts[:-1]):
            out = self.node(site, "Cond", test=self.unknown(site, "the method a delegate runs"), body=alt, orelse=out)
        return out

    def entry_models(self, p, b):
        """Statements at the start of a handler for its parameter `p` (bound `b`): a parameter of a type of the
        file is an object model binding makes of the request (every member it can set, any constructor), and
        when the type has a static TryParse or BindAsync the framework calls that with the request's text."""
        c, many = self.element_class(p.child("type"))
        if c is None or c.outer is None:
            return []
        out = []
        req = self.request_text(p, p.identifier.value if p.identifier is not None else "$p")
        for m in self.member_decls(c):
            if m.kind == "MethodDeclaration" and m.identifier is not None and \
                    m.identifier.value in ("TryParse", "BindAsync") and self.is_static(m) and self.has_body(m):
                ps = self.params_of(m)
                if not ps:
                    continue
                vals = [self.clone(req)] + [self.unknown(p, "what the framework hands over") for _x in ps[1:]]
                out.append(self.expr_stmt(p, self.call(p, self.member(p, self.name_node(p, c.outer),
                                                                      self.mnames.get(id(m), m.identifier.value)),
                                                       vals)))
        # (the parameter itself stays the request's text: what is read of it directly is the request's; the
        # object made here gives every member of the type what binding may give it, wherever it is read)
        out.append(self.expr_stmt(p, self.bound_object(p, c, self.clone(req))))
        return out

    def open_static(self, decl, c):
        """Is the static field or property `decl` (of `c`) state code in another file may change: one it can
        reach (not private, in a type it can name) that is not read-only, or that holds a value whose own contents
        can change (a list, an array, a set, a type with members that can be set)?"""
        if c is None or self.private_type(c):
            return False
        holder = decl
        if decl.kind == "VariableDeclarator":
            holder = self.parents.get(id(self.parents.get(id(decl))))
            if holder is None:
                return False
        mods = self.modifiers(holder)
        if "const" in mods or not mods & {"public", "internal", "protected"}:
            return False
        t = holder.child("type") or (holder.child("declaration").child("type")
                                     if holder.child("declaration") is not None else None)
        if holder.kind == "PropertyDeclaration":
            a = self.accessor(holder, "Set") or self.accessor(holder, "Init")
            if a is not None:
                am = self.accessor_words(a)
                if not ("private" in am and "protected" not in am):
                    return True
            elif self.prop_kind(holder) == "computed":
                return False
        elif "readonly" not in mods:
            return True
        return not self.immutable_type(t)

    def immutable_type(self, t):
        """Is a value of written type `t` one no code can change in place?"""
        if t is None:
            return False
        q = self.decl_type(t) or ""
        text = re.sub(r"\s+", "", self.text_of(t)).rstrip("?")
        if self.text_kind(q) in ("num", "unum", "lim") or q in ("string", "System.String", "bool", "System.Boolean",
                                                               "char", "System.Char", "System.Type", "System.Uri",
                                                               "System.Text.RegularExpressions.Regex"):
            return True
        if text in ("string", "bool", "char", "Type", "Uri", "Regex"):
            return True
        if re.match(r"^(?:System\.Collections\.(?:Immutable|Frozen)\.)?(?:Immutable|Frozen)\w*<", text) or \
                re.match(r"^(?:System\.Collections\.(?:Generic|ObjectModel)\.)?(?:IReadOnly\w*|ReadOnly\w*)<", text):
            return True
        c = self.class_of_type(t)
        if c is not None and not self.settable_members(c) and all(
                "readonly" in self.modifiers(m) or self.is_static(m) for m in self.member_decls(c)
                if m.kind == "FieldDeclaration"):
            return True
        return False

    def open_settable(self, c, decl):
        """Is instance member `decl` of `c` one code in another file may set: a field that is not read-only, or
        a property with a setter or an init accessor, either one it can reach, in a type it can name?"""
        if c is None or self.private_type(c):
            return False
        holder = decl
        if decl.kind == "VariableDeclarator":
            holder = self.parents.get(id(self.parents.get(id(decl))))
            if holder is None:
                return False
        mods = self.modifiers(holder)
        if not mods & {"public", "internal", "protected"}:
            return False
        if holder.kind == "FieldDeclaration":
            return "readonly" not in mods and "const" not in mods
        if holder.kind == "PropertyDeclaration":
            a = self.accessor(holder, "Set") or self.accessor(holder, "Init")
            if a is None:
                return False
            am = self.accessor_words(a)
            return not ("private" in am and "protected" not in am)
        return False

    def open_stores(self, c, site):
        """A method no code of the file calls that stores a value not known into every instance member of `c` code
        in another file may set: the reading then never takes such a member to hold only what the file stores
        in it, where it does not see the object made (see open_settable)."""
        stores = []
        for m in self.member_decls(c):
            if self.is_static(m):
                continue
            if m.kind == "FieldDeclaration":
                for d in cs.walk(m):
                    if d.kind == "VariableDeclarator" and d.identifier is not None and self.open_settable(c, d):
                        stores.append(self.assign(d, self.member(d, self.node(d, "This"), d.identifier.value),
                                                  self.unknown(d, "set by code in another file")))
            elif m.kind == "PropertyDeclaration" and m.identifier is not None and self.prop_kind(m) == "field" and \
                    self.open_settable(c, m):
                stores.append(self.assign(m, self.member(m, self.node(m, "This"), m.identifier.value),
                                          self.unknown(m, "set by code in another file")))
        if not stores:
            return None
        scope = self.new_scope("function", c.scope if c.scope is not None else self.ctx.scope)
        fn = self.node(site, "Function", name="$elsewhere", params=[], body=stores, is_async=False,
                       generator=False, arrow=False, decorators=[self.open_mark(site)], scope=scope)
        return self.store_method(site, c, "$elsewhere", fn, False)

    def overridable(self, decl, c):
        """Is `decl` (of `c`) a member a type in another file may override: virtual, abstract or an override not
        sealed, of a class that is not sealed and that another file can name?"""
        if c is None or decl is None or self.private_type(c) or c.kind in ("StructDeclaration",
                                                                           "RecordStructDeclaration"):
            return False
        if "sealed" in self.modifiers(c.node) or "static" in self.modifiers(c.node):
            return False
        mods = self.modifiers(decl)
        return bool(mods & {"virtual", "abstract", "override"}) and "sealed" not in mods

    def trail_safe(self, e):
        """Text a TryParse proves a number's, with the default styles that take a trailing sign (`5-`): is it
        shown that no text that may begin with a dash is put right after it anywhere (where `--` would open a
        comment)? Every place the variable is read must be one that puts nothing after it, or what follows must
        be text the file shows that does not begin with a dash."""
        e = self.strip(e)
        bs = self.bindings_of(e) if e is not None and e.kind == "IdentifierName" else []
        if len(bs) != 1 or bs[0].kind not in ("local", "parameter") or bs[0].node is None:
            return False
        d = bs[0].node
        fn = self.function_of(e)
        for x in cs.walk(self.tree):
            if x.kind != "IdentifierName" or x is e or not any(b.node is d for b in self.bindings_of(x)):
                continue
            if self.function_of(x) != fn or not self.end_safe(x, 0):
                return False
        return True

    def end_safe(self, node, depth):
        """Is nothing that may begin with a dash put right after the text of expression `node`?"""
        while depth < 16:
            depth += 1
            p = self.parents.get(id(node))
            if p is None:
                return False
            k = p.kind
            if k in ("ParenthesizedExpression", "SuppressNullableWarningExpression"):
                node = p
                continue
            if k == "AddExpression":
                if self.strip(p.child("left")) is node or p.child("left") is node:
                    return self.starts_safe(p.child("right"))
                node = p
                continue
            if k == "Interpolation":
                ip = self.parents.get(id(p))
                kids = list(ip.children) if ip is not None else []
                i = kids.index(p) if p in kids else -1
                nxt = kids[i + 1] if 0 <= i < len(kids) - 1 else None
                if nxt is None:
                    node = ip
                    continue
                if nxt.kind == "InterpolatedStringText":
                    return not self.text_of(nxt).startswith("-")
                return self.starts_safe(nxt.child("expression") or (nxt.children[0] if nxt.children else None))
            if k in ("Argument",):
                call = self.parents.get(id(self.parents.get(id(p))))
                f = self.strip(call.child("expression")) if call is not None and \
                    call.kind == "InvocationExpression" else None
                nm = f.child("name") if f is not None and f.kind == "SimpleMemberAccessExpression" else f
                name = nm.identifier.value if nm is not None and nm.identifier is not None else ""
                return name in ("TryParse", "Parse", "AddWithValue", "IsNullOrEmpty", "IsNullOrWhiteSpace",
                                "Equals", "Contains", "BadRequest", "Ok", "NotFound")
            if k in ("SimpleMemberAccessExpression",) and self.strip(p.child("expression")) is node:
                nm = p.child("name")
                return nm is not None and nm.identifier is not None and nm.identifier.value in ("Length", "Count")
            if k in _CMP or k in ("LogicalNotExpression", "IsPatternExpression", "ExpressionStatement"):
                return True
            if k in _ASSIGN and self.strip(p.child("left")) is node:
                return True             # (written to, not read)
            if k == "Argument" or k == "ReturnStatement" or k == "EqualsValueClause" or k in _ASSIGN:
                return False            # handed on: what is put after it is not seen here
            return False
        return False

    def starts_safe(self, e):
        """Is expression `e` text the file shows that never begins with a dash (nor a number that may be
        negative)?"""
        t = self.typ(e)
        if self.text_kind(t) in ("num",):
            return False
        if self.text_kind(t) in ("unum", "lim"):
            return True
        alts, closed = self.sql_texts(e)
        return closed and all(not a.startswith("-") and not a.startswith(SQL_HOLE) for a in alts)

    def plain_try(self, args):
        """A TryParse with the default styles (no NumberStyles argument): text with nothing but a sign, digits
        and the like."""
        for a in args:
            t = self.typ(self.arg_expr(a)) or ""
            if t.endswith("NumberStyles") or t.endswith("DateTimeStyles"):
                return False
        return True

    def regex_text(self, e):
        """The IR value of a regular expression handed to `Regex`: its text as Python reads it the same way, or a
        value of no known text when it is not a constant or does not translate (then it proves nothing)."""
        e = self.strip(e)
        text = self.const_string(e)
        if text is not None:
            q = net_pattern(text)
            if q is not None:
                return self.const(e, q)
            why = "a pattern .NET reads differently from the reading's rules"
        else:
            why = "a pattern not written in the file as a constant"
        v = self.ex(e)
        return self.seq(e, [v, self.unknown(e, why)])

    def const_string(self, e):
        """The text of a string literal, or of a `const` the file declares with one."""
        e = self.strip(e)
        if e is None:
            return None
        if e.kind == "StringLiteralExpression":
            return decode_string(self.text_of(e))
        if e.kind in ("IdentifierName", "SimpleMemberAccessExpression"):
            nm = e if e.kind == "IdentifierName" else e.child("name")
            bs = self.bindings_of(nm) if nm is not None else []
            if len(bs) != 1 or bs[0].node is None or bs[0].node.kind != "VariableDeclarator":
                return None
            d = bs[0].node
            fd = self.parents.get(id(self.parents.get(id(d))))
            if fd is None or "const" not in self.modifiers(fd):
                return None
            init = d.child("initializer")
            v = (init.child("value") or (init.children[0] if init.children else None)) if init is not None else None
            if v is not None and self.strip(v) is not e:
                return self.const_string(v)
        return None

    def regex_ismatch(self, site, args):
        """`Regex.IsMatch(text, pattern[, options])` with options that leave the pattern as it reads."""
        if len(args) < 2 or any(self.arg_name(a) for a in args):
            return None
        vals = [self.ex(self.arg_expr(a)) if i != 1 else None for i, a in enumerate(args)]
        if len(args) >= 3 and (not self.safe_regex_options(self.arg_expr(args[2])) or len(args) > 3):
            vals[1] = self.ex(self.arg_expr(args[1]))
            return self.call(site, self.import_ref(site, REGEX + ".IsMatch"), vals)
        vals[1] = self.regex_text(self.arg_expr(args[1]))
        return self.call(site, self.builtin(site, ISMATCH), [vals[1], vals[0]] + vals[2:])

    def safe_regex_options(self, e, depth=0):
        """Are the RegexOptions `e` gives ones that leave a pattern as it reads (SAFE_REGEX_OPTIONS), by the
        members they resolve to, joined with `|` (a `const` of the file followed to what it holds)? Never by how
        they are spelt: a `const` named `None` may hold Multiline."""
        e = self.strip(e)
        if e is None or depth > 8:
            return False
        if e.kind == "BitwiseOrExpression":
            return self.safe_regex_options(e.child("left"), depth + 1) and \
                self.safe_regex_options(e.child("right"), depth + 1)
        if e.kind not in ("IdentifierName", "SimpleMemberAccessExpression"):
            return False
        nm = e if e.kind == "IdentifierName" else e.child("name")
        bs = self.bindings_of(nm) if nm is not None else []
        if len(bs) != 1:
            return False
        b = bs[0]
        sym = norm_symbol(b.symbol) or ""
        head, _dot, last = sym.rpartition(".")
        if b.kind == "library":
            return head == "System.Text.RegularExpressions.RegexOptions" and last in SAFE_REGEX_OPTIONS
        if b.kind in ("field", "local") and b.node is not None and b.node.kind == "VariableDeclarator":
            fd = self.parents.get(id(self.parents.get(id(b.node))))
            if fd is None or "const" not in self.modifiers(fd):
                return False
            init = b.node.child("initializer")
            v = (init.child("value") or (init.children[0] if init.children else None)) if init is not None else None
            return v is not None and self.safe_regex_options(v, depth + 1)
        return False

    def string_call(self, n, site, nm, last, robj, rnode, args, static):
        if static:
            if last == "Format":
                return self.string_format(site, args)
            if last == "Concat":
                vals = [self.textual(self.arg_expr(a), self.ex(self.arg_expr(a))) for a in args]
                if len(vals) == 1:
                    t = self.typ(self.arg_expr(args[0])) or ""
                    if t != "string":
                        return self.call(site, self.member(site, self.const(site, ""), "join"), vals)
                    return vals[0]
                if not vals:
                    return self.const(site, "")
                out = vals[0]
                for v in vals[1:]:
                    out = self.node(site, "BinOp", op="+", left=out, right=v)
                return out
            if last == "Join" and len(args) >= 2:
                return self.string_join(site, args)
            if last == "Equals" and len(args) in (2, 3):
                if len(args) == 3 and not self.ordinal(self.arg_expr(args[2])):
                    return None
                return self.node(site, "Compare", op="==", left=self.ex(self.arg_expr(args[0])),
                                 right=self.ex(self.arg_expr(args[1])))
            if last in ("Copy", "Intern") and len(args) == 1:
                return self.ex(self.arg_expr(args[0]))
            return None
        if robj is None:
            return None
        vals = [self.ex(self.arg_expr(a)) for a in args]
        if last in ("Trim", "TrimStart", "TrimEnd", "Normalize", "Substring", "Remove", "Clone", "Trim"):
            return self.seq(site, vals + [self.call(site, self.member(nm, robj, "strip"), [])]) if vals else \
                self.call(site, self.member(nm, robj, "strip"), [])
        if last in ("ToLower", "ToLowerInvariant", "ToUpper", "ToUpperInvariant"):
            m = "lower" if "Lower" in last else "upper"
            return self.seq(site, vals + [self.call(site, self.member(nm, robj, m), [])]) if vals else \
                self.call(site, self.member(nm, robj, m), [])
        if last == "Replace" and len(vals) == 2 and not any(self.arg_name(a) for a in args):
            ta = [self.typ(self.arg_expr(a)) for a in args]
            return self.call(site, self.member(nm, robj, "replace"),
                             [self.textual(self.arg_expr(args[0]), vals[0]),
                              self.textual(self.arg_expr(args[1]), vals[1])])
        if last == "Split":
            return self.seq(site, vals + [self.call(site, self.member(nm, robj, "split"), [])]) if vals else \
                self.call(site, self.member(nm, robj, "split"), [])
        if last in ("PadLeft", "PadRight"):
            if len(args) == 1 or (len(args) == 2 and self.strip(self.arg_expr(args[1])).kind ==
                                  "CharacterLiteralExpression"):
                return self.call(site, self.member(nm, robj, "zfill"), [vals[0]])
            return self.derived(site, [robj] + vals, "padding")
        if last == "ToString" and not args:
            return robj
        if last == "Equals" and len(args) in (1, 2):
            if len(args) == 2 and not self.ordinal(self.arg_expr(args[1])):
                return None
            return self.node(site, "Compare", op="==", left=robj, right=vals[0])
        if last == "Insert":
            return self.derived(site, [robj] + vals, "an insertion")
        return None

    def string_format(self, site, args):
        """`string.Format(format, args...)` with a format the file writes: its pieces and the values put in."""
        if not args or any(self.arg_name(a) for a in args):
            return None
        first = 0
        t0 = self.typ(self.arg_expr(args[0])) or ""
        if t0 != "string" and "FormatProvider" in t0 or t0.endswith("CultureInfo") or \
                (t0 and t0 != "string" and self.by_full.get(re.sub(r"<.*", "", t0)) is not None):
            first = 1
        if len(args) <= first:
            return None
        provider = None
        if first and t0 not in NET_FORMAT_PROVIDERS:
            # a provider of the file's (or one whose type is not .NET's own): its formatter writes each value, and
            # may write anything it holds
            provider = self.ex(self.arg_expr(args[0]))
        fe = self.strip(self.arg_expr(args[first]))
        rest = args[first + 1:]
        vals_nodes = [self.arg_expr(a) for a in rest]
        if len(rest) == 1 and (self.typ(vals_nodes[0]) or "").endswith("[]"):
            arr = self.strip(vals_nodes[0])
            if arr.kind in ("ArrayCreationExpression", "ImplicitArrayCreationExpression"):
                init = next((x for x in arr.children if x.kind in ("ArrayInitializerExpression",
                                                                   "InitializerExpression")), None)
                if init is not None:
                    vals_nodes = list(init.children)
                else:
                    return None
            else:
                return None
        if fe is None or fe.kind != "StringLiteralExpression":
            return None
        fmt = decode_string(self.text_of(fe))
        pieces = parse_composite(fmt, len(vals_nodes)) if fmt is not None else None
        if pieces is None:
            return None
        temps = []
        seq = []
        for e in vals_nodes:
            tb = self.temp(e)
            if provider is not None:
                raw = self.ex(e)
                got = self.call(e, self.member(e, self.clone(provider), "Format"),
                                [self.const(e, None, "null"), raw, self.clone(provider)])
                val = self.node(e, "Cond", test=self.unknown(e, "the formatter the provider hands out"), body=got,
                                orelse=self.seq(e, [self.clone(raw), self.unknown(e, "what a format provider writes")]))
            else:
                val = self.textual(e, self.ex(e), formatted=True,
                                   invariant=bool(first) and self.invariant_provider(self.arg_expr(args[0])))
            seq.append(self.assign_expr(e, self.name_node(e, tb), val))
            temps.append(tb)
        parts = []
        for p in pieces:
            if isinstance(p, str):
                parts.append(self.const(fe, p))
            else:
                parts.append(self.node(fe, "FormatValue", value=self.name_node(fe, temps[p[0]]), conversion=None,
                                       spec=None))
        return self.seq(site, seq + [self.node(site, "Concat", parts=parts or [self.const(site, "")])])

    def string_join(self, site, args):
        sep_node = self.arg_expr(args[0])
        sep = self.textual(sep_node, self.ex(sep_node))
        items = [self.arg_expr(a) for a in args[1:]]
        if len(items) == 1:
            e = items[0]
            t = self.typ(e) or ""
            elem = self.element_type(t)
            kind = self.text_kind(elem) if elem else None
            v = self.ex(e)
            if kind in ("num", "unum", "lim"):
                mark = NUM if kind == "num" or self.is_enum(elem) else (UNUM if kind == "unum" else LIM)
                return self.node(site, "Concat", parts=[
                    self.node(site, "FormatValue", value=self.call(site, self.builtin(site, mark), [v]),
                              conversion=None, spec=None),
                    self.node(site, "FormatValue", value=sep, conversion=None, spec=None)])
            if elem in ("string", "char") or t == "string[]":
                return self.call(site, self.member(site, sep, "join"), [v])
            if elem is not None and elem != "object":
                c = self.by_full.get(re.sub(r"<.*", "", elem))
                if c is not None:
                    return self.seq(site, [v, sep, self.unknown(site, "the text of objects of the file")])
            return self.call(site, self.member(site, sep, "join"), [v])
        vals = [self.textual(e, self.ex(e)) for e in items]
        return self.call(site, self.member(site, sep, "join"), [self.node(site, "List", elts=vals)])

    def element_type(self, t):
        if not t:
            return None
        if t.endswith("[]"):
            return norm_type(t[:-2])
        m = re.match(r"[\w.]+<(.+)>\Z", t)
        if m and "," not in m.group(1):
            return norm_type(m.group(1))
        return None

    def builder_call(self, site, nm, last, robj, rnode, args, used=True):
        """A StringBuilder is held as the list of the pieces appended to it, joined when it is read. `used`: the
        call's value is read (a chain), not dropped by a statement (the list is then not handed anywhere)."""
        vals = [self.arg_expr(a) for a in args]
        if robj.kind == "Sequence" and robj.exprs and robj.exprs[-1].kind in ("Name", "Member", "This"):
            # `sb.Append(a).Append(b)`: the first call, then this one on the same builder
            pre = list(robj.exprs[:-1])
            obj = robj.exprs[-1]
        elif robj.kind not in ("Name", "Member", "This"):
            tb = self.temp(site)
            first = self.assign_expr(site, self.name_node(site, tb), robj)
            obj = self.name_node(site, tb)
            pre = [first]
        else:
            obj = robj
            pre = []

        def again():
            return self.node(site, obj.kind, **dict(obj.f))

        def done(ops):
            return self.seq(site, pre + ops + ([again()] if used else []))
        if last in ("Append", "AppendLine"):
            ops = []
            if vals:
                v = self.ex(vals[0])
                if len(vals) == 1:
                    ops.append(self.call(site, self.member(nm, again(), "append"), [self.textual(vals[0], v)]))
                else:
                    ops.append(self.call(site, self.member(nm, again(), "append"), [self.derived(
                        site, [v] + [self.ex(x) for x in vals[1:]], "a piece of text")]))
            if last == "AppendLine":
                ops.append(self.call(site, self.member(nm, again(), "append"), [self.const(site, "\n")]))
            return done(ops)
        if last == "AppendFormat":
            fmt = self.string_format(site, args)
            v = fmt if fmt is not None else self.derived(site, [self.textual(x, self.ex(x)) for x in vals],
                                                         "a format")
            return done([self.call(site, self.member(nm, again(), "append"), [v])])
        if last == "AppendJoin" and len(args) >= 2:
            v = self.string_join(site, args)
            return done([self.call(site, self.member(nm, again(), "append"), [v])])
        if last == "Insert" and len(vals) == 2:
            return done([self.call(site, self.member(nm, again(), "insert"), [
                self.ex(vals[0]), self.textual(vals[1], self.ex(vals[1]))])])
        if last == "ToString":
            joined = self.call(site, self.member(site, self.const(site, ""), "join"), [again()])
            if vals:
                return self.seq(site, pre + [self.ex(x) for x in vals] + [
                    self.call(site, self.member(site, joined, "strip"), [])])
            return self.seq(site, pre + [joined])
        if last == "Clear":
            tgt = again()
            if tgt.kind in ("Name", "Member"):
                if not used and not pre:
                    return self.assign(site, tgt, self.node(site, "List", elts=[]))
                return done([self.assign_expr(site, tgt, self.node(site, "List", elts=[]))])
        if last in ("Replace", "Remove"):
            tgt = again()
            if tgt.kind in ("Name", "Member"):
                joined = self.call(site, self.member(site, self.const(site, ""), "join"), [again()])
                if last == "Replace" and len(vals) == 2:
                    new = self.call(site, self.member(site, joined, "replace"),
                                    [self.textual(vals[0], self.ex(vals[0])), self.textual(vals[1], self.ex(vals[1]))])
                else:
                    new = self.seq(site, [self.ex(x) for x in vals] + [self.call(site, self.member(site, joined,
                                                                                                    "strip"), [])])
                if not used and not pre:
                    return self.assign(site, tgt, self.node(site, "List", elts=[new]))
                return done([self.assign_expr(site, tgt, self.node(site, "List", elts=[new]))])
        return None

    def collection_call(self, site, nm, kind, last, robj, rnode, args):
        vals = [self.ex(self.arg_expr(a)) for a in args if self.arg_kind(a) != "out"]
        if any(self.arg_name(a) for a in args):
            return None
        if kind == "list":
            m = {"Add": "append", "AddRange": "extend", "Insert": "insert", "Remove": "remove", "Clear": "clear"}.get(last)
            if m is not None:
                return self.call(site, self.member(nm, robj, m), vals)
            if last == "Contains" and len(vals) == 1:
                return self.call(site, self.member(nm, robj, "Contains"), vals)
        elif kind == "set":
            m = {"Add": "add", "UnionWith": "update", "Remove": "discard", "Clear": "clear"}.get(last)
            if m is not None:
                return self.call(site, self.member(nm, robj, m), vals)
            if last == "Contains" and len(vals) == 1:
                return self.call(site, self.member(nm, robj, "Contains"), vals)
        elif kind == "dict":
            if last == "ContainsKey" and len(vals) == 1:
                return self.node(site, "Compare", op="in", left=vals[0], right=robj)
            if last in ("GetValueOrDefault",) and 1 <= len(vals) <= 2:
                return self.call(site, self.member(nm, robj, "get"), vals)
            if last == "TryGetValue" and len(args) == 2 and self.arg_kind(args[1]) == "out":
                key = vals[0]
                if key.kind not in ("Name", "Const"):
                    return None
                st = self.out_store(self.arg_expr(args[1]), self.call(site, self.member(nm, robj, "get"), [key]))
                k2 = self.node(site, key.kind, **dict(key.f))
                r2 = self.node(site, robj.kind, **dict(robj.f)) if robj.kind in ("Name", "Member", "This") else None
                if r2 is None:
                    return None
                test = self.node(site, "Compare", op="in", left=k2, right=r2)
                return self.seq(site, ([st] if st is not None else []) + [test])
            if last == "Add" and len(vals) == 2:
                return self.assign_expr(site, self.node(site, "Index", obj=robj, key=vals[0], optional=False), vals[1])
        return None

    def clone(self, v):
        """A copy of an IR expression (to be evaluated a second time at another place in the tree)."""
        f = {}
        for k2, x in v.f.items():
            if isinstance(x, ir.Node):
                f[k2] = self.clone(x)
            elif isinstance(x, list):
                f[k2] = [self.clone(y) if isinstance(y, ir.Node) else y for y in x]
            else:
                f[k2] = x
        return ir.Node(v.kind, v.line, v.col, v.end_line, v.end_col, **f)

    # sinks
    def key_of(self, e):
        """What names the object an expression reads, so that two places can be told to name the same one:
        a variable or field (by its declaration), a member of such (`proc.StartInfo`), or None."""
        e = self.strip(e)
        if e is None:
            return None
        if e.kind in ("IdentifierName", "GenericName"):
            bs = self.bindings_of(e)
            if bs and bs[0].node is not None and bs[0].kind in ("local", "parameter", "field", "property"):
                self.key_nodes[id(bs[0].node)] = (bs[0].node, bs[0].kind)
                return (id(bs[0].node), bs[0].name)
            return None
        if e.kind == "SimpleMemberAccessExpression":
            inner = e.child("expression")
            nm = e.child("name")
            bs = self.bindings_of(nm)
            if bs and bs[0].kind in ("field", "property") and bs[0].node is not None and \
                    self.strip(inner) is not None and self.strip(inner).kind == "ThisExpression":
                return (id(bs[0].node), bs[0].name)
            ik = self.key_of(inner)
            if ik is not None and nm.identifier is not None:
                return (ik, nm.identifier.value)
            return None
        return None

    def creation_target(self, n):
        """The variable a `new` expression is stored in, by key (see key_of)."""
        p = self.parents.get(id(n))
        while p is not None and p.kind in _WRAPPERS | {"CastExpression"}:
            p = self.parents.get(id(p))
        if p is None:
            return None
        if p.kind == "EqualsValueClause":
            d = self.parents.get(id(p))
            if d is not None and d.kind == "VariableDeclarator" and d.identifier is not None:
                self.key_nodes[id(d)] = (d, "local" if self.local_declarator(d) else "field")
                return (id(d), d.identifier.value)
            if d is not None and d.kind == "PropertyDeclaration" and d.identifier is not None:
                return (id(d), d.identifier.value)
        if p.kind == "SimpleAssignmentExpression" and p.child("right") is n:
            left = self.strip(p.child("left"))
            q = self.parents.get(id(p))
            if left is not None and left.kind == "IdentifierName" and q is not None and \
                    q.kind == "ObjectInitializerExpression" and left.identifier is not None:
                # `new Process { StartInfo = new ProcessStartInfo { ... } }`: a member of the outer object
                outer = self.parents.get(id(q))
                ok = self.creation_target(outer) if outer is not None and outer.kind in (
                    "ObjectCreationExpression", "ImplicitObjectCreationExpression") else None
                return (ok, left.identifier.value) if ok is not None else None
            return self.key_of(p.child("left"))
        return None

    def local_declarator(self, d):
        """Is the variable declarator `d` a local variable's (not a field's)?"""
        p = self.parents.get(id(d))
        if p is not None and p.kind == "VariableDeclaration":
            p = self.parents.get(id(p))
        return p is not None and p.kind not in ("FieldDeclaration", "EventFieldDeclaration")

    def local_key(self, key):
        """Is `key` (see key_of) a local variable of a function, or a member of one?"""
        while isinstance(key, tuple) and isinstance(key[0], tuple):
            key = key[0]
        if not isinstance(key, tuple) or not isinstance(key[0], int):
            return False
        got = self.key_nodes.get(key[0])
        if got is None:
            return False
        node, kind = got
        if kind == "local":
            return node.kind != "VariableDeclarator" or self.local_declarator(node)
        return False

    # -- what a ProcessStartInfo holds, where the file makes it and runs it in one function -----------------------
    def slots_for(self, key, site, create=False):
        """The variables of the reading that hold what the start information named by `key` runs: (program,
        arguments text, argument list). Made when the function makes the object; None for one made elsewhere or
        handed on where the reading does not follow it."""
        if key is None:
            return None
        got = self.slots.get(key)
        if got is not None:
            return None if self.slots_escaped(got) else got
        if not create or not self.local_key(key) or key in self.start_escapes:
            return None
        n = len(self.slot_keys)
        got = tuple(self.new_binding("$start%d.%s" % (n, w), "local", self.ctx.scope, self.place(site)[0])
                    for w in ("file", "args", "list"))
        self.slots[key] = got
        self.slot_keys[got] = set([key])
        for b in got:
            self.ctx.slot_inits.append(self.assign(site, self.name_node(site, b),
                                                   self.unknown(site, "a start information made elsewhere")))
        return got

    def slot_list_reset(self, site, bs):
        """A fresh argument list, as a statement before the one that makes the object (a list bound inside an
        expression is one the reading no longer knows element by element)."""
        self.ctx.hoist.append(self.assign(site, self.name_node(site, bs[2]), self.node(site, "List", elts=[])))

    def slots_escaped(self, bs):
        return any(k in self.start_escapes or k in self.psi_escapes for k in self.slot_keys.get(bs, ()))

    def slot_alias(self, dst, src):
        """`dst` now names the object `src` names (`StartInfo = psi`)."""
        bs = self.slots.get(src)
        if bs is None or dst is None:
            return False
        old = self.slots.get(dst)
        if old is not None and old is not bs:
            return False
        self.slots[dst] = bs
        self.slot_keys[bs].add(dst)
        return True

    def slot_init(self, site, bs, file_v, args_v, list_v=None):
        """Expressions that set what a start information holds when it is made."""
        self.slot_list_reset(site, bs)
        out = [self.assign_expr(site, self.name_node(site, bs[0]), file_v),
               self.assign_expr(site, self.name_node(site, bs[1]), args_v)]
        if list_v is not None:
            out.append(self.call(site, self.member(site, self.name_node(site, bs[2]), "extend"), [list_v]))
        return out

    def start_sink(self, site, bs):
        """Process.Start of a start information whose parts the reading holds."""
        if id(bs) in self.list_used or any(k in self.psi_adds for k in self.slot_keys.get(bs, ())):
            return self.argv_call(site, PROCESS + ".Start#argv",
                                  [self.name_node(site, bs[0]), self.spread(site, self.name_node(site, bs[2]))])
        text = self.node(site, "BinOp", op="+", left=self.node(site, "BinOp", op="+",
                                                               left=self.name_node(site, bs[0]),
                                                               right=self.const(site, " ")),
                         right=self.name_node(site, bs[1]))
        return self.call(site, self.import_ref(site, PROCESS + ".Start"), [text])

    def start_extras(self, site, key, bs):
        """More sinks where a start information whose parts the reading holds is started: the text the file
        writes to the process's standard input (a program that reads its commands from there runs it), and,
        where the shell starts it (UseShellExecute), a working directory that is not fixed: it is where a
        program named without a folder is looked for, so it chooses what runs."""
        out = []
        for _off, e in (self.stdin_writes.get(key, ()) if key is not None else ()):
            out.append(self.input_sink(self.extra_site(site), bs, key, self.stable_relowered(e, site)))
        if self.stdin_unseen:
            # (a process's standard input handed on, kept in a variable or used as a stream: what is written to it
            # is not read, and a program that reads its commands from there runs it)
            out.append(self.input_sink(self.extra_site(site), bs, key, self.unknown(
                site, "text written to a process's standard input where the reading does not follow")))
        props = self.psi_props.get(key, {})
        shell = [e for e in props.get("UseShellExecute", ()) if self.strip(e) is None or
                 self.strip(e).kind != "FalseLiteralExpression"]
        progs = self.psi_program.get(key, [])
        if shell and progs and all(self.strip(e) is not None and self.strip(e).kind == "StringLiteralExpression" and
                                   not _ROOTED.match(decode_string(self.text_of(self.strip(e))).strip().strip('"'))
                                   for e in progs):
            for e in props.get("WorkingDirectory", ()):
                if self.strip(e) is not None and self.strip(e).kind == "StringLiteralExpression":
                    continue
                out.append(self.call(self.extra_site(site), self.import_ref(site, PROCESS + ".Start"),
                                     [self.stable_relowered(e, site)]))
        return out

    _STDIN_HARMLESS = frozenset(("Close", "Flush", "FlushAsync", "Dispose", "DisposeAsync", "AutoFlush", "NewLine",
                                 "Encoding"))

    def stdin_unseen_use(self, n):
        """Is member access `n` a process's standard input (`p.StandardInput`) used other than by one of its
        Write methods called on it directly (or closed, flushed, set to flush)?"""
        nm = n.child("name")
        if nm is None or nm.identifier is None or nm.identifier.value != "StandardInput":
            return False
        bs = self.bindings_of(nm)
        if bs and not (bs[0].kind == "library" and norm_symbol(bs[0].symbol or "") == PROCESS + ".StandardInput"):
            return False                    # (a member of that name of some other type)
        up = self.parents.get(id(n))
        while up is not None and up.kind in ("ParenthesizedExpression", "SuppressNullableWarningExpression"):
            up = self.parents.get(id(up))
        if up is not None and up.kind == "SimpleMemberAccessExpression" and up.child("expression") is not None and \
                self.strip(up.child("expression")) is n:
            m = up.child("name")
            mv = m.identifier.value if m is not None and m.identifier is not None else ""
            if mv in self._STDIN_HARMLESS:
                return False
            call = self.parents.get(id(up))
            if mv in STDIN_WRITES and call is not None and call.kind == "InvocationExpression":
                return False
        return True

    def input_sink(self, site, bs, key, v):
        """A sink that runs the start information's program with its arguments, handing it `v` on its standard
        input."""
        if bs is not None and (id(bs) in self.list_used or any(k in self.psi_adds for k in self.slot_keys.get(bs, ()))):
            items = [self.name_node(site, bs[0]), self.spread(site, self.name_node(site, bs[2]))]
        elif bs is not None:
            items = [self.name_node(site, bs[0]), self.name_node(site, bs[1])]
        else:
            items = [self.program_of(site, key) if key is not None else self.unknown(site, "the program run"),
                     self.unknown(site, "the arguments of a process the reading does not follow")]
        return self.call(site, self.import_ref(site, PROCESS + ".Start#argv"),
                         [self.node(site, "List", elts=items), self.arg(v, v, name="input")])

    def stable_relowered(self, e, site):
        """`e` lowered again at `site`, where every name it reads is a parameter or a local variable given its
        value once, before `site`, and never written again (it holds there what it holds where `e` stands);
        else a value not known."""
        writes = self.writes_index()
        at = site.start if hasattr(site, "start") else None
        for x in cs.walk(e):
            if x.kind != "IdentifierName":
                continue
            bs = self.bindings_of(x)
            if not bs:
                continue
            b = bs[0]
            if b.kind in ("library", "type", "namespace", "alias", "method", "function"):
                continue
            if b.kind == "local" and b.node is not None and b.node.kind == "VariableDeclarator" and \
                    self.assigned_once(b.node) and (at is None or b.node.end <= at):
                continue
            if b.kind == "parameter" and b.node is not None and not writes.get(id(b.node)) and \
                    self.function_of(b.node) == self.function_of(e):
                continue
            if b.kind == "field" and b.node is not None and self.const_field(b.node):
                continue
            return self.unknown(e, "a value read where it may have changed")
        return self.relowered(e)

    def const_field(self, d):
        """Is the field declared by `d` a constant?"""
        for p in self.ancestors(d):
            if p.kind == "FieldDeclaration":
                return any(m.kind == "ConstKeyword" or getattr(m, "value", None) == "const"
                           for m in p.children if m.kind in ("ConstKeyword", "Modifier", "Token"))
        return False

    def process_psi(self, pexpr):
        """The key of the start information the process `pexpr` was started with, when a local variable given
        its value once holds the process: `Process.Start(psi)` or `new Process { StartInfo = psi }`; else
        None."""
        e = self.strip(pexpr)
        bs = self.bindings_of(e) if e is not None and e.kind == "IdentifierName" else []
        if len(bs) != 1 or bs[0].kind != "local" or bs[0].node is None or bs[0].node.kind != "VariableDeclarator" or \
                not self.assigned_once(bs[0].node):
            return None
        ev = next((x for x in bs[0].node.children if x.kind == "EqualsValueClause"), None)
        init = self.strip(ev.children[0]) if ev is not None and ev.children else None
        while init is not None and init.kind in ("SuppressNullableWarningExpression", "ParenthesizedExpression"):
            init = self.strip(init.children[0]) if init.children else None
        if init is None:
            return None
        if init.kind == "InvocationExpression":
            f = self.strip(init.child("expression"))
            nm = f.child("name") if f is not None and f.kind == "SimpleMemberAccessExpression" else None
            fb = self.bindings_of(nm) if nm is not None else []
            al = init.child("arguments")
            a = [x for x in (al.children if al is not None else ()) if x.kind == "Argument"]
            if fb and fb[0].kind == "library" and norm_symbol(fb[0].symbol) == PROCESS + ".Start" and len(a) == 1 and \
                    self.typ(self.arg_expr(a[0])) == PSI:
                return self.key_of(self.arg_expr(a[0]))
            return None
        if init.kind in ("ObjectCreationExpression", "ImplicitObjectCreationExpression") and self.typ(init) == PROCESS:
            oi = next((x for x in init.children if x.kind == "ObjectInitializerExpression"), None)
            for x in (oi.children if oi is not None else ()):
                if x.kind == "SimpleAssignmentExpression":
                    l2 = self.strip(x.child("left"))
                    if l2 is not None and l2.kind == "IdentifierName" and l2.identifier is not None and \
                            l2.identifier.value == "StartInfo":
                        return self.key_of(x.child("right"))
        return None

    def stdin_write(self, site, rnode, robj, args):
        """`p.StandardInput.WriteLine(text)`: the program the process runs reads `text` (a sink when it reads its
        commands from there). The program and its arguments as they stand, when the reading holds them."""
        if len(args) != 1 or self.arg_name(args[0]):
            return None
        r = self.strip(rnode)
        if r is None or r.kind != "SimpleMemberAccessExpression":
            return None
        nm = r.child("name")
        bs = self.bindings_of(nm)
        if not bs or bs[0].kind != "library" or norm_symbol(bs[0].symbol) != PROCESS + ".StandardInput":
            return None
        e = self.arg_expr(args[0])
        if self.typ(e) not in ("string", None):
            return None
        key = self.process_psi(r.child("expression"))
        slots = self.slots_for(key, e) if key is not None else None
        v = self.textual(e, self.ex(e))
        tb = self.temp(e)
        return self.seq(site, [robj, self.assign_expr(e, self.name_node(e, tb), v),
                               self.input_sink(site, slots, key, self.name_node(site, tb))])

    def born_with(self, store, n):
        """Is `store` (`StartInfo = psi`, `n` the name of the start information) in the initializer of the
        process a local variable is declared with, and is neither variable assigned anywhere else? Only then
        is the process's start information that one object for as long as either name holds it. (Any other
        `StartInfo = psi`, written later, in a branch or to a process that is not a local, hands the start
        information on.)"""
        q = self.parents.get(id(store))
        cr = self.parents.get(id(q)) if q is not None and q.kind == "ObjectInitializerExpression" else None
        if cr is None or cr.kind not in ("ObjectCreationExpression", "ImplicitObjectCreationExpression") or \
                self.typ(cr) != PROCESS:
            return False
        e = self.parents.get(id(cr))
        d = self.parents.get(id(e)) if e is not None and e.kind == "EqualsValueClause" else None
        if d is None or d.kind != "VariableDeclarator" or not self.local_declarator(d):
            return False
        bs = self.bindings_of(n)
        pd = bs[0].node if bs else None
        if pd is None or pd.kind != "VariableDeclarator" or not self.local_declarator(pd):
            return False
        return self.assigned_once(d) and self.assigned_once(pd)

    def assigned_once(self, d):
        """Is the local variable declared by `d` given a value only where it is declared?"""
        memo = self.once_memo.get(id(d))
        if memo is not None:
            return memo
        ok = True
        for x in cs.walk(self.tree):
            tgt = None
            if x.kind in _ASSIGN:
                tgt = x.child("left")
            elif x.kind in _INC:
                tgt = x.child("operand") or (x.children[0] if x.children else None)
            elif x.kind == "Argument" and self.arg_kind(x) in ("out", "ref"):
                tgt = self.arg_expr(x)
            tgt = self.strip(tgt) if tgt is not None else None
            if tgt is not None and tgt.kind == "IdentifierName":
                tb = self.bindings_of(tgt)
                if tb and tb[0].node is d:
                    ok = False
                    break
        self.once_memo[id(d)] = ok
        return ok

    def scan_start_infos(self):
        """The start informations (and processes) a function hands on where the reading does not follow them:
        what is run then is not known from their parts."""
        for n in cs.walk(self.tree):
            if n.kind == "SimpleMemberAccessExpression":
                nm = n.child("name")
                if nm is None or nm.identifier is None or nm.identifier.value != "ArgumentList":
                    continue
                k = self.key_of(n.child("expression"))
                p = self.parents.get(id(n))
                pp = self.parents.get(id(p)) if p is not None else None
                if p is not None and p.kind == "SimpleMemberAccessExpression" and p.child("expression") is n and \
                        p.child("name") is not None and p.child("name").identifier is not None and \
                        p.child("name").identifier.value == "Add" and pp is not None and \
                        pp.kind == "InvocationExpression":
                    continue
                if k is not None:
                    self.psi_escapes.add(k)
                continue
            if n.kind != "IdentifierName":
                continue
            bs = self.bindings_of(n)
            if not bs or bs[0].kind not in ("local", "parameter"):
                continue
            t = self.typ(n)
            if t not in (PSI, PROCESS):
                continue
            k = self.key_of(n)
            if k is None:
                continue
            esc = k if t == PSI else (k, "StartInfo")
            node = n
            p = self.parents.get(id(node))
            while p is not None and p.kind in ("ParenthesizedExpression", "SuppressNullableWarningExpression"):
                node = p
                p = self.parents.get(id(node))
            if p is None:
                self.start_escapes.add(esc)
                continue
            if p.kind == "SimpleMemberAccessExpression" and p.child("expression") is node:
                m = p.child("name")
                m = m.identifier.value if m is not None and m.identifier is not None else ""
                if t == PROCESS and m == "StartInfo":
                    q = self.parents.get(id(p))
                    if q is not None and q.kind == "SimpleMemberAccessExpression" and q.child("expression") is p:
                        continue
                    if q is not None and q.kind == "SimpleAssignmentExpression" and q.child("left") is p:
                        continue
                    self.start_escapes.add(esc)
                continue
            if p.kind == "Argument":
                inv = self.parents.get(id(self.parents.get(id(p)))) if self.parents.get(id(p)) is not None else None
                f = self.strip(inv.child("expression")) if inv is not None and inv.kind == "InvocationExpression" \
                    else None
                fn = f.child("name") if f is not None and f.kind == "SimpleMemberAccessExpression" else None
                fb = self.bindings_of(fn) if fn is not None else []
                if fb and fb[0].kind == "library" and norm_symbol(fb[0].symbol) == PROCESS + ".Start":
                    continue
                self.start_escapes.add(esc)
                continue
            if p.kind == "SimpleAssignmentExpression":
                if p.child("left") is node:
                    r = self.strip(p.child("right"))
                    if r is not None and r.kind in ("ObjectCreationExpression", "ImplicitObjectCreationExpression"):
                        continue
                elif p.child("right") is node and t == PSI:
                    left = self.strip(p.child("left"))
                    if left is not None and left.kind == "IdentifierName" and left.identifier is not None and \
                            left.identifier.value == "StartInfo" and self.born_with(p, n):
                        continue
                self.start_escapes.add(esc)
                continue
            if p.kind in ("UsingStatement", "ExpressionStatement"):
                continue
            self.start_escapes.add(esc)

    def scan_sinks(self):
        """Before lowering: the commands that are given parameters, and what each ProcessStartInfo is told
        (its program, the arguments added to its list, in order)."""
        self.param_keys = set()
        self.proc_keys = set()      # commands told CommandType.StoredProcedure: their text names a procedure
        self.param_values = {}      # key -> {parameter name (lower case, no @) -> [(offset, value expression)]}
        self.param_stores = {}      # id of the call that gives one -> (key, name, value expression)
        self.psi_program = {}       # key -> [program expressions]
        self.psi_adds = {}          # key -> [(offset, argument expression, in a loop)]
        self.psi_escapes = set()
        self.psi_props = {}         # key -> {"UseShellExecute" / "WorkingDirectory" -> [value expressions]}
        self.stdin_writes = {}      # key of the start information -> [(offset, text expression)]
        self.stdin_unseen = False   # is a process's standard input used other than written to directly?
        for n in cs.walk(self.tree):
            if n.kind == "SimpleMemberAccessExpression" and not self.stdin_unseen and self.stdin_unseen_use(n):
                self.stdin_unseen = True
            if n.kind == "InvocationExpression":
                f = self.strip(n.child("expression"))
                if f is None or f.kind != "SimpleMemberAccessExpression":
                    continue
                nm = f.child("name")
                inner = self.strip(f.child("expression"))
                name = nm.identifier.value if nm.identifier is not None else ""
                if inner is not None and inner.kind == "SimpleMemberAccessExpression":
                    iname = inner.child("name")
                    iv = iname.identifier.value if iname.identifier is not None else ""
                    if iv == "StandardInput" and name in STDIN_WRITES:
                        al = n.child("arguments")
                        a = [x for x in (al.children if al is not None else ()) if x.kind == "Argument"]
                        if a:
                            k = self.process_psi(inner.child("expression"))
                            self.stdin_writes.setdefault(k, []).append((n.start, self.arg_expr(a[0])))
                    if iv == "Parameters" and name.startswith("Add"):
                        k = self.key_of(inner.child("expression"))
                        if k is not None:
                            self.param_keys.add(k)
                            self.note_param_value(k, n, name)
                    if iv == "ArgumentList":
                        k = self.key_of(inner.child("expression"))
                        if k is not None:
                            al = n.child("arguments")
                            a = [x for x in (al.children if al is not None else ()) if x.kind == "Argument"]
                            if name == "Add" and len(a) == 1:
                                self.psi_adds.setdefault(k, []).append((n.start, self.arg_expr(a[0]),
                                                                        self.in_loop(n)))
                            else:
                                self.psi_escapes.add(k)
            elif n.kind in ("SimpleAssignmentExpression",):
                left = self.strip(n.child("left"))
                if left is not None and left.kind == "SimpleMemberAccessExpression" and self.stored_procedure(n):
                    k = self.key_of(left.child("expression"))
                    if k is not None:
                        self.proc_keys.add(k)
                if left is not None and left.kind == "SimpleMemberAccessExpression":
                    nm = left.child("name")
                    if nm.identifier is not None and nm.identifier.value == "FileName":
                        k = self.key_of(left.child("expression"))
                        if k is not None:
                            self.psi_program.setdefault(k, []).append(n.child("right"))
                    if nm.identifier is not None and nm.identifier.value in ("UseShellExecute", "WorkingDirectory"):
                        k = self.key_of(left.child("expression"))
                        if k is not None:
                            self.psi_props.setdefault(k, {}).setdefault(nm.identifier.value, []).append(
                                n.child("right"))
            elif n.kind in ("ObjectCreationExpression", "ImplicitObjectCreationExpression"):
                q = self.typ(n)
                k = self.creation_target(n)
                init = next((x for x in n.children if x.kind == "ObjectInitializerExpression"), None)
                if q == PSI and k is not None:
                    al = n.child("arguments")
                    a = [x for x in (al.children if al is not None else ()) if x.kind == "Argument"]
                    if a:
                        self.psi_program.setdefault(k, []).append(self.arg_expr(a[0]))
                    for x in (init.children if init is not None else ()):
                        if x.kind == "SimpleAssignmentExpression":
                            l2 = self.strip(x.child("left"))
                            nm2 = l2.identifier.value if l2 is not None and l2.identifier is not None else ""
                            if nm2 == "FileName":
                                self.psi_program.setdefault(k, []).append(x.child("right"))
                            elif nm2 in ("UseShellExecute", "WorkingDirectory"):
                                self.psi_props.setdefault(k, {}).setdefault(nm2, []).append(x.child("right"))
                            elif nm2 == "ArgumentList":
                                r = x.child("right")
                                for i, el in enumerate(r.children if r is not None else ()):
                                    self.psi_adds.setdefault(k, []).append((el.start, el, False))
                if k is not None and init is not None and (self.derives(q, (DBCOMMAND,)) or
                                                           self.is_command_type(q, None)):
                    for x in init.children:
                        if x.kind == "SimpleAssignmentExpression":
                            l2 = self.strip(x.child("left"))
                            if l2 is not None and l2.identifier is not None and l2.identifier.value == "Parameters":
                                self.param_keys.add(k)
                            if self.stored_procedure(x):
                                self.proc_keys.add(k)
        self.scan_start_infos()
        self.scan_env()

    def scan_env(self):
        """The environment a child process is given: what is written to a start information's `Environment` (by
        its key; a start information the function was handed counts for every start), and what
        `Environment.SetEnvironmentVariable` writes into this process's own (every child inherits it). Each as
        (key or None, offset, name expression or None, value expression or None, the function it is in)."""
        self.env_writes = []
        for n in cs.walk(self.tree):
            if n.kind == "SimpleMemberAccessExpression":
                nm = n.child("name")
                w = nm.identifier.value if nm is not None and nm.identifier is not None else ""
                if w not in ("Environment", "EnvironmentVariables"):
                    continue
                inner = n.child("expression")
                bs = self.bindings_of(nm)
                sym = norm_symbol(bs[0].symbol) if bs and bs[0].kind == "library" else None
                if sym not in (PSI + ".Environment", PSI + ".EnvironmentVariables") and self.typ(inner) != PSI:
                    continue
                k = self.key_of(inner)
                if k is not None and not self.local_key(k):
                    k = None
                p = self.parents.get(id(n))
                q = self.parents.get(id(p)) if p is not None else None
                name = value = None
                if p is not None and p.kind == "ElementAccessExpression" and self.strip(p.child("expression")) is n:
                    if q is None or q.kind not in _ASSIGN or self.strip(q.child("left")) is not p:
                        continue                    # read
                    al = p.child("arguments")
                    a = [x for x in (al.children if al is not None else ()) if x.kind == "Argument"]
                    name = self.arg_expr(a[0]) if len(a) == 1 else None
                    value = q.child("right")
                elif p is not None and p.kind == "SimpleMemberAccessExpression" and p.child("expression") is n:
                    m = p.child("name")
                    m = m.identifier.value if m is not None and m.identifier is not None else ""
                    if m in ENV_READS:
                        continue
                    if m in ENV_WRITES and q is not None and q.kind == "InvocationExpression":
                        al = q.child("arguments")
                        a = [x for x in (al.children if al is not None else ()) if x.kind == "Argument"]
                        if len(a) == 2:
                            name, value = self.arg_expr(a[0]), self.arg_expr(a[1])
                self.env_writes.append((k, n.start, name, value, self.function_of(n)))
            elif n.kind == "SimpleAssignmentExpression" and self.env_initializer(n):
                # `new ProcessStartInfo { Environment = { ["K"] = v } }`, `... = { { "K", v } }`
                cr = self.parents.get(id(self.parents.get(id(n))))
                k = self.creation_target(cr)
                if k is not None and not self.local_key(k):
                    k = None
                r = n.child("right")
                for x in (r.children if r is not None else ()):
                    name = value = None
                    if x.kind in _ASSIGN:
                        left = self.strip(x.child("left"))
                        al = left.child("arguments") if left is not None else None
                        a = [y for y in (al.children if al is not None else ()) if y.kind == "Argument"]
                        if len(a) == 1:
                            name, value = self.arg_expr(a[0]), x.child("right")
                    elif x.kind == "ComplexElementInitializerExpression":
                        el = [y for y in x.children]
                        if len(el) == 2:
                            name, value = el
                    self.env_writes.append((k, x.start, name, value, self.function_of(x)))
            elif n.kind == "InvocationExpression":
                f = self.strip(n.child("expression"))
                nm = f.child("name") if f is not None and f.kind == "SimpleMemberAccessExpression" else (
                    f if f is not None and f.kind == "IdentifierName" else None)
                if nm is None or nm.identifier is None or nm.identifier.value != "SetEnvironmentVariable":
                    continue
                bs = self.bindings_of(nm)
                if bs and not (bs[0].kind == "library" and norm_symbol(bs[0].symbol) ==
                               "System.Environment.SetEnvironmentVariable"):
                    continue
                if not bs and f.kind == "IdentifierName" and not any(
                        u in ("System.Environment",) for u in self.static_usings()):
                    continue
                al = n.child("arguments")
                a = [x for x in (al.children if al is not None else ()) if x.kind == "Argument"]
                if len(a) >= 2:
                    self.env_writes.append((None, n.start, self.arg_expr(a[0]), self.arg_expr(a[1]),
                                            self.function_of(n)))

    def env_initializer(self, n):
        """Is assignment `n` the `Environment = { ... }` (or EnvironmentVariables) of a start information's
        object initializer?"""
        left = self.strip(n.child("left"))
        if left is None or left.kind != "IdentifierName" or left.identifier is None or \
                left.identifier.value not in ("Environment", "EnvironmentVariables"):
            return False
        p = self.parents.get(id(n))
        cr = self.parents.get(id(p)) if p is not None and p.kind == "ObjectInitializerExpression" else None
        return cr is not None and cr.kind in ("ObjectCreationExpression", "ImplicitObjectCreationExpression") and \
            self.typ(cr) == PSI

    def static_usings(self):
        """The types the file's `using static` directives name, as written (dotted)."""
        got = getattr(self, "_static_usings", None)
        if got is None:
            got = []
            for x in cs.walk(self.tree):
                if x.kind == "UsingDirective" and "static" in self.text_of(x).split():
                    t = self.text_of(x).replace("global using", "using").split("static", 1)[1]
                    got.append(re.sub(r"[\s;]", "", t).replace("global::", ""))
            self._static_usings = got
        return got

    def function_of(self, n):
        for p in self.ancestors(n):
            if p.kind in ("MethodDeclaration", "LocalFunctionStatement", "ConstructorDeclaration",
                          "AccessorDeclaration", "OperatorDeclaration", "ConversionOperatorDeclaration",
                          "PropertyDeclaration", "IndexerDeclaration") or p.kind in _LAMBDAS or \
                    p.kind in _TYPE_DECLS or p.kind == "GlobalStatement":
                return id(p)
        return None

    def env_sinks(self, site, n, key):
        """Before a call that starts a process (at the place `site`, of the start information named by `key`):
        what the environment it is given runs (see scan_env). A variable a program may run (ENV_CODE_VARS, or
        one whose name is not written out) given text the file does not write out is judged as a command line;
        any other variable so given makes the start not known. A value written in another function, or after
        this call, is not known here."""
        out = []
        here = self.function_of(n)
        for k, off, name, value, fn in getattr(self, "env_writes", ()):
            if k is not None and k != key:
                continue
            vs = self.strip(value) if value is not None else None
            if vs is not None and vs.kind == "NullLiteralExpression":
                continue                            # (removes the variable)
            ntext = self.const_text(name) if name is not None else None
            if ntext is not None and value is not None and self.const_text(value) is not None:
                continue                            # written out
            up = (ntext or "").upper()
            runs = ntext is None or up in ENV_CODE_VARS or up.startswith(ENV_CODE_PREFIXES)
            if not runs:
                out.append(self.call(self.extra_site(site), self.import_ref(site, PROCESS + ".Start"),
                                     [self.unknown(site, "the environment the program is given")]))
                continue
            same = fn == here and off < n.start and all(
                self.same_value(x, off, n) for x in (name, value) if x is not None)
            pieces = []
            for e in (name if ntext is None else None, value):
                if e is None:
                    if e is value:
                        pieces.append(self.unknown(site, "the environment the program is given"))
                    continue
                pieces.append(self.relowered(e) if same else self.unknown(site, "the environment the program "
                                                                                 "is given"))
            v = pieces[0] if len(pieces) == 1 else self.derived(site, pieces, "an environment variable")
            out.append(self.call(self.extra_site(site), self.import_ref(site, PROCESS + ".Start"), [v]))
        return out

    def stored_procedure(self, n):
        """Is assignment `n` `X.CommandType = CommandType.StoredProcedure` (or that in an initializer)?"""
        left = self.strip(n.child("left"))
        nm = left if left is not None and left.kind == "IdentifierName" else (
            left.child("name") if left is not None and left.kind == "SimpleMemberAccessExpression" else None)
        if nm is None or nm.identifier is None or nm.identifier.value != "CommandType":
            return False
        return self.is_stored_procedure(n.child("right"))

    def is_stored_procedure(self, e):
        r = self.strip(e)
        if r is None:
            return False
        if r.kind == "SimpleMemberAccessExpression":
            rn = r.child("name")
            return rn is not None and rn.identifier is not None and rn.identifier.value == "StoredProcedure"
        if r.kind == "NumericLiteralExpression" or r.kind == "CastExpression":
            return "4" in self.text_of(r)
        return False

    def note_param_value(self, k, n, name):
        """`cmd.Parameters.AddWithValue("@p", v)`, `.Add(new SqlParameter("@p", v))`, `.Add("@p", type).Value = v`:
        the value a command's parameter is given, by its name."""
        al = n.child("arguments")
        a = [x for x in (al.children if al is not None else ()) if x.kind == "Argument"]
        pname = value = None
        if name == "AddWithValue" and len(a) == 2:
            pname, value = self.const_string(self.arg_expr(a[0])), self.arg_expr(a[1])
        elif name == "Add" and len(a) == 1:
            e = self.strip(self.arg_expr(a[0]))
            if e is not None and e.kind == "ObjectCreationExpression":
                al2 = e.child("arguments")
                a2 = [x for x in (al2.children if al2 is not None else ()) if x.kind == "Argument"]
                if len(a2) == 2 and not (self.typ(self.arg_expr(a2[1])) or "").endswith(("SqlDbType", "DbType")):
                    pname, value = self.const_string(self.arg_expr(a2[0])), self.arg_expr(a2[1])
        elif name == "Add" and a:
            p = self.parents.get(id(n))
            q = self.parents.get(id(p)) if p is not None else None
            if p is not None and p.kind == "SimpleMemberAccessExpression" and q is not None and \
                    q.kind == "SimpleAssignmentExpression" and self.strip(q.child("left")) is p:
                nm = p.child("name")
                if nm is not None and nm.identifier is not None and nm.identifier.value == "Value":
                    pname, value = self.const_string(self.arg_expr(a[0])), q.child("right")
        if pname is not None and value is not None:
            pname = pname.lower().lstrip("@:$")
            self.param_values.setdefault(k, {}).setdefault(pname, []).append((n.start, value))
            self.param_stores[id(n)] = (k, pname, value)

    def const_text(self, e):
        """The text of a string literal, a `const`, or a local variable given only a literal where declared."""
        got = self.const_string(e)
        if got is not None:
            return got
        e = self.strip(e)
        if e is not None and e.kind == "IdentifierName":
            bs = self.bindings_of(e)
            if len(bs) == 1 and bs[0].kind == "local" and bs[0].node is not None and \
                    bs[0].node.kind == "VariableDeclarator" and self.assigned_once(bs[0].node):
                init = bs[0].node.child("initializer")
                v = (init.child("value") or (init.children[0] if init.children else None)) if init is not None else None
                if v is not None:
                    return self.const_string(v)
        return None

    # ---- the SQL text a command runs, as far as the file shows it (to find what it runs as SQL) ----
    def writes_index(self):
        """id of a declaration (local, field, property) -> [(offset, operator or None, value expression)] of every
        assignment to it in the file; `"?"` for a write whose value is not read (`out`, `ref`, `++`)."""
        got = self.writes_memo
        if got is not None:
            return got
        got = self.writes_memo = {}
        for x in cs.walk(self.tree):
            tgt = None
            op = val = None
            if x.kind in _ASSIGN:
                tgt, op, val = x.child("left"), _ASSIGN[x.kind], x.child("right")
                if op is None:
                    op = "="
            elif x.kind in _INC:
                tgt, op = x.child("operand") or (x.children[0] if x.children else None), "?"
            elif x.kind == "Argument" and self.arg_kind(x) in ("out", "ref"):
                tgt, op = self.arg_expr(x), "?"
            tgt = self.strip(tgt) if tgt is not None else None
            if tgt is None:
                continue
            nm = tgt if tgt.kind == "IdentifierName" else (
                tgt.child("name") if tgt.kind in ("SimpleMemberAccessExpression", "MemberBindingExpression") else None)
            if nm is None:
                continue
            for b in self.bindings_of(nm):
                if b.node is not None:
                    got.setdefault(id(b.node), []).append((x.start, op, val))
        return got

    def callers_index(self):
        """id of a method declaration of the file -> [argument lists of the calls the parser bound to it]."""
        got = self.callers_memo
        if got is not None:
            return got
        got = self.callers_memo = {}
        for x in cs.walk(self.tree):
            if x.kind != "InvocationExpression":
                continue
            f = self.strip(x.child("expression"))
            nm = f if f is not None and f.kind in ("IdentifierName", "GenericName") else (
                f.child("name") if f is not None and f.kind in ("SimpleMemberAccessExpression",
                                                                "MemberBindingExpression") else None)
            if nm is None:
                continue
            for b in self.bindings_of(nm):
                if b.kind in ("method", "local_function") and b.node is not None:
                    d = b.node
                    while d is not None and d.kind not in ("MethodDeclaration", "LocalFunctionStatement"):
                        d = self.parents.get(id(d))
                    if d is not None:
                        al = x.child("arguments")
                        got.setdefault(id(d), []).append(
                            [a for a in (al.children if al is not None else ()) if a.kind == "Argument"])
        return got

    def returns_of(self, d):
        """The expressions a method, local function or getter `d` hands back (not those of a lambda in it)."""
        out = []
        body = d.child("body")
        if body is None:
            return None
        if body.kind == "ArrowExpressionClause":
            return [body.children[0]] if body.children else None
        todo = [body]
        while todo:
            x = todo.pop()
            if x.kind == "ReturnStatement":
                if x.children:
                    out.append(x.children[0])
                continue
            if x.kind in _LAMBDAS or x.kind == "LocalFunctionStatement":
                continue
            todo.extend(x.children)
        return out

    def sql_texts(self, e, depth=0, stack=frozenset()):
        """The texts expression `e` may give, as far as the file shows them, to find what a statement runs:
        (alternatives, closed). In each, "0" stands for a number and SQL_HOLE for a piece whose text is not read.
        `closed`: no piece is a text the reading could not read that may still be fixed (a parameter of a method
        others may call, or request data, is no such piece: what it holds is judged as its own)."""
        e = self.strip(e)
        if e is None or depth > 8 or id(e) in stack:
            return [SQL_HOLE], False
        stack = stack | {id(e)}
        got = self.const_string(e)
        if got is not None:
            return [got], True
        k = e.kind
        t = self.typ(e)
        if self.text_kind(t) in ("num", "unum", "lim") or t in ("bool", "System.Boolean"):
            return ["0"], True
        if k == "StringLiteralExpression":
            return [decode_string(self.text_of(e))], True
        if k in ("NullLiteralExpression", "DefaultLiteralExpression"):
            return [""], True
        if k == "CharacterLiteralExpression":
            tx = self.text_of(e)
            return ([tx[1]], True) if len(tx) == 3 else ([SQL_HOLE], False)
        if k == "InterpolatedStringExpression":
            start = self.src[e.start:e.start + 8]
            m = re.match(r'(\$+)(@?)("+)|@(\$+)("+)', start)
            verbatim = m is not None and (bool(m.group(2)) or bool(m.group(4)))
            raw = m is not None and len(m.group(3) or m.group(5) or "") >= 3
            alts, closed = [""], True
            for ch in e.children:
                if ch.kind == "InterpolatedStringText":
                    tx = self.text_of(ch)
                    if not raw:
                        tx = _interp_text(tx, "verbatim" if verbatim else "regular", 1)
                    alts = _sql_product(alts, [tx])
                elif ch.kind == "Interpolation":
                    a, c = self.sql_texts(ch.child("expression") or ch.children[0], depth + 1, stack)
                    alts = _sql_product(alts, a)
                    closed = closed and c
            return alts, closed
        if k == "AddExpression":
            a, c1 = self.sql_texts(e.child("left"), depth + 1, stack)
            b, c2 = self.sql_texts(e.child("right"), depth + 1, stack)
            return _sql_product(a, b), c1 and c2
        if k in ("ConditionalExpression", "CoalesceExpression"):
            parts = [e.child("when_true"), e.child("when_false")] if k == "ConditionalExpression" else \
                [e.child("left"), e.child("right")]
            alts, closed = [], True
            for x in parts:
                a, c = self.sql_texts(x, depth + 1, stack)
                alts = _sql_union(alts, a)
                closed = closed and c
            return alts, closed
        if k in ("CastExpression", "SuppressNullableWarningExpression"):
            return self.sql_texts(e.child("expression") or e.children[-1], depth + 1, stack)
        if k in ("IdentifierName", "SimpleMemberAccessExpression"):
            nm = e if k == "IdentifierName" else e.child("name")
            bs = self.bindings_of(nm) if nm is not None else []
            if len(bs) != 1 or (bs[0].node is None and bs[0].kind != "library"):
                return [SQL_HOLE], False
            return self.sql_texts_of_binding(bs[0], depth, stack)
        if k == "InvocationExpression":
            return self.sql_texts_of_call(e, depth, stack)
        if k == "ConditionalAccessExpression":
            # `s?.Trim().ToUpperInvariant()`: the text of `s` (or nothing)
            rest = self.strip(e.child("when_not_null"))
            while rest is not None and rest.kind == "InvocationExpression":
                f = self.strip(rest.child("expression"))
                al = rest.child("arguments")
                if al is not None and any(a.kind == "Argument" for a in al.children):
                    break
                nm = f.child("name") if f is not None and f.kind in ("SimpleMemberAccessExpression",
                                                                     "MemberBindingExpression") else None
                if nm is None or nm.identifier is None or nm.identifier.value not in _TEXT_SAME:
                    break
                if f.kind == "MemberBindingExpression":
                    a, c = self.sql_texts(e.child("expression"), depth + 1, stack)
                    return _sql_union(a, [""]), c
                rest = self.strip(f.child("expression"))
            return [SQL_HOLE], False
        return [SQL_HOLE], False

    def sql_texts_of_binding(self, b, depth, stack):
        d = b.node
        vals = []
        if b.kind == "library" and norm_symbol(b.symbol or "") == "System.String.Empty":
            return [""], True
        if b.kind in ("local", "field") and d.kind == "VariableDeclarator":
            init = d.child("initializer")
            v = (init.child("value") or (init.children[0] if init.children else None)) if init is not None else None
            if v is not None:
                vals.append((d.start, "=", v))
            if b.kind == "field":
                fd = self.parents.get(id(self.parents.get(id(d))))
                c = self.owner_of(b)
                mods = self.modifiers(fd) if fd is not None else set()
                if fd is None or ("readonly" not in mods and "const" not in mods and
                                  (mods & {"public", "internal", "protected"}) and
                                  (c is None or not self.private_type(c) or self.may_implement(c))):
                    return [SQL_HOLE], False            # code out of sight may store into it
        elif b.kind == "property" and d.kind == "PropertyDeclaration":
            if self.prop_kind(d) == "computed":
                rs = []
                a = self.accessor(d, "Get")
                if d.child("body") is not None and d.child("body").kind == "ArrowExpressionClause":
                    rs = self.returns_of(d)
                elif a is not None:
                    rs = self.returns_of(a)
                if not rs:
                    return [SQL_HOLE], False
                vals.extend((x.start, "=", x) for x in rs)
            else:
                ini = d.child("initializer") or next((x for x in d.children if x.kind == "EqualsValueClause"), None)
                v = (ini.child("value") or (ini.children[0] if ini.children else None)) if ini is not None else None
                if v is not None:
                    vals.append((d.start, "=", v))
                c = self.owner_of(b)
                if (self.accessor(d, "Set") is not None or self.accessor(d, "Init") is not None) and \
                        (self.modifiers(d) & {"public", "internal", "protected"}) and \
                        (c is None or not self.private_type(c) or self.may_implement(c)):
                    return [SQL_HOLE], False
        elif b.kind == "local" and d.kind == "SingleVariableDesignation":
            # `var (a, b) = value;` / `(var a, var b) = value;`: the element of the tuple in its place
            p = self.parents.get(id(d))
            q = self.parents.get(id(p)) if p is not None else None
            if p is not None and p.kind == "ParenthesizedVariableDesignation" and q is not None and \
                    q.kind == "DeclarationExpression":
                idx = [x for x in p.children].index(d)
                top = q
            elif p is not None and p.kind == "DeclarationExpression" and q is not None and q.kind == "Argument" and \
                    self.parents.get(id(q)) is not None and self.parents.get(id(q)).kind == "TupleExpression":
                tup = self.parents.get(id(q))
                idx = [x for x in tup.children if x.kind == "Argument"].index(q)
                top = tup
            else:
                return [SQL_HOLE], False
            a = self.parents.get(id(top))
            if a is None or a.kind != "SimpleAssignmentExpression" or self.strip(a.child("left")) is not top:
                return [SQL_HOLE], False
            vals.extend((x.start, "=", x) for x in self.tuple_elements(a.child("right"), idx, depth) or [None])
            if any(v is None for _o, _op, v in vals):
                return [SQL_HOLE], False
        elif b.kind == "parameter" and d.kind == "Parameter":
            m = self.parents.get(id(self.parents.get(id(d))))
            if m is not None and m.kind in _LAMBDAS and self.parents.get(id(m)) is not None and \
                    self.parents.get(id(m)).kind == "Argument":
                return [SQL_HOLE], True                 # a lambda handed on: what it is called with is its own
            if m is None or m.kind not in ("MethodDeclaration", "LocalFunctionStatement"):
                return [SQL_HOLE], False
            c = self.owner_of(b)
            if m.kind == "MethodDeclaration" and self.open_member(c, m):
                return [SQL_HOLE], True                 # what others hand it: judged as its own
            pl = m.child("parameters")
            ps = [x for x in (pl.children if pl is not None else ()) if x.kind == "Parameter"]
            idx = next((i for i, x in enumerate(ps) if x is d), None)
            calls = self.callers_index().get(id(m))
            if idx is None or not calls or "params" in self.modifiers(d):
                return [SQL_HOLE], False
            for args in calls:
                a = next((x for x in args if self.arg_name(x) == b.name), None)
                if a is None:
                    plain = [x for x in args if not self.arg_name(x)]
                    a = plain[idx] if idx < len(plain) else None
                if a is None:
                    ini = d.child("default")
                    v = (ini.child("value") or (ini.children[0] if ini.children else None)) if ini is not None \
                        else None
                    if v is None:
                        return [SQL_HOLE], False
                    vals.append((v.start, "=", v))
                else:
                    vals.append((a.start, "=", self.arg_expr(a)))
            return self.sql_alternatives(vals, depth, stack)
        else:
            return [SQL_HOLE], False
        vals.extend(self.writes_index().get(id(d), ()))
        return self.sql_alternatives(sorted(vals, key=lambda x: x[0]), depth, stack)

    def tuple_elements(self, e, idx, depth):
        """The expressions that may be element `idx` of the tuple `e` gives: of a tuple written out, or of each
        tuple a method of the file hands back; None when that is not seen."""
        e = self.strip(e)
        if e is None or depth > 8:
            return None
        if e.kind == "TupleExpression":
            args = [x for x in e.children if x.kind == "Argument"]
            return [self.arg_expr(args[idx])] if idx < len(args) else None
        if e.kind == "InvocationExpression":
            f = self.strip(e.child("expression"))
            nm = f if f is not None and f.kind in ("IdentifierName", "GenericName") else (
                f.child("name") if f is not None and f.kind == "SimpleMemberAccessExpression" else None)
            bs = self.bindings_of(nm) if nm is not None else []
            if len(bs) != 1 or bs[0].kind not in ("method", "local_function") or bs[0].node is None:
                return None
            d = bs[0].node
            while d is not None and d.kind not in ("MethodDeclaration", "LocalFunctionStatement"):
                d = self.parents.get(id(d))
            rs = self.returns_of(d) if d is not None else None
            if not rs:
                return None
            out = []
            for r in rs:
                got = self.tuple_elements(r, idx, depth + 1)
                if got is None:
                    return None
                out.extend(got)
            return out
        return None

    def sql_alternatives(self, writes, depth, stack):
        """The texts a variable may hold, given every write to it in order: each value given, followed by every
        piece added after it (as if each added piece were taken)."""
        alts, closed = [], True
        for _off, op, v in writes:
            if op == "?" or v is None:
                return [SQL_HOLE], False
            a, c = self.sql_texts(v, depth + 1, stack)
            closed = closed and c
            if op == "=":
                alts = _sql_union(alts, a)
            elif op == "+":
                alts = _sql_product(alts or [""], a)
            elif op == "??":
                alts = _sql_union(alts, a)
            else:
                return [SQL_HOLE], False
        return (alts or [SQL_HOLE]), closed and bool(alts)

    def sql_texts_of_call(self, e, depth, stack):
        f = self.strip(e.child("expression"))
        al = e.child("arguments")
        args = [a for a in (al.children if al is not None else ()) if a.kind == "Argument"]
        nm = f if f is not None and f.kind in ("IdentifierName", "GenericName") else (
            f.child("name") if f is not None and f.kind == "SimpleMemberAccessExpression" else None)
        if nm is None or nm.identifier is None:
            return [SQL_HOLE], False
        name = nm.identifier.value
        recv = f.child("expression") if f.kind == "SimpleMemberAccessExpression" else None
        bs = self.bindings_of(nm)
        if len(bs) == 1 and bs[0].kind in ("method", "local_function") and bs[0].node is not None:
            d = bs[0].node
            while d is not None and d.kind not in ("MethodDeclaration", "LocalFunctionStatement"):
                d = self.parents.get(id(d))
            rs = self.returns_of(d) if d is not None else None
            if not rs:
                return [SQL_HOLE], False
            alts, closed = [], True
            for x in rs:
                a, c = self.sql_texts(x, depth + 1, stack)
                alts = _sql_union(alts, a)
                closed = closed and c
            return alts, closed
        sym = norm_symbol(bs[0].symbol) if len(bs) >= 1 and bs[0].kind == "library" and bs[0].symbol else ""
        if sym in ("System.String.Concat", "System.String.Format") and args:
            alts, closed = [""], True
            for a in args:
                x, c = self.sql_texts(self.arg_expr(a), depth + 1, stack)
                alts = _sql_product(alts, x)
                closed = closed and c
            return alts, closed
        if recv is not None and name in _TEXT_SAME and \
                (not args or name != "ToString"):
            if name == "ToString" and self.typ(recv) == STRING_BUILDER:
                return self.sql_builder(recv, depth, stack)
            if self.typ(recv) in ("string", "System.String") or (name == "ToString" and self.text_kind(
                    self.typ(recv)) in ("num", "unum", "lim")):
                return self.sql_texts(recv, depth + 1, stack)
        return [SQL_HOLE], False

    def sql_builder(self, recv, depth, stack):
        """The text a StringBuilder held in a local variable is given: its first text and every piece appended to
        it, in order (as if each were taken)."""
        r = self.strip(recv)
        bs = self.bindings_of(r) if r is not None and r.kind == "IdentifierName" else []
        if len(bs) != 1 or bs[0].kind != "local" or bs[0].node is None:
            return [SQL_HOLE], False
        d = bs[0].node
        if len(self.writes_index().get(id(d), ())) > 0:
            return [SQL_HOLE], False
        init = d.child("initializer")
        v = (init.child("value") or (init.children[0] if init.children else None)) if init is not None else None
        v = self.strip(v)
        if v is None or v.kind not in ("ObjectCreationExpression", "ImplicitObjectCreationExpression"):
            return [SQL_HOLE], False
        pieces = []
        al = v.child("arguments")
        a0 = [a for a in (al.children if al is not None else ()) if a.kind == "Argument"]
        if a0 and self.typ(self.arg_expr(a0[0])) in ("string", None):
            pieces.append((v.start, self.arg_expr(a0[0])))
        fn = self.function_of(d)
        for x in cs.walk(self.tree):
            if x.kind == "IdentifierName" and x is not r and any(b.node is d for b in self.bindings_of(x)):
                p = self.parents.get(id(x))
                q = self.parents.get(id(p)) if p is not None else None
                while p is not None and p.kind == "SimpleMemberAccessExpression" and q is not None and \
                        q.kind == "InvocationExpression" and self.strip(q.child("expression")) is p:
                    mn = p.child("name")
                    mv = mn.identifier.value if mn is not None and mn.identifier is not None else ""
                    al2 = q.child("arguments")
                    a2 = [a for a in (al2.children if al2 is not None else ()) if a.kind == "Argument"]
                    if mv in ("Append", "AppendLine", "AppendFormat", "Insert", "AppendJoin"):
                        use = a2[1:] if mv == "Insert" else a2
                        for a in use:
                            pieces.append((a.start, self.arg_expr(a)))
                        if mv == "AppendLine":
                            pieces.append((q.end, None))
                    elif mv in ("ToString", "Clear", "Length", "Capacity", "Remove", "Replace"):
                        if mv in ("Remove", "Replace", "Clear"):
                            return [SQL_HOLE], False
                        break
                    else:
                        return [SQL_HOLE], False
                    p = self.parents.get(id(q))
                    q = self.parents.get(id(p)) if p is not None else None
                    if fn != self.function_of(x):
                        return [SQL_HOLE], False
        alts, closed = [""], True
        for _o, a in sorted(pieces, key=lambda y: y[0]):
            if a is None:
                alts = _sql_product(alts, ["\n"])
                continue
            x, c = self.sql_texts(a, depth + 1, stack)
            alts = _sql_product(alts, x)
            closed = closed and c
        return alts, closed

    def sql_file(self):
        """(routines, settings) the file's SQL creates and reads back (see sql_routines), from every text the file
        writes out."""
        got = self.sql_file_memo
        if got is None:
            texts = []
            for x in cs.walk(self.tree):
                if x.kind == "StringLiteralExpression":
                    texts.append(decode_string(self.text_of(x)))
                elif x.kind in ("AddExpression", "InterpolatedStringExpression") and \
                        self.parents.get(id(x)) is not None and self.parents.get(id(x)).kind != "AddExpression":
                    a, _c = self.sql_texts(x)
                    texts.extend(a[:8])
            got = self.sql_file_memo = sql_routines([t for t in texts if "exec" in t.lower()])
        return got

    def executed_text(self, site, n, text_node, text, key, cmd):
        """A command's text that runs one of its parameters as SQL (see exec_params): that parameter's value is a
        piece of the text. A value given before this point is added here; one given after it, where it is given
        (see exec_store); a parameter the file gives no value is not known. Else `text` as it is."""
        known = self.param_values.get(key, {}) if key is not None else {}
        order = [x for _o, x in sorted((min(o for o, _v in vs), nm) for nm, vs in known.items())]
        if key is None or (key not in self.param_keys and not order):
            names, rkey = self.text_runs(text_node, False, order, static_only=True), None
        else:
            names, rkey = self.text_runs(text_node, key in self.proc_keys, order)
        if rkey is None and not names:
            return text
        if rkey is not None:
            # what the text runs is read as the engine computes the text (see runs_judge): a sink of its own
            # beside this one, of the values it runs (this one's text is judged as before)
            tb = self.temp(site)
            first = self.assign_expr(site, self.name_node(site, tb), text)
            self.exec_sites.setdefault(key, []).append((None, site, cmd, n.start, (tb, rkey)))
            pairs = []
            for nmx in order:
                for off, v in known[nmx]:
                    if off < n.start:
                        pairs += [self.const(site, nmx), self.relowered(v) if self.same_value(v, off, n) else
                                  self.unknown(site, "a parameter the statement may run as SQL, given before")]
            call = self.call(site, self.builtin(site, RUNS), [self.name_node(site, tb), self.const(site, rkey)] +
                             pairs)
            extra = self.sql_sink(self.extra_site(site), cmd, [call], False)
            return self.seq(site, [first, extra, self.name_node(site, tb)])
        if key is not None:
            self.exec_sites.setdefault(key, []).append((names, site, cmd, n.start, None))
        pieces = [text]
        for nmx in sorted(names):
            vals = known.get(nmx)
            if not vals:
                pieces.append(self.unknown(site, "a parameter the statement runs as SQL"))
                continue
            for off, v in vals:
                if off < n.start:
                    pieces.append(self.relowered(v) if self.same_value(v, off, n) else
                                  self.unknown(site, "a parameter the statement runs as SQL, given before"))
        return self.derived(site, pieces, "a statement that runs a parameter") if len(pieces) > 1 else text

    def text_runs(self, text_node, proc, order, static_only=False):
        """What the statement written as `text_node` runs as SQL or code of its own (see sql_runs): (names, None)
        when the file shows every piece of its text; else (names found so far, a key for runs_judge, which reads
        the text as the engine computes it). `proc`: the text names a stored procedure, handed the parameters
        `order` by name."""
        routines, settings = self.sql_file()
        alts, closed = self.sql_texts(text_node)
        names = set()
        for t in alts:
            got, ok = _runs_in(t, routines, settings, proc, order)
            names |= got
            closed = closed and ok
        if static_only:
            return names
        if closed:
            return names, None
        return names, runs_key((routines, settings, frozenset(names), False, proc, tuple(order)))

    def exec_store(self, n, out):
        """`out`, the call that gives a command's parameter its value (see note_param_value), with before it the
        sink of each text of that command lowered so far that runs the parameter as SQL."""
        st = self.param_stores.get(id(n))
        if st is None:
            return out
        key, pname, v = st
        sinks = []
        for names, site, cmd, at, hook in self.exec_sites.get(key, ()):
            if at >= n.start:
                continue
            if hook is not None:
                tb, rkey = hook
                sinks.append(self.sql_sink(self.extra_site(site), cmd, [self.call(
                    site, self.builtin(site, RUNS), [self.name_node(site, tb), self.const(site, rkey),
                                                     self.const(site, pname), self.relowered(v)])], False))
            elif pname in names:
                sinks.append(self.sql_sink(self.extra_site(site), cmd, [self.relowered(v)], False))
        return self.seq(n, sinks + [out]) if sinks else out

    def extra_site(self, site):
        """A place for one more sink reported where `site` is: the reading keeps one judgement for each place and
        block, so each sink added beside another gets a place of its own (the same line, a column further on)."""
        site = tuple(self.place(site))
        k = self.extra_sites.get(site, 0) + 1
        self.extra_sites[site] = k
        return (site[0], site[1] + k, site[2], max(site[3], site[1] + k))

    _RELOWER = frozenset(("IdentifierName", "SimpleMemberAccessExpression", "StringLiteralExpression",
                          "NumericLiteralExpression", "AddExpression", "ParenthesizedExpression",
                          "InterpolatedStringExpression", "InterpolatedStringText", "Interpolation",
                          "InvocationExpression", "ArgumentList", "Argument", "CastExpression", "PredefinedType",
                          "ConditionalExpression", "ElementAccessExpression", "BracketedArgumentList",
                          "GenericName", "TypeArgumentList", "ThisExpression", "NullLiteralExpression",
                          "ConditionalAccessExpression", "MemberBindingExpression", "QualifiedName",
                          "CoalesceExpression", "InterpolationFormatClause", "InterpolationAlignmentClause",
                          "CharacterLiteralExpression", "TrueLiteralExpression", "FalseLiteralExpression"))

    _STILL = frozenset(("IdentifierName", "StringLiteralExpression", "NumericLiteralExpression", "AddExpression",
                        "ParenthesizedExpression", "InterpolatedStringExpression", "InterpolatedStringText",
                        "Interpolation", "CastExpression", "PredefinedType", "NullLiteralExpression",
                        "CharacterLiteralExpression", "TrueLiteralExpression", "FalseLiteralExpression",
                        "InterpolationFormatClause", "InterpolationAlignmentClause"))

    def same_value(self, e, off, n):
        """Does expression `e`, written at offset `off`, still give the same value where `n` is? Only when both are
        in the same function, `e` is before `n`, `e` reads nothing but local variables and parameters (and
        literals), and none of those is given a value between the two, nor anywhere in a lambda or local
        function (which a call in between may run). See relowered."""
        if off >= n.start or self.function_of(e) != self.function_of(n):
            return False
        names = set()
        for x in cs.walk(e):
            if x.kind not in self._STILL:
                return False
            if x.kind == "IdentifierName":
                bs = self.bindings_of(x)
                if not bs:
                    return False
                for b in bs:
                    if b.kind not in ("local", "parameter") or b.node is None:
                        return False
                    names.add(id(b.node))
        if not names:
            return True
        for x in cs.walk(self.tree):
            tgt = None
            if x.kind in _ASSIGN:
                tgt = x.child("left")
            elif x.kind in _INC:
                tgt = x.child("operand") or (x.children[0] if x.children else None)
            elif x.kind == "Argument" and self.arg_kind(x) in ("out", "ref"):
                tgt = self.arg_expr(x)
            elif x.kind in ("RefExpression",):
                tgt = x.children[0] if x.children else None
            tgt = self.strip(tgt) if tgt is not None else None
            if tgt is None or tgt.kind != "IdentifierName":
                continue
            if not any(b.node is not None and id(b.node) in names for b in self.bindings_of(tgt)):
                continue
            if off <= x.start < n.start:
                return False
            if any(p.kind in _LAMBDAS or p.kind == "LocalFunctionStatement" for p in self.ancestors(x)):
                return False
        return True

    def relowered(self, e):
        """The text of an expression lowered a second time, at another place (it holds nothing that declares or
        stores, so that reading it twice changes nothing); else a value not known."""
        for x in cs.walk(e):
            if x.kind not in self._RELOWER or (x.kind == "Argument" and self.arg_kind(x) in ("out", "ref")):
                return self.unknown(e, "a value given where it is not read again")
        return self.textual(e, self.ex(e))

    def in_loop(self, n):
        for p in self.ancestors(n):
            if p.kind in ("ForStatement", "ForEachStatement", "ForEachVariableStatement", "WhileStatement",
                          "DoStatement"):
                return True
            if p.kind in _TYPE_DECLS or p.kind in ("MethodDeclaration", "LocalFunctionStatement") or \
                    p.kind in _LAMBDAS:
                return False
        return False

    def is_command_type(self, q, written=None):
        if q is None and written:
            q = self.command_by_name(written)
        if q is None:
            return None
        if q in COMMAND_TYPES or self.derives(q, (DBCOMMAND, "System.Data.IDbCommand")):
            return q
        return None

    def command_by_name(self, written):
        """A command type the facts do not hold, named as the file's `using` directives bring it."""
        w = re.sub(r"\s+", "", written).replace("global::", "")
        w = self.aliases.get(w, w)
        if w in COMMAND_TYPES:
            return w
        base = w.rsplit(".", 1)[-1]
        for full in _COMMAND_NAMES.get(base, ()):
            if "." in w:
                if w == full:
                    return full
            elif full.rsplit(".", 1)[0] in self.namespaces:
                return full
        return None

    def sql_sink(self, site, ref, args, marker):
        """A call of an SQL sink as the tables know it: the text first (at the place `site`), then the values
        bound beside it."""
        func = self.import_ref(site, ref)
        if marker:
            args = args + [self.const(site, "$bound")]
        return self.call(site, func, args)

    def dapper(self, site, nm, bs, robj, args, skip, tnode=None):
        """Dapper's `Query*`/`Execute*`: the statement is the `sql` parameter, the values its `param` (when the
        call is that method for certain or the values are not text: see lib_sure and param_shaped)."""
        b = None
        for x in bs:
            names, types = self.lib_params(x)
            if "sql" in names:
                b = x
                break
        if b is None:
            return None
        sym = norm_symbol(b.symbol)
        mapped = self.map_lib_args(b, args, skip=1 if robj is not None else 0)
        text = None
        param = None
        param_node = None
        others = []
        cnn = robj
        for pname, a in mapped:
            e = self.arg_expr(a)
            if pname == "sql":
                text = self.ex(e)
                text_node = e
            elif pname == "param":
                s = self.strip(e)
                v = self.ex(e)
                if s is not None and s.kind not in ("NullLiteralExpression", "DefaultLiteralExpression"):
                    param = v
                    param_node = e
                else:
                    others.append(v)
            elif pname in ("cnn", "connection") and cnn is None:
                cnn = self.ex(e)
            else:
                others.append(self.ex(e))
        if text is None:
            return None
        if param is not None and not self.param_shaped(param_node):
            name = sym.rpartition(".")[2]
            this_types = [(self.lib_params(b)[1] or [None])[0]] if skip and robj is not None else []
            if not self.lib_sure([name] + ([nm.identifier.value] if nm.identifier is not None else []), tnode,
                                 this_types):
                # (as for a call left unbound: not Dapper's for certain, a value that may be text may be written in)
                text = self.derived(text_node, [text, self.textual(param_node, param)], "a value the call may write in")
                param = None
        entries = [(x.key.value.lower().lstrip("@:$"), x.value) for x in (param.entries if param is not None and
                                                                          param.kind == "Dict" else ())
                   if x.key is not None and x.key.kind == "Const" and isinstance(x.key.value, str)]
        got = dict(entries)
        proc = any(self.arg_name(a) == "commandType" and self.is_stored_procedure(self.arg_expr(a)) for a in args)
        order = [k for k, _v in entries]
        if param is None:
            names = self.text_runs(text_node, proc, order, static_only=True)
            rkey = None
        else:
            names, rkey = self.text_runs(text_node, proc, order)
        if rkey is not None:
            # what the text runs, read as the engine computes it: a sink of its own beside this one
            tb = self.temp(site)
            pairs = []
            for k, v in entries:
                pairs += [self.const(site, k), self.textual(text_node, self.clone(v))]
            first = self.assign_expr(site, self.name_node(site, tb), text)
            extra = self.call(self.extra_site(site), self.import_ref(site, sym), [
                self.const(site, None, "null"),
                self.call(site, self.builtin(site, RUNS), [self.name_node(site, tb), self.const(site, rkey)] + pairs)])
            text = self.seq(site, [first, extra, self.name_node(site, tb)])
        elif names:
            # a statement that runs one of its parameters as SQL: that value is a piece of the text
            pieces = [text]
            for nmx in sorted(names):
                v = got.get(nmx)
                pieces.append(self.textual(text_node, self.clone(v)) if v is not None else
                              self.unknown(text_node, "a parameter the statement runs as SQL"))
            text = self.derived(text_node, pieces, "a statement that runs a parameter")
        pos = [cnn if cnn is not None else self.const(site, None, "null"), text]
        if param is not None:
            pos.append(param)
        return self.call(site, self.import_ref(site, sym), pos + [self.arg(v, v, name="$o%d" % i)
                                                                for i, v in enumerate(others)])

    def ef_sql(self, site, nm, bs, sym, robj, args, skip, tnode=None):
        """EF Core's raw SQL: `FromSqlRaw(sql, values...)` judged as text with values bound beside it; the
        interpolated forms take an interpolated string literal as a statement whose holes are bound, when the call
        is that method for certain (see lib_sure; the same terms as for a call the parser left unbound)."""
        b = bs[0]
        names, types = self.lib_params(b)
        names = names[skip:] if robj is not None else names
        types = [norm_type(t) or "" for t in (types[skip:] if robj is not None else types)]
        if not args:
            return None
        first = self.arg_expr(args[0])
        ttype = types[0] if types else "string"
        formattable = ttype.endswith("FormattableString")
        if len(bs) > 1:
            kinds = set()
            for x in bs:
                _n, ts = self.lib_params(x)
                ts = [norm_type(t) or "" for t in (ts[skip:] if robj is not None else ts)]
                kinds.add(bool(ts) and ts[0].endswith("FormattableString"))
            if len(kinds) > 1:
                formattable = self.strip(first).kind == "InterpolatedStringExpression" and \
                    sym.endswith(("Interpolated", "InterpolatedAsync", ".FromSql", ".ExecuteSql", ".ExecuteSqlAsync",
                                  ".SqlQuery"))
        recv = robj if robj is not None else self.const(site, None, "null")
        rest = []
        for a in args[1:]:
            e = self.arg_expr(a)
            t = self.typ(e) or ""
            v = self.ex(e)
            if t.endswith("CancellationToken"):
                rest.append(self.arg(v, v, name="cancellationToken"))
            else:
                rest.append(v)
        s = self.strip(first)
        if formattable and s is not None and s.kind == "InterpolatedStringExpression":
            names = set([sym.rpartition(".")[2]] + [norm_symbol(x.symbol).rpartition(".")[2] for x in bs])
            if nm.identifier is not None:
                names.add(nm.identifier.value)
            this_types = [(self.lib_params(x)[1] or [None])[0] for x in bs] if skip else []
            if self.lib_sure(sorted(names), tnode, this_types):
                fmt, holes = self.interpolated_format(s)
                return self.call(site, self.import_ref(site, sym),
                                 [recv, self.ran_holes(s, self.const(s, fmt), fmt, holes)] + holes + rest)
            # not that method for certain: judged as text, its holes not known, with no values beside it
            rest = [v for v in rest if v.kind == "Arg" and v.name == "cancellationToken"]
            return self.call(site, self.import_ref(site, sym), [recv, self.interpolated(s, opaque=True)] + rest)
        text = self.ex(first)
        if formattable:
            # a FormattableString made elsewhere: what it holds is not known part by part
            text = self.textual(first, text)
        else:
            vals = [v for v in rest if not (v.kind == "Arg" and v.name == "cancellationToken")]
            order = ["{%d}" % i for i in range(len(vals))]
            if vals and all(v.kind != "Arg" for v in vals):
                names, rkey = self.text_runs(first, False, order)
            else:
                names, rkey = self.text_runs(first, False, order, static_only=True), None
            if rkey is not None:
                # what the text runs, read as the engine computes it: a sink of its own beside this one
                tb = self.temp(site)
                pairs = []
                for i, v in enumerate(vals):
                    pairs += [self.const(site, order[i]), self.textual(first, self.clone(v))]
                first_ = self.assign_expr(site, self.name_node(site, tb), text)
                extra = self.call(self.extra_site(site), self.import_ref(site, sym), [
                    self.const(site, None, "null"),
                    self.call(site, self.builtin(site, RUNS), [self.name_node(site, tb),
                                                               self.const(site, rkey)] + pairs)])
                text = self.seq(site, [first_, extra, self.name_node(site, tb)])
            else:
                text = self.ran_holes(first, text, None, vals, names=names)
        return self.call(site, self.import_ref(site, sym), [recv, text] + rest)

    def ran_holes(self, site, text, fmt, holes, names=None):
        """EF's statement `text` (format `fmt`, `{0}` for each value bound beside it) when it runs one of its
        values as SQL (see sql_runs; `names`: what it runs, found already): that value is a piece of the text
        too."""
        if names is None:
            routines, settings = self.sql_file()
            names = sql_runs(fmt, routines, settings)
        pieces = [text]
        for nmx in sorted(names):
            m = re.match(r"\{(\d+)\}\Z", nmx)
            if m is not None and int(m.group(1)) < len(holes) and holes[int(m.group(1))].kind != "Arg":
                pieces.append(self.textual(site, self.clone(holes[int(m.group(1))])))
            else:
                pieces.append(self.unknown(site, "a value the statement runs as SQL"))
        return self.derived(site, pieces, "a statement that runs a value") if len(pieces) > 1 else text

    def interpolated_format(self, n):
        """An interpolated string literal as a composite format (`{0}` for each hole) and the holes' values."""
        fmt = []
        holes = []
        start = self.src[n.start:n.start + 8]
        m = re.match(r'(\$+)(@?)("+)|@(\$+)("+)', start)
        verbatim = m is not None and (bool(m.group(2)) or bool(m.group(4)))
        raw = m is not None and len(m.group(3) or m.group(5) or "") >= 3
        for ch in n.children:
            if ch.kind == "InterpolatedStringText":
                t = self.text_of(ch)
                if not raw:
                    t = _interp_text(t, "verbatim" if verbatim else "regular", 1)
                fmt.append(t.replace("{", "{{").replace("}", "}}"))
            elif ch.kind == "Interpolation":
                e = ch.child("expression") or ch.children[0]
                fmt.append("{%d}" % len(holes))
                holes.append(self.ex(e))
        return "".join(fmt), holes

    def process_start(self, site, nm, bs, args):
        """`Process.Start(file, arguments)`: the command line it runs; with a list of arguments, each one
        handed over as it is."""
        if not args or any(self.arg_name(a) for a in args):
            if not args:
                return None
        vals = [(self.arg_expr(a), self.ex(self.arg_expr(a))) for a in args]
        t0 = self.typ(vals[0][0]) or ""
        if t0 == PSI and len(args) == 1:
            key = self.key_of(vals[0][0])
            bs = self.slots_for(key, vals[0][0])
            if bs is not None:
                return self.seq(site, [vals[0][1], self.start_sink(site, bs)] + self.start_extras(site, key, bs))
            return None
        if t0 == PSI or (t0 and t0 != "string" and len(args) == 1):
            return None                     # Process.Start(startInfo): its parts are the sinks
        if len(vals) >= 2:
            t1 = self.typ(vals[1][0]) or ""
            if t1 != "string" and t1 and t1 not in ("System.Security.SecureString",):
                # (fileName, IEnumerable<string> arguments): a program and its arguments, each one word
                return self.argv_call(site, PROCESS + ".Start#argv",
                                      [self.textual(vals[0][0], vals[0][1])] + self.spread_list(vals[1][1]))
            text = self.node(site, "BinOp", op="+", left=self.node(site, "BinOp", op="+", left=self.textual(
                vals[0][0], vals[0][1]), right=self.const(site, " ")), right=self.textual(vals[1][0], vals[1][1]))
            rest = [v for _e, v in vals[2:]]
            return self.seq(site, [self.call(site, self.import_ref(site, PROCESS + ".Start"), [text])] + rest) \
                if not rest else self.call(site, self.import_ref(site, PROCESS + ".Start"),
                                           [text] + [self.arg(v, v, name="$o%d" % i) for i, v in enumerate(rest)])
        return self.call(site, self.import_ref(site, PROCESS + ".Start"), [self.textual(vals[0][0], vals[0][1])])

    def spread_list(self, v):
        """The arguments of a program handed over as a list: its elements when the file writes them out."""
        if v.kind == "List":
            return list(v.elts)
        return [self.spread(v, v)]

    def spread(self, site, v):
        return self.node(site, "Spread", value=v)

    def argv_call(self, site, ref, elts, new=False):
        """A sink that runs a program with its arguments each one word: the list of them (program first) as
        its one argument."""
        return self.call(site, self.import_ref(site, ref), [self.node(site, "List", elts=elts)], new=new)

    def psi_list_key(self, rnode):
        """For `X.ArgumentList` (X a ProcessStartInfo): the key of X; else None."""
        r = self.strip(rnode)
        if r is None or r.kind != "SimpleMemberAccessExpression":
            return None
        nm = r.child("name")
        bs = self.bindings_of(nm)
        if not bs or norm_symbol(bs[0].symbol) != PSI + ".ArgumentList":
            return None
        k = self.key_of(r.child("expression"))
        return k if k is not None else ("?", id(r))

    def program_of(self, site, key):
        """The program a ProcessStartInfo runs, as fixed text when every place the file names it agrees."""
        if key is not None and key in self.start_escapes:
            return self.unknown(site, "the program run (the start information is handed on)")
        progs = self.psi_program.get(key, []) if key is not None else []
        vals = set()
        for e in progs:
            s = self.strip(e)
            if s is None or s.kind != "StringLiteralExpression":
                return self.unknown(site, "the program run")
            vals.add(decode_string(self.text_of(s)))
        if len(vals) == 1:
            return self.const(site, vals.pop())
        return self.unknown(site, "the program run")

    def argument_add(self, site, nm, key, args, element=None, at=None):
        """`psi.ArgumentList.Add(x)`: the program, the arguments added before it (in the order the file adds
        them), and `x`: each one word handed over as it is."""
        e = element if element is not None else self.arg_expr(args[0])
        v = self.textual(e, self.ex(e))
        bs = self.slots_for(key, e)
        if v.kind == "Const":
            # a word written out: fixed, whatever reads it
            sink = self.argv_call(site, PSI + ".ArgumentList.Add#argv", [v])
            if bs is None:
                return sink
            self.list_used.add(id(bs))
            return self.seq(site, [sink, self.call(e, self.member(e, self.name_node(e, bs[2]), "append"),
                                                   [self.clone(v)])])
        if bs is not None:
            # the program and the list as they stand when this one is added
            self.list_used.add(id(bs))
            tb = self.temp(e)
            return self.seq(site, [
                self.assign_expr(e, self.name_node(e, tb), v),
                self.argv_call(site, PSI + ".ArgumentList.Add#argv",
                               [self.name_node(site, bs[0]), self.spread(site, self.name_node(site, bs[2])),
                                self.name_node(site, tb)]),
                self.call(e, self.member(e, self.name_node(e, bs[2]), "append"), [self.name_node(e, tb)])])
        items = [self.program_of(site, key)]
        known = key in self.psi_adds and key not in self.psi_escapes
        here = at if at is not None else e.start
        for off, other, loop in sorted(self.psi_adds.get(key, []), key=lambda x: x[0]):
            if off >= here:
                break
            s = self.strip(other)
            if not known or loop or s is None or s.kind != "StringLiteralExpression":
                items.append(self.unknown(site, "an argument added before"))
            else:
                items.append(self.const(site, decode_string(self.text_of(s))))
        if not known:
            items.append(self.unknown(site, "arguments added elsewhere"))
        return self.argv_call(site, PSI + ".ArgumentList.Add#argv", items + [v])

    def property_sink(self, left, right, n, aug, recv_value=None, recv_node=None):
        """An assignment to a property a sink reads: a command's `CommandText`; a ProcessStartInfo's
        `FileName` and `Arguments`. Statements (an Expr with the sink's call, then the store); None for any
        other assignment."""
        if left is None:
            return None
        if left.kind == "SimpleMemberAccessExpression":
            nm = left.child("name")
            rnode = left.child("expression")
        elif left.kind == "IdentifierName" and recv_value is not None:
            nm = left
            rnode = recv_node
        else:
            return None
        name = nm.identifier.value if nm.identifier is not None else ""
        if name not in ("CommandText", "FileName", "Arguments"):
            return None
        bs = self.bindings_of(nm)
        sym = norm_symbol(bs[0].symbol) if bs and bs[0].kind == "library" else None
        rtype = self.typ(rnode) if rnode is not None else None
        if rtype is None and recv_node is not None:
            rtype = self.typ(recv_node)
        kind = None
        if name == "CommandText":
            q = self.is_command_type(rtype) if (sym is not None or rtype is not None) else None
            if q is None and sym is None and not bs:
                q = self.command_of_key(rnode)
            if q is None and rtype is not None and sym is None and not bs:
                q = self.command_by_name(rtype)
            if q is None and sym is None and not bs and (rnode is not None or recv_node is not None) and \
                    self.open_type(rnode if rnode is not None else recv_node):
                q = "System.Data.IDbCommand"     # an object whose type is not known: any command may be it
            if q is not None:
                kind = "sql"
                ref = q + ".CommandText"
        elif sym in (PSI + ".FileName", PSI + ".Arguments") or (rtype == PSI and not bs):
            kind = "command"
            ref = PSI + "." + name
        if kind is None:
            return None
        site = self.call_site(n, nm) if left.kind == "SimpleMemberAccessExpression" else \
            (self.pos(nm.start) + self.pos(n.end))
        slot = None
        if kind == "command":
            skey = self.key_of(rnode) if rnode is not None else None
            if recv_node is not None and skey is None:
                skey = self.creation_target(recv_node)
            sbs = self.slots_for(skey, n)
            if sbs is not None:
                slot = sbs[0] if name == "FileName" else sbs[1]
        value = self.ex(right)
        if aug == "+" and slot is not None:
            value = self.node(n, "BinOp", op="+", left=self.name_node(n, slot), right=self.textual(right, value))
        elif aug == "+":
            old = self.name_value(nm, rnode) if recv_value is None else self.member(nm, self.clone(recv_value), name)
            value = self.node(n, "BinOp", op="+", left=old, right=self.textual(right, value))
        elif aug is not None:
            return None
        else:
            value = self.textual(right, value)
        if kind == "sql" and aug is None:
            key = self.key_of(rnode) if rnode is not None else None
            if recv_node is not None and key is None:
                key = self.creation_target(recv_node)
            value = self.executed_text(site, n, right, value, key, ref)
        tb = self.temp(n)
        out = [self.assign(n, self.name_node(n, tb), value)]
        if kind == "sql":
            key = self.key_of(rnode) if rnode is not None else None
            if recv_node is not None and key is None:
                key = self.creation_target(recv_node)
            out.append(self.expr_stmt(n, self.sql_sink(site, ref, [self.name_node(n, tb)], key in self.param_keys)))
        else:
            arg = self.name_node(n, tb)
            if name == "Arguments":
                key = self.key_of(rnode) if rnode is not None else None
                if recv_node is not None and key is None:
                    key = self.creation_target(recv_node)
                prog = self.program_of(site, key)
                if prog.kind == "Const":
                    arg = self.node(n, "BinOp", op="+", left=self.node(n, "BinOp", op="+", left=prog,
                                                                     right=self.const(n, " ")), right=arg)
            out.append(self.expr_stmt(n, self.call(site, self.import_ref(site, ref), [arg])))
            if slot is not None:
                out.append(self.assign(n, self.name_node(n, slot), self.name_node(n, tb)))
        # (the store itself is not lowered: a later read of the property is of what is not known, and a store into
        # an object the file did not make, under a name a sink of the tables has, would stop every proof)
        if rnode is not None and recv_value is None:
            r = self.strip(rnode)
            if r is not None and r.kind not in ("IdentifierName", "ThisExpression", "SimpleMemberAccessExpression"):
                out.append(self.expr_stmt(n, self.ex(rnode)))
            elif r is not None and r.kind == "SimpleMemberAccessExpression":
                out.append(self.expr_stmt(n, self.ex(rnode)))
        return out

    def command_of_key(self, rnode):
        """The command type of a variable declared with a type the facts do not hold (`var cmd = new
        MySqlCommand(...)`, `MySqlCommand cmd`)."""
        r = self.strip(rnode)
        if r is None or r.kind != "IdentifierName":
            return None
        bs = self.bindings_of(r)
        if not bs or bs[0].kind not in ("local", "parameter", "field", "property"):
            return None
        b = bs[0]
        written = b.type if b.type and b.type != "var" else None
        if written:
            return self.command_by_name(written)
        node = b.node
        if node is not None and node.kind == "VariableDeclarator":
            init = node.child("initializer")
            v = init.child("value") if init is not None else None
            v = self.strip(v)
            if v is not None and v.kind == "ObjectCreationExpression":
                t = v.child("type")
                return self.command_by_name(self.text_of(t)) if t is not None else None
        return None

    # creation
    def x_ObjectCreationExpression(self, n):
        return self.create(n)

    x_ImplicitObjectCreationExpression = x_ObjectCreationExpression

    def create(self, n):
        t = n.child("type")
        q = self.typ(n)
        if q is None and t is not None:
            q = self.type_name(t)
        written = self.text_of(t) if t is not None else ""
        al = n.child("arguments")
        args = [a for a in (al.children if al is not None else ()) if a.kind == "Argument"]
        init = next((x for x in n.children if x.kind in ("ObjectInitializerExpression",
                                                          "CollectionInitializerExpression",
                                                          "ComplexElementInitializerExpression")), None)
        site = self.place(t) if t is not None else self.place(n)
        site = (site[0], site[1]) + self.pos(n.end)
        plain = re.sub(r"<.*", "", q) if q else None
        c = self.by_full.get(plain) if plain else None
        if c is not None and c.kind not in ("InterfaceDeclaration", "EnumDeclaration") and c.outer is not None:
            return self.create_file_object(n, site, c, args, init)
        cmd = self.is_command_type(q, written)
        if cmd is not None and args:
            a0 = self.arg_expr(args[0])
            if self.arg_name(args[0]) in (None, "cmdText", "commandText") and (self.typ(a0) in ("string", None)):
                key = self.creation_target(n)
                text = self.textual(a0, self.ex(a0))
                text = self.executed_text(site, n, a0, text, key, cmd)
                rest = [self.ex(self.arg_expr(a)) for a in args[1:]]
                call = self.sql_sink(site, cmd, [text], key in self.param_keys)
                call.f["new"] = True
                if rest:
                    call.f["args"] = call.args + [self.arg(v, v, name="$o%d" % i) for i, v in enumerate(rest)]
                return self.initialize(n, call, init, q)
        if q in ADAPTER_TYPES and len(args) >= 2:
            # (selectCommandText, connection or connection string); one argument is the select command itself
            a0 = self.arg_expr(args[0])
            if self.arg_name(args[0]) in (None, "selectCommandText") and self.typ(a0) in ("string", None):
                key = self.creation_target(n)
                skey = (key, "SelectCommand") if key is not None else None
                text = self.executed_text(site, n, a0, self.textual(a0, self.ex(a0)), skey, q)
                rest = [self.ex(self.arg_expr(a)) for a in args[1:]]
                call = self.sql_sink(site, q + "#text", [text], skey in self.param_keys)
                call.f["new"] = True
                if rest:
                    call.f["args"] = call.args + [self.arg(v, v, name="$o%d" % i) for i, v in enumerate(rest)]
                return self.initialize(n, call, init, q)
        if q == PSI:
            key = self.creation_target(n)
            bs = self.slots_for(key, n, create=True)
            if bs is not None:
                return self.create_start_info(n, site, args, init, q, bs)
        if q == PROCESS and not args:
            key = self.creation_target(n)
            given = init is not None and any(
                x.kind == "SimpleAssignmentExpression" and self.strip(x.child("left")) is not None and
                self.strip(x.child("left")).kind == "IdentifierName" and
                self.strip(x.child("left")).identifier is not None and
                self.strip(x.child("left")).identifier.value == "StartInfo" for x in init.children)
            # (`new Process { StartInfo = ... }`: what it runs is that start information's, see init_stores)
            bs = self.slots_for((key, "StartInfo"), n, create=True) if key is not None and not given else None
            if bs is not None:
                pre = self.slot_init(n, bs, self.const(n, ""), self.const(n, ""))
                func = self.import_ref(t if t is not None else n, plain)
                call = self.call(site, func, [], new=True)
                return self.seq(n, pre + [self.initialize(n, call, init, q)])
        if q == PSI and args:
            vals = [(self.arg_expr(a), self.ex(self.arg_expr(a))) for a in args]
            if len(vals) == 1:
                call = self.call(site, self.import_ref(site, PSI), [self.textual(vals[0][0], vals[0][1])], new=True)
            else:
                t1 = self.typ(vals[1][0]) or ""
                if t1 and t1 != "string":
                    call = self.argv_call(site, PSI + "#argv",
                                          [self.textual(vals[0][0], vals[0][1])] + self.spread_list(vals[1][1]),
                                          new=True)
                else:
                    text = self.node(site, "BinOp", op="+", left=self.node(site, "BinOp", op="+", left=self.textual(
                        vals[0][0], vals[0][1]), right=self.const(site, " ")), right=self.textual(vals[1][0],
                                                                                                 vals[1][1]))
                    call = self.call(site, self.import_ref(site, PSI), [text], new=True)
            return self.initialize(n, call, init, q)
        if q == REGEX:
            if args and len(args) <= 2 and not any(self.arg_name(a) for a in args):
                ok = True
                if len(args) == 2:
                    ok = self.safe_regex_options(self.arg_expr(args[1]))
                if ok:
                    return self.call(site, self.builtin(site, COMPILE), [self.regex_text(self.arg_expr(args[0]))])
            return self.call(site, self.import_ref(site, REGEX), [self.ex(self.arg_expr(a)) for a in args], new=True)
        if q == STRING_BUILDER:
            elts = []
            pre = []
            for a in args:
                e = self.arg_expr(a)
                v = self.ex(e)
                if self.typ(e) == "string" and not elts:
                    elts.append(v)
                else:
                    pre.append(v)
            lst = self.node(n, "List", elts=elts)
            return self.seq(n, pre + [lst]) if pre else lst
        kind = COLLECTIONS.get(generic_key(q or ""))
        if kind is not None:
            return self.create_collection(n, site, kind, q, args, init)
        func = self.import_ref(t if t is not None else n, plain) if plain else self.unknown(n, "a type")
        pos, kws, outs = self.lower_args(args)
        call = self.call(site, func, pos + kws, new=True)
        return self.initialize(n, call, init, q)

    def create_start_info(self, n, site, args, init, q, bs):
        """`new ProcessStartInfo(...)` in a function that runs it where the reading sees: its program and
        arguments are held (see slots_for) as well as judged where they are given."""
        temps = []
        pre = []
        for a in args:
            e = self.arg_expr(a)
            tb = self.temp(e)
            pre.append(self.assign_expr(e, self.name_node(e, tb), self.textual(e, self.ex(e))))
            temps.append((e, tb))
        listv = None
        if not args:
            call = self.call(site, self.import_ref(site, PSI), [], new=True)
            file_v, args_v = self.const(n, ""), self.const(n, "")
        elif len(args) == 1:
            call = self.call(site, self.import_ref(site, PSI), [self.name_node(n, temps[0][1])], new=True)
            file_v, args_v = self.name_node(n, temps[0][1]), self.const(n, "")
        else:
            t1 = self.typ(temps[1][0]) or ""
            if t1 and t1 != "string":
                pre[1] = self.assign_expr(temps[1][0], self.name_node(n, temps[1][1]), self.ex(temps[1][0]))
                call = self.argv_call(site, PSI + "#argv",
                                      [self.name_node(n, temps[0][1]), self.spread(n, self.name_node(n, temps[1][1]))],
                                      new=True)
                file_v, args_v = self.name_node(n, temps[0][1]), self.const(n, "")
                listv = self.name_node(n, temps[1][1])
                self.list_used.add(id(bs))
            else:
                text = self.node(site, "BinOp", op="+", left=self.node(site, "BinOp", op="+", left=self.name_node(
                    n, temps[0][1]), right=self.const(site, " ")), right=self.name_node(n, temps[1][1]))
                call = self.call(site, self.import_ref(site, PSI), [text], new=True)
                file_v, args_v = self.name_node(n, temps[0][1]), self.name_node(n, temps[1][1])
        pre.extend(self.slot_init(n, bs, file_v, args_v, listv))
        return self.seq(n, pre + [self.initialize(n, call, init, q)])

    def start_info_store(self, site, dst, right):
        """`StartInfo = right` into the process named `dst`: what it runs is then what `right` holds."""
        r = self.strip(right)
        if r is not None and r.kind in ("ObjectCreationExpression", "ImplicitObjectCreationExpression"):
            return []                   # (made in place: see creation_target)
        src = self.key_of(r) if r is not None else None
        if src is not None and self.slot_alias(dst, src):
            return []
        bs = self.slots.get(dst)
        if bs is None:
            return []
        return [self.assign_expr(site, self.name_node(site, b), self.unknown(site, "a start information handed over"))
                for b in bs]

    def create_file_object(self, n, site, c, args, init):
        """`new C(args)`: an object of the class, then the constructor the arguments choose."""
        obj = self.call(site, self.name_node(n, c.outer), [], new=True)
        ctors = self.pick_ctors(c, n)
        tb = self.temp(n)
        seq = [self.assign_expr(n, self.name_node(n, tb), obj)]
        if ctors:
            # (more than one may be the one: any of them runs)
            out = None
            for ctor in reversed(ctors):
                pos, kws, outs = self.lower_args(args, self.ctor_params(c, ctor))
                call = self.call(site, self.member(n, self.name_node(n, tb), ctor), pos + kws)
                one = self.finish_call(site, call, outs, pos, "written to an out argument", True)
                out = one if out is None else self.node(site, "Cond", test=self.unknown(site, "which constructor"),
                                                        body=one, orelse=out)
            seq.append(out)
        elif args:
            seq.append(self.derived(n, [self.ex(self.arg_expr(a)) for a in args], "a constructor"))
        if init is not None:
            seq.extend(self.init_stores(init, self.name_node(n, tb), n, c.full))
        seq.append(self.name_node(n, tb))
        return self.seq(n, seq)

    def initialize(self, n, value, init, q):
        """An object made by `value`, then what its initializer stores into it."""
        if init is None:
            return value
        tb = self.temp(n)
        seq = [self.assign_expr(n, self.name_node(n, tb), value)]
        seq.extend(self.init_stores(init, self.name_node(n, tb), n, q))
        seq.append(self.name_node(n, tb))
        return self.seq(n, seq)

    def init_stores(self, init, obj, creation, q):
        out = []
        kind = COLLECTIONS.get(generic_key(q or ""))
        for x in init.children:
            if x.kind == "SimpleAssignmentExpression":
                left = self.strip(x.child("left"))
                right = x.child("right")
                if left is not None and left.kind == "IdentifierName":
                    sink = self.property_sink(left, right, x, None, recv_value=self.clone(obj), recv_node=creation)
                    if sink is not None:
                        for s in sink:
                            out.append(self.assign_expr(s, s.targets[0], s.value) if s.kind == "Assign" else s.value)
                        continue
                    name = left.identifier.value
                    bs = self.bindings_of(left)
                    if name == "StartInfo" and q == PROCESS:
                        k = self.creation_target(creation)
                        if k is not None:
                            out.extend(self.start_info_store(x, (k, "StartInfo"), right))
                    if name == "ArgumentList" and q == PSI:
                        key = self.creation_target(creation) or ("?", id(creation))
                        r = x.child("right")
                        for el in (r.children if r is not None else ()):
                            out.append(self.argument_add(self.place(el), left, key, None, element=el))
                        continue
                    if bs and bs[0].kind in ("field", "property"):
                        c, decl, static = self.member_decl_info(bs[0])
                        if decl is not None and decl.kind == "PropertyDeclaration" and \
                                self.prop_kind(decl) == "computed":
                            out.append(self.call(x, self.member(x, self.clone(obj), "set_" + name), [self.ex(right)]))
                            continue
                    r = self.strip(right)
                    if r is not None and r.kind in ("ObjectInitializerExpression", "CollectionInitializerExpression"):
                        out.extend(self.init_stores(r, self.member(x, self.clone(obj), name), creation,
                                                    self.typ(left)))
                        continue
                    out.append(self.assign_expr(x, self.member(x, self.clone(obj), name), self.ex(right)))
                elif left is not None and left.kind == "ImplicitElementAccess":
                    al = left.child("arguments")
                    keys = [self.ex(self.arg_expr(a)) for a in (al.children if al is not None else ())
                            if a.kind == "Argument"]
                    key = keys[0] if len(keys) == 1 else self.node(x, "Tuple", elts=keys)
                    out.append(self.assign_expr(x, self.node(x, "Index", obj=self.clone(obj), key=key, optional=False),
                                                self.ex(right)))
                else:
                    out.append(self.derived(x, [self.ex(right)], "an initializer"))
            elif x.kind == "ComplexElementInitializerExpression":
                vals = [self.ex(e) for e in x.children]
                if kind == "dict" and len(vals) == 2:
                    out.append(self.assign_expr(x, self.node(x, "Index", obj=self.clone(obj), key=vals[0],
                                                             optional=False), vals[1]))
                else:
                    out.append(self.call(x, self.member(x, self.clone(obj), "Add"), vals))
            else:
                v = self.ex(x)
                m = {"list": "append", "set": "add"}.get(kind, "Add")
                out.append(self.call(x, self.member(x, self.clone(obj), m), [v]))
        return out

    def create_collection(self, n, site, kind, q, args, init):
        """A list, set or dictionary: a display of its elements when the file writes them out."""
        elts = []
        ok = True
        pre = []
        for a in args:
            e = self.arg_expr(a)
            t = self.typ(e) or ""
            if t.startswith("System.StringComparer") or "IEqualityComparer" in t or "IComparer" in t:
                if not self.ordinal(e):
                    ok = False
                continue
            if t in ("int", "long") or t == "":
                pre.append(self.ex(e))
                continue
            # a collection to copy
            elts.append(self.node(e, "Spread", value=self.ex(e)))
        if not ok:
            pos, kws, outs = self.lower_args(args)
            call = self.call(site, self.import_ref(site, re.sub(r"<.*", "", q)), pos + kws, new=True)
            return self.initialize(n, call, init, q)
        if kind == "dict":
            entries = []
            stores = []
            if init is not None:
                for x in init.children:
                    if x.kind == "ComplexElementInitializerExpression" and len(x.children) == 2:
                        entries.append(self.node(x, "Entry", key=self.ex(x.children[0]), value=self.ex(x.children[1]),
                                                 spread=False))
                    elif x.kind == "SimpleAssignmentExpression":
                        left = self.strip(x.child("left"))
                        al = left.child("arguments") if left is not None else None
                        keys = [self.ex(self.arg_expr(a)) for a in (al.children if al is not None else ())
                                if a.kind == "Argument"]
                        if len(keys) == 1:
                            entries.append(self.node(x, "Entry", key=keys[0], value=self.ex(x.child("right")),
                                                     spread=False))
                        else:
                            ok = False
                    else:
                        ok = False
            for e in elts:
                entries.append(self.node(e, "Entry", key=None, value=e.value, spread=True))
            d = self.node(n, "Dict", entries=entries)
            if not ok:
                return self.seq(n, pre + [d, self.unknown(n, "a dictionary")])
            return self.seq(n, pre + [d]) if pre else d
        if init is not None:
            for x in init.children:
                if x.kind == "ComplexElementInitializerExpression":
                    ok = False
                    break
                elts.append(self.ex(x))
        if not ok:
            return self.unknown(n, "a collection")
        disp = self.node(n, "Set" if kind == "set" else "List", elts=elts)
        return self.seq(n, pre + [disp]) if pre else disp

    def x_WithExpression(self, n):
        e = n.children[0] if n.children else None
        init = next((x for x in n.children if x.kind.endswith("InitializerExpression")), None)
        base = self.ex(e)
        srcs = [base]
        for x in (init.children if init is not None else ()):
            if x.kind == "SimpleAssignmentExpression":
                srcs.append(self.ex(x.child("right")))
        return self.derived(n, srcs, "a copy with members changed")

    def x_QueryExpression(self, n):
        """A LINQ query: each range variable may hold any element of what it ranges over; the result is made of
        what its clauses read."""
        srcs = []
        for x in cs.walk(n):
            if x.kind in ("FromClause", "JoinClause", "LetClause") and x.identifier is not None:
                e = next((c for c in reversed(x.children) if self.is_expr(c)), None)
                if e is not None:
                    v = self.ex(e)
                    b = self.decl_binding(x, x.identifier.value)
                    srcs.append(self.assign_expr(x, self.name_node(x, b), self.derived(x, [v], "an element")))
        for x in n.children:
            if x.kind == "QueryBody":
                for cl in cs.walk(x):
                    if cl.kind in ("WhereClause", "SelectClause", "OrderByClause", "GroupClause", "Ordering"):
                        for e in cl.children:
                            if self.is_expr(e):
                                srcs.append(self.ex(e))
        return self.derived(n, srcs, "a query")

    def x_AnonymousMethodExpression(self, n):
        return self.lambda_(n)

    # -- the module ----------------------------------------------------------------------------------------------
    def run(self):
        self.prepare()
        self.name_methods()
        classes = []
        seen = set()
        for c in self.classes.values():
            if id(c) not in seen:
                seen.add(id(c))
                classes.append(c)
        classes.sort(key=lambda c: c.node.start)
        for c in classes:
            self.list_ctors(c)
        self.scan_sinks()
        for c in classes:
            self.lower_type(c)
        # a base before the classes that derive from it
        order = []
        placed = set()

        def place(c, depth=0):
            if id(c) in placed or depth > 32:
                return
            if c.base is not None:
                place(c.base, depth + 1)
            placed.add(id(c))
            order.append(c)
        for c in classes:
            place(c)
        defs = []
        inits = []
        for c in order:
            if c.outer is None:
                continue
            try:
                body, sinits = self.type_body(c)
            except _Unread as e:
                body, sinits = [self.unread_stmt(c.node, str(e))], []
            bases = []
            if c.base is not None and c.base.outer is not None:
                bases.append(self.arg(c.node, self.name_node(c.node, c.base.outer)))
            cls = self.node(c.node, "Class", name=c.name, bases=bases, body=body, decorators=[], scope=c.scope)
            defs.append(self.node(c.node, "Def", binding=c.outer, value=cls))
            inits.extend(sinits)
        top = []
        globals_ = [g for g in self.tree.children if g.kind == "GlobalStatement"]
        for ns in self.tree.children:
            if ns.kind in ("NamespaceDeclaration", "FileScopedNamespaceDeclaration"):
                globals_.extend(g for g in ns.children if g.kind == "GlobalStatement")
        self.ctx = _Ctx(0, None, True, self.tree, module=True)
        stmts = [g.children[0] for g in globals_ if g.children]
        for st in stmts:
            if st.kind == "LocalFunctionStatement":
                top.extend(self.local_function(st))
        for st in stmts:
            if st.kind != "LocalFunctionStatement":
                top.extend(self.stmt(st))
        top = self.ctx.slot_inits + top
        imports = []
        for ref, b in sorted(self.imports.items(), key=lambda x: x[1]):
            mod, _dot, last = ref.rpartition(".")
            at = (1, 0, 1, 0)
            imports.append(ir.Node("Import", *at, module=mod or "global", level=0,
                                   names=[ir.Node("ImportName", *at, name=last, binding=b)]))
        body = imports + defs + inits + top
        return ir.Module("cs", self.path, body, self.bindings, self.scopes)


def lower_tree(tree, text, path, facts, shift):
    """One parsed tree (of `text`, the file with the implicit usings in front, `shift` characters long) as a
    jh_ir Module. Returns (module, lines of code that could not be lowered with why)."""
    lw = _Lowerer(tree, text, path, facts, shift)
    root = cs.scopes(tree, facts)
    if getattr(root, "error", None):
        m = ir.Module("cs", path, [], [], [ir.Scope(0, "module", None)], False, "the resolver failed: " + root.error)
        return m, []
    module = lw.run()
    return module, lw.unread_lines


def lower(source, path="<string>", facts=None):
    """The default reading of a C# file (its first `#if` variant) as a jh_ir Module."""
    text = source.decode("utf-8-sig", "replace") if isinstance(source, bytes) else source
    if text.startswith("﻿"):
        text = text[1:]
    full = PREFIX + text
    tree = cs.parse(full)
    return lower_tree(tree, full, path, facts if facts is not None else library_facts(), len(PREFIX))[0]
