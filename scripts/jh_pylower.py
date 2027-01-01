#!/usr/bin/env python3
"""Python's front end for the value-flow reading: one file's source, lowered to the tree of jh_ir.

`lower(source, path)` parses with `ast` and gives a `jh_ir.Module`. It never runs the source and never raises:
a file that cannot be read comes back with `analysed` False and the reason. `source` may be bytes, which are
decoded exactly as Python would decode the file (a byte-order mark, the `coding` line of PEP 263); text is taken
as it is.

Names are resolved here and nowhere else. Every `Name` carries the index of its variable, found by Python's own
rules: a function's names are its parameters and whatever its body binds (assignment, `for`, `with`, `except`,
`import`, `def`, `class`, `del`, a `match` capture, an assignment expression), unless `global` or `nonlocal`
says otherwise; a class body's names are not seen from the functions inside it; a comprehension has its own
names, its first iterable is read outside it, and an assignment expression inside it binds outside it; a name
that starts with two underscores inside a class is the mangled name. A name read in a class body that the body
binds only later, or only on some path, may be the class's own or the one outside: it is lowered as a
conditional expression over the two with a test nobody can read.

How Python's constructs are lowered:
  a, b = v              one Assign to a temporary, then one Assign for each name from Index(temporary, position)
                        (a starred name from a Slice); the same for `for`, `with` and comprehension targets (in a
                        comprehension the single assignments are extra clauses over a one-element list)
  a = b = v             one Assign with two targets
  x += v                Assign with `aug`
  x: T = v              Assign; the annotation goes to the variable (`Binding.annotation`), as do the annotations
                        of parameters. One that does something when it is worked out (`x: register(NAMES)`) is also
                        the body of a function that is handed to something unknown: it runs at once up to Python
                        3.13, and from 3.14 on, or when it is a text, whenever something asks for it
  assert t, m           Expr(t or m): evaluated, never a branch
  a < b < c             BoolOp("and") of two Compare; a middle operand that is more than a name is kept in a
                        temporary so that it is evaluated once
  f"..{x!r:>{w}}.."     Concat of Const and FormatValue; `%` and `.format` stay BinOp and Call
  lambda                Function with one Return; a Sequence that works out its defaults first, when there are any
                        but constants and names
  super()               Super
  import a.b.c          Import of module "a", name "*"; `import a.b.c as x` of module "a.b.c", name "*";
                        `from a.b import c as d` of module "a.b", name "c"; `from m import *` an Import with no
                        names and an UnknownStmt("star import")
  match                 Switch; a literal pattern is a test, a capture or `_` is the default, any other pattern
                        is a test nobody can read (Derived over the expressions it holds); captures are assigned
                        from Derived(subject), before the guard when there is one
  type X = ...          Assign of Unknown("type alias")
  pass, global, nonlocal   nothing
A node type this file has no place for becomes Unknown or UnknownStmt with a reason that starts "unread:", and
the reading then proves nothing about the file. EXPRS, STMTS, SILENT, UNMODELLED and STRUCTURAL below name
every node type of `ast`; a test fails when a new Python adds one.

Standard library only.
"""
import ast
import io
import tokenize
import warnings

import jh_ir
from jh_ir import Binding, Module


Node = jh_ir.Node        # (its fields are its attributes proper: reading `node.value` is a plain attribute read)


MAX_BYTES = 1_000_000        # the text of one file
MAX_NODES = 200_000          # nodes in its tree
MAX_DEPTH = 90               # nesting, not counting the left spine of a chain of operators, calls or `elif`

_BIN = {ast.Add: "+", ast.Sub: "-", ast.Mult: "*", ast.Div: "/", ast.FloorDiv: "//", ast.Mod: "%", ast.Pow: "**",
        ast.LShift: "<<", ast.RShift: ">>", ast.BitOr: "|", ast.BitXor: "^", ast.BitAnd: "&", ast.MatMult: "@"}
_UN = {ast.Not: "not", ast.USub: "-", ast.UAdd: "+", ast.Invert: "~"}
_CMP = {ast.Eq: "==", ast.NotEq: "!=", ast.Lt: "<", ast.LtE: "<=", ast.Gt: ">", ast.GtE: ">=", ast.Is: "is",
        ast.IsNot: "isnot", ast.In: "in", ast.NotIn: "notin"}
_FUNCS = (ast.FunctionDef, ast.AsyncFunctionDef)
_COMPS = (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)
_SKIP = (ast.expr_context, ast.operator, ast.boolop, ast.unaryop, ast.cmpop)
_COUNTED = (ast.boolop, ast.unaryop, ast.cmpop)

# Every node type of `ast`, by what becomes of it.
EXPRS = frozenset((
    "Constant", "Name", "Attribute", "JoinedStr", "FormattedValue", "BinOp", "BoolOp", "UnaryOp", "Compare",
    "IfExp", "Call", "Subscript", "List", "Tuple", "Set", "Dict", "ListComp", "SetComp", "GeneratorExp",
    "DictComp", "Lambda", "Await", "Starred", "NamedExpr", "Yield", "YieldFrom", "Slice"))
STMTS = frozenset((
    "Expr", "Assign", "AugAssign", "AnnAssign", "Return", "If", "For", "AsyncFor", "While", "With", "AsyncWith",
    "Try", "TryStar", "Raise", "Assert", "Delete", "Break", "Continue", "FunctionDef", "AsyncFunctionDef",
    "ClassDef", "Import", "ImportFrom", "Match", "TypeAlias"))
SILENT = frozenset(("Pass", "Global", "Nonlocal"))                      # resolved here; no statement is left
UNMODELLED = frozenset(("TemplateStr", "Interpolation"))                # their parts, then an Unknown
STRUCTURAL = frozenset((                                                # read as part of the node that holds them
    "AST", "mod", "stmt", "expr", "expr_context", "boolop", "operator", "unaryop", "cmpop", "comprehension",
    "excepthandler", "arguments", "arg", "keyword", "alias", "withitem", "match_case", "pattern", "type_ignore",
    "type_param", "slice", "Module", "Interactive", "Expression", "FunctionType", "Suite", "Load", "Store", "Del",
    "AugLoad", "AugStore", "Param", "And", "Or", "Add", "Sub", "Mult", "MatMult", "Div", "Mod", "Pow", "LShift",
    "RShift", "BitOr", "BitXor", "BitAnd", "FloorDiv", "Invert", "Not", "UAdd", "USub", "Eq", "NotEq", "Lt", "LtE",
    "Gt", "GtE", "Is", "IsNot", "In", "NotIn", "ExceptHandler", "TypeIgnore", "MatchValue", "MatchSingleton",
    "MatchSequence", "MatchMapping", "MatchClass", "MatchStar", "MatchAs", "MatchOr", "TypeVar", "ParamSpec",
    "TypeVarTuple"))
KNOWN_NODES = EXPRS | STMTS | SILENT | UNMODELLED | STRUCTURAL
_KNOWN_TYPES = frozenset(getattr(ast, _n) for _n in KNOWN_NODES if hasattr(ast, _n))


class _Refuse(Exception):
    pass


class _Sc(object):
    """One scope while lowering: its names, and what `global` and `nonlocal` say."""
    __slots__ = ("id", "kind", "parent", "ids", "globals", "nonlocals", "priv", "assigned", "gen")

    def __init__(self, sid, kind, parent, priv):
        self.id, self.kind, self.parent, self.priv = sid, kind, parent, priv
        self.ids = {}               # name -> binding index
        self.globals = set()
        self.nonlocals = set()
        self.assigned = set()       # a class body: the names bound for certain so far
        self.gen = False


def _mangle(name, priv):
    if priv is None or name[:2] != "__" or name[-2:] == "__" or "." in name:
        return name
    return "_" + priv + name


def decode(source):
    """The text of a source file as Python reads it. Raises SyntaxError, LookupError or UnicodeError when
    Python could not read it either."""
    if isinstance(source, str):
        return source[1:] if source[:1] == "﻿" else source
    source = bytes(source)
    encoding, _lines = tokenize.detect_encoding(io.BytesIO(source).readline)
    return source.decode(encoding)


class _Lower(object):
    def __init__(self):
        self.bindings = []
        self.scopes = []
        self.by_node = {}
        self.mod = self.scope("module", None, None)
        self.sc = self.mod
        self.temps = 0
        self.methods = {}           # scope of a method -> (the name of its class, the name of its first parameter)
        self.class_names = {}       # scope of a class body -> the class's name
        self.texts = {}             # an annotation written as a text that calls something -> what it says
        self.known = _KNOWN_TYPES
        self.strange = None         # a node type that is in no table (the tables are the allow-list)
        self._e = {
            ast.Constant: self.e_Constant, ast.Name: self.e_Name, ast.JoinedStr: self.e_JoinedStr,
            ast.FormattedValue: self.e_FormattedValue, ast.BoolOp: self.e_BoolOp, ast.UnaryOp: self.e_UnaryOp,
            ast.Compare: self.e_Compare, ast.IfExp: self.e_IfExp, ast.Call: self.e_Super, ast.List: self.e_Seq,
            ast.Tuple: self.e_Seq, ast.Set: self.e_Seq, ast.Dict: self.e_Dict, ast.ListComp: self.e_Comp,
            ast.SetComp: self.e_Comp, ast.GeneratorExp: self.e_Comp, ast.DictComp: self.e_Comp,
            ast.Lambda: self.e_Lambda, ast.Await: self.e_Await, ast.Starred: self.e_Starred,
            ast.NamedExpr: self.e_NamedExpr, ast.Yield: self.e_Yield, ast.YieldFrom: self.e_Yield,
            ast.Slice: self.e_Slice,
            # the four below are the spine of `expr` and never reach the table through it
            ast.Attribute: self.e_spine, ast.Subscript: self.e_spine, ast.BinOp: self.e_spine,
        }
        self._s = {
            ast.Expr: self.s_Expr, ast.Assign: self.s_Assign, ast.AugAssign: self.s_AugAssign,
            ast.AnnAssign: self.s_AnnAssign, ast.Return: self.s_Return, ast.If: self.s_If, ast.For: self.s_For,
            ast.AsyncFor: self.s_For, ast.While: self.s_While, ast.With: self.s_With, ast.AsyncWith: self.s_With,
            ast.Try: self.s_Try, ast.Raise: self.s_Raise, ast.Assert: self.s_Assert, ast.Delete: self.s_Delete,
            ast.Break: self.s_Break, ast.Continue: self.s_Break, ast.FunctionDef: self.s_FunctionDef,
            ast.AsyncFunctionDef: self.s_FunctionDef, ast.ClassDef: self.s_ClassDef, ast.Import: self.s_Import,
            ast.ImportFrom: self.s_ImportFrom, ast.Pass: self.s_nothing, ast.Global: self.s_nothing,
            ast.Nonlocal: self.s_nothing,
        }
        for name, how in (("TryStar", self.s_Try), ("Match", self.s_Match), ("TypeAlias", self.s_TypeAlias)):
            if hasattr(ast, name):
                self._s[getattr(ast, name)] = how
        for name in UNMODELLED:
            if hasattr(ast, name):
                self._e[getattr(ast, name)] = self.e_unmodelled

    # -- scopes and variables ----------------------------------------------------------------------------------

    def scope(self, kind, parent, priv):
        sc = _Sc(len(self.scopes), kind, parent, priv)
        self.scopes.append(sc)
        return sc

    def declare(self, sc, name, kind, line):
        """`name` is bound in `sc` (or where `global`/`nonlocal` there send it: those are settled in `store`)."""
        name = _mangle(name, sc.priv)
        i = sc.ids.get(name)
        if i is None:
            if kind == "local" and sc.kind == "module":
                kind = "module"
            sc.ids[name] = len(self.bindings)
            self.bindings.append(Binding(len(self.bindings), name, kind, sc.id, line or 1))
        elif line and line < self.bindings[i].line:
            b = self.bindings[i]
            b.line = line
            b.kind = "module" if kind == "local" and sc.kind == "module" else kind

    def collect(self, tree):
        """The first walk: every scope and the names each binds, and the limits on size and nesting."""
        stack = [(tree, self.mod, 0)]
        push = stack.append
        n = 0
        while stack:
            node, sc, d = stack.pop()
            n += 1
            if n > MAX_NODES:
                raise _Refuse("over a limit: more than %d tree nodes" % MAX_NODES)
            if d > MAX_DEPTH:
                raise _Refuse("over a limit: nested deeper than %d" % MAX_DEPTH)
            T = type(node)
            if T is ast.Name:
                if type(node.ctx) is not ast.Load:
                    self.declare(sc, node.id, "local", node.lineno)
                continue
            if T is ast.Constant:
                continue
            d1 = d + 1
            if T in _FUNCS or T is ast.Lambda:
                fs = self.by_node[id(node)] = self.scope("function", sc, sc.priv)
                if T is not ast.Lambda:
                    self.declare(sc, node.name, "function", node.lineno)
                    for dec in node.decorator_list:
                        push((dec, sc, d1))
                    if node.returns is not None:
                        self.hidden(node.returns, sc, d1, push)
                        push((node.returns, sc, d1))
                    for tp in getattr(node, "type_params", ()):
                        self.declare(fs, tp.name, "local", node.lineno)
                        for x in _bounds(tp):
                            push((x, sc, d1))
                a = node.args
                for dflt in a.defaults:
                    push((dflt, sc, d1))
                for dflt in a.kw_defaults:
                    if dflt is not None:
                        push((dflt, sc, d1))
                for arg in a.posonlyargs + a.args + a.kwonlyargs + [a.vararg, a.kwarg]:
                    if arg is not None:
                        self.declare(fs, arg.arg, "param", getattr(arg, "lineno", node.lineno))
                        if arg.annotation is not None:
                            self.hidden(arg.annotation, sc, d1, push)
                            push((arg.annotation, sc, d1))
                if T is ast.Lambda:
                    push((node.body, fs, d1))
                else:
                    for s in node.body:
                        push((s, fs, d1))
                continue
            if T is ast.ClassDef:
                self.declare(sc, node.name, "class", node.lineno)
                priv = node.name.lstrip("_") or None
                cs = self.by_node[id(node)] = self.scope("class", sc, priv)
                for sub in node.decorator_list + node.bases + [k.value for k in node.keywords]:
                    push((sub, sc, d1))
                for tp in getattr(node, "type_params", ()):
                    self.declare(cs, tp.name, "local", node.lineno)
                    for x in _bounds(tp):
                        push((x, sc, d1))
                for s in node.body:
                    push((s, cs, d1))
                continue
            if T in _COMPS:
                cs = self.by_node[id(node)] = self.scope("comprehension", sc, sc.priv)
                first = True
                for g in node.generators:
                    push((g.iter, sc if first else cs, d1))
                    first = False
                    push((g.target, cs, d1))
                    for test in g.ifs:
                        push((test, cs, d1))
                if T is ast.DictComp:
                    push((node.key, cs, d1))
                    push((node.value, cs, d1))
                else:
                    push((node.elt, cs, d1))
                continue
            if T is ast.NamedExpr:
                t = sc
                while t.kind == "comprehension":
                    t = t.parent
                self.declare(t, node.target.id, "local", node.lineno)
                push((node.value, sc, d1))
                continue
            if T is ast.Global:
                for name in node.names:
                    sc.globals.add(_mangle(name, sc.priv))
                    self.declare(self.mod, _mangle(name, sc.priv), "module", 0)
                continue
            if T is ast.Nonlocal:
                for name in node.names:
                    sc.nonlocals.add(_mangle(name, sc.priv))
                continue
            if T is ast.Import:
                for al in node.names:
                    self.declare(sc, al.asname or al.name.split(".")[0], "import", node.lineno)
                continue
            if T is ast.ImportFrom:
                for al in node.names:
                    if al.name != "*":
                        self.declare(sc, al.asname or al.name, "import", node.lineno)
                continue
            if T is ast.ExceptHandler:
                if node.name:
                    self.declare(sc, node.name, "catch", node.lineno)
            elif T in (ast.Yield, ast.YieldFrom):
                sc.gen = True
            elif T is ast.AnnAssign:
                self.hidden(node.annotation, sc, d1, push)
            elif T is ast.If:
                # an `elif` chain is one level, however long
                push((node.test, sc, d1))
                for s in node.body:
                    push((s, sc, d1))
                if len(node.orelse) == 1 and type(node.orelse[0]) is ast.If:
                    push((node.orelse[0], sc, d))
                else:
                    for s in node.orelse:
                        push((s, sc, d1))
                continue
            else:
                name = getattr(node, "name", None)          # MatchAs, MatchStar; a type alias's name is a Name
                if isinstance(name, str) and T.__name__ in ("MatchAs", "MatchStar"):
                    self.declare(sc, name, "local", getattr(node, "lineno", 0))
                elif T.__name__ == "MatchMapping" and node.rest:
                    self.declare(sc, node.rest, "local", getattr(node, "lineno", 0))
                elif T.__name__ == "TypeAlias":
                    for tp in getattr(node, "type_params", ()):
                        self.declare(sc, tp.name, "local", node.lineno)
            spine = None
            if T is ast.BinOp:
                spine = node.left
            elif T is ast.Attribute or T is ast.Subscript:
                spine = node.value
            elif T is ast.Call:
                spine = node.func
            for child in ast.iter_child_nodes(node):
                if isinstance(child, _SKIP):
                    if isinstance(child, _COUNTED):
                        n += 1          # (counted before there was a common tree: the limit stays where it was)
                else:
                    push((child, sc, d if child is spine else d1))

    def hidden(self, node, sc, d, push):
        """What the texts in an annotation say (`x: "list[register(NAMES)]"`), where that may call something."""
        for n in ast.walk(node):
            if type(n) is ast.Constant and type(n.value) is str and "(" in n.value and len(n.value) <= 2000:
                try:
                    with warnings.catch_warnings():
                        warnings.simplefilter("ignore")
                        said = ast.parse(n.value.strip(), mode="eval").body
                except (SyntaxError, ValueError, RecursionError, MemoryError):
                    continue
                for x in ast.walk(said):
                    if hasattr(x, "lineno"):
                        ast.copy_location(x, n)
                self.texts[id(n)] = said
                push((said, sc, d))

    def lookup(self, sc, name):
        """The variable `name` is at a place in scope `sc`; None when the file does not bind it."""
        direct = True
        while sc is not None:
            if sc.kind != "class" or direct:
                if name in sc.globals:
                    return self.mod.ids.get(name)
                if name not in sc.nonlocals and name in sc.ids:
                    return sc.ids[name]
            direct = False
            sc = sc.parent
        return None

    def temp(self, at):
        self.temps += 1
        name = "%%t%d" % self.temps
        self.bindings.append(Binding(len(self.bindings), name, "temp", self.sc.id, at[0]))
        return name, len(self.bindings) - 1

    # -- nodes -------------------------------------------------------------------------------------------------

    def at(self, node, fallback=(1, 0, 1, 0)):
        try:
            line, col, end_line, end_col = node.lineno, node.col_offset, node.end_lineno, node.end_col_offset
            if line and col >= 0 and (end_line > line or (end_line == line and end_col >= col)):
                return (line, col, end_line, end_col)
        except (AttributeError, TypeError):
            pass
        line = getattr(node, "lineno", None)
        if not line:
            return fallback
        col = getattr(node, "col_offset", 0) or 0
        end_line = getattr(node, "end_lineno", None) or line
        end_col = getattr(node, "end_col_offset", None)
        if end_col is None or (end_line, end_col) < (line, col):
            end_line, end_col = line, col
        return (line, col, end_line, end_col)

    def name(self, ident, binding, at):
        return Node("Name", *at, id=ident, binding=binding)

    def const(self, value, typ, at):
        return Node("Const", *at, value=value, type=typ)

    def load(self, ident, at):
        sc = self.sc
        ident = _mangle(ident, sc.priv)
        if (sc.kind == "class" and ident in sc.ids and ident not in sc.assigned and ident not in sc.globals
                and ident not in sc.nonlocals):
            # bound somewhere in this class body, but perhaps not yet: Python then reads the name outside
            return Node("Cond", *at, test=Node("Unknown", *at, why="whether the class body has bound the name"),
                        body=self.name(ident, sc.ids[ident], at),
                        orelse=self.name(ident, self.lookup(sc.parent, ident) if sc.parent else None, at))
        return self.name(ident, self.lookup(sc, ident), at)

    def store(self, ident, at):
        ident = _mangle(ident, self.sc.priv)
        return self.name(ident, self.lookup(self.sc, ident), at)

    # -- expressions -------------------------------------------------------------------------------------------

    def expr(self, node):
        """Lower one expression. The left spine (a.b(c)[d] + e + f ...) is walked without recursion."""
        chain = []
        while True:
            T = type(node)
            if T is ast.Attribute or T is ast.Subscript:
                chain.append(node)
                node = node.value
            elif T is ast.Call and not self.is_super(node):
                chain.append(node)
                node = node.func
            elif T is ast.BinOp:
                chain.append(node)
                node = node.left
            else:
                break
        how = self._e.get(type(node))
        if type(node) not in self.known:
            self.strange = type(node).__name__
        out = how(node) if how is not None else self.unread(node)
        while chain:
            node = chain.pop()
            T = type(node)
            at = self.at(node, (out.line, out.col, out.end_line, out.end_col))
            if T not in self.known:
                self.strange = T.__name__
            if T is ast.Attribute:
                out = Node("Member", *at, obj=out, name=_mangle(node.attr, self.sc.priv), optional=False)
            elif T is ast.Call:
                out = Node("Call", *at, func=out, args=self.args(node), new=False, optional=False)
            elif T is ast.Subscript:
                out = self.subscript(node, out, at)
            else:
                op = _BIN.get(type(node.op))
                right = self.expr(node.right)
                if op is None:
                    out = Node("Derived", *at, sources=[out, right], why="unread: operator")
                else:
                    out = Node("BinOp", *at, op=op, left=out, right=right)
        return out

    def unread(self, node):
        """A node type with no place here: what it holds is still evaluated, what it makes is not known. The
        reason starts with "unread", which ends every proof in the file."""
        at = self.at(node)
        why = "unread: " + type(node).__name__
        sources = [self.expr(c) for c in _nearest(node, ast.expr)]
        if sources:
            return Node("Derived", *at, sources=sources, why=why)
        return Node("Unknown", *at, why=why)

    def e_spine(self, node):        # pragma: no cover  (only through `expr`)
        return self.expr(node)

    def is_super(self, node):
        f = node.func
        if not (type(f) is ast.Name and f.id == "super" and not node.keywords
                and self.lookup(self.sc, "super") is None):
            return False
        if not node.args:
            return True
        # `super(C, self)` in a method of class C, with its own first parameter: the same as `super()`
        got = self.methods.get(self.sc.id)
        if got is None or len(node.args) != 2 or not all(type(a) is ast.Name for a in node.args):
            return False
        first = self.lookup(self.sc, node.args[1].id)
        return (node.args[0].id == got[0] and node.args[1].id == got[1] and first is not None
                and self.bindings[first].kind == "param" and self.bindings[first].scope == self.sc.id)

    def e_Super(self, node):
        return Node("Super", *self.at(node))

    def args(self, node):
        out = []
        for a in node.args:
            if type(a) is ast.Starred:
                out.append(Node("Arg", *self.at(a), value=self.expr(a.value), name=None, spread="*"))
            else:
                v = self.expr(a)
                out.append(Node("Arg", v.line, v.col, v.end_line, v.end_col, value=v, name=None, spread=""))
        for k in node.keywords:
            v = self.expr(k.value)
            at = self.at(k, (v.line, v.col, v.end_line, v.end_col))
            if k.arg is None:
                out.append(Node("Arg", *at, value=v, name=None, spread="**"))
            else:
                out.append(Node("Arg", *at, value=v, name=_mangle(k.arg, self.sc.priv), spread=""))
        return out

    def subscript(self, node, obj, at):
        s = node.slice
        if type(s).__name__ == "Index":         # Python 3.8 trees only
            s = s.value
        if type(s) is ast.Slice:
            return Node("Slice", *at, obj=obj, lower=self.opt(s.lower), upper=self.opt(s.upper),
                        step=self.opt(s.step))
        return Node("Index", *at, obj=obj, key=self.expr(s), optional=False)

    def opt(self, node):
        return None if node is None else self.expr(node)

    def e_Slice(self, node):
        # a slice that is one of several subscripts: a[1:2, 3]
        parts = [self.expr(p) for p in (node.lower, node.upper, node.step) if p is not None]
        return Node("Derived", *self.at(node), sources=parts, why="slice")

    def e_Constant(self, node):
        v = node.value
        at = self.at(node)
        if isinstance(v, str):
            return self.const(v, "str", at)
        if isinstance(v, bytes):
            return self.const(v.decode("latin-1"), "bytes", at)
        if isinstance(v, bool):
            return self.const(v, "bool", at)
        if v is None:
            return self.const(None, "null", at)
        if isinstance(v, (int, float)):
            return self.const(v, "num", at)
        if isinstance(v, complex):
            return self.const(None, "num", at)
        return Node("Unknown", *at, why="ellipsis")

    def e_Name(self, node):
        return self.load(node.id, self.at(node))

    def e_JoinedStr(self, node):
        return Node("Concat", *self.at(node), parts=[self.expr(v) for v in node.values])

    def e_FormattedValue(self, node):
        conv = node.conversion
        return Node("FormatValue", *self.at(node), value=self.expr(node.value),
                    conversion=chr(conv) if isinstance(conv, int) and conv > 0 else None,
                    spec=self.opt(node.format_spec))

    def e_unmodelled(self, node):
        # a template string, or one of its fields: what it holds is evaluated, what it makes is not read
        at = self.at(node)
        parts = [self.expr(c) for c in ast.iter_child_nodes(node)
                 if isinstance(c, ast.expr) and type(c) is not ast.Constant]
        parts.append(Node("Unknown", *at, why="template string"))
        return Node("Sequence", *at, exprs=parts)

    def e_BoolOp(self, node):
        return Node("BoolOp", *self.at(node), op="and" if type(node.op) is ast.And else "or",
                    values=[self.expr(v) for v in node.values])

    def e_UnaryOp(self, node):
        return Node("UnaryOp", *self.at(node), op=_UN.get(type(node.op), "?"), operand=self.expr(node.operand))

    def e_Compare(self, node):
        at = self.at(node)
        left = self.expr(node.left)
        parts = []
        last = len(node.ops) - 1
        for i, op in enumerate(node.ops):
            right_node = node.comparators[i]
            right = self.expr(right_node)
            following = None
            if i < last:
                if right.kind in ("Name", "Const"):
                    following = self.expr(right_node)
                else:                               # evaluated once, read twice
                    rat = (right.line, right.col, right.end_line, right.end_col)
                    tname, tid = self.temp(rat)
                    right = Node("AssignExpr", *rat, target=self.name(tname, tid, rat), value=right, aug=None)
                    following = self.name(tname, tid, rat)
            parts.append(Node("Compare", *at, op=_CMP.get(type(op), "?"), left=left, right=right))
            left = following
        return parts[0] if len(parts) == 1 else Node("BoolOp", *at, op="and", values=parts)

    def e_IfExp(self, node):
        return Node("Cond", *self.at(node), test=self.expr(node.test), body=self.expr(node.body),
                    orelse=self.expr(node.orelse))

    def e_Starred(self, node):
        return Node("Spread", *self.at(node), value=self.expr(node.value))

    def e_Seq(self, node):
        kind = "List" if type(node) is ast.List else "Tuple" if type(node) is ast.Tuple else "Set"
        return Node(kind, *self.at(node), elts=[self.expr(e) for e in node.elts])

    def e_Dict(self, node):
        entries = []
        for k, v in zip(node.keys, node.values):
            value = self.expr(v)
            at = (value.line, value.col, value.end_line, value.end_col)
            if k is None:
                entries.append(Node("Entry", *at, key=None, value=value, spread=True))
            else:
                key = self.expr(k)
                entries.append(Node("Entry", key.line, key.col, at[2], at[3], key=key, value=value, spread=False))
        return Node("Dict", *self.at(node), entries=entries)

    def e_Await(self, node):
        return Node("Await", *self.at(node), value=self.expr(node.value))

    def e_Yield(self, node):
        return Node("Yield", *self.at(node), value=self.opt(node.value), delegate=type(node) is ast.YieldFrom)

    def e_NamedExpr(self, node):
        at = self.at(node)
        saved = self.sc
        while self.sc.kind == "comprehension":      # it binds outside the comprehension
            self.sc = self.sc.parent
        target = self.store(node.target.id, self.at(node.target, at))
        self.sc = saved
        return Node("AssignExpr", *at, target=target, value=self.expr(node.value), aug=None)

    def e_Lambda(self, node):
        at = self.at(node)
        fs = self.by_node[id(node)]
        params = self.params(node.args, fs, at)
        saved = self.sc
        self.sc = fs
        value = self.expr(node.body)
        self.sc = saved
        body = [Node("Return", value.line, value.col, value.end_line, value.end_col, value=value)]
        made = Node("Function", *at, name=None, params=params, body=body, is_async=False, generator=fs.gen,
                    arrow=False, decorators=[], scope=fs.id)
        first = [p.default for p in params if p.default is not None and p.default.kind not in ("Const", "Name")]
        return Node("Sequence", *at, exprs=first + [made]) if first else made

    def e_Comp(self, node):
        at = self.at(node)
        cs = self.by_node[id(node)]
        outer = self.sc
        clauses = []
        first = True
        for g in node.generators:
            self.sc = outer if first else cs
            it = self.expr(g.iter)
            first = False
            self.sc = cs
            cat = (it.line, it.col, it.end_line, it.end_col)
            target, more = self.target(g.target, cat)
            ifs = [self.expr(t) for t in g.ifs]
            clauses.append(Node("Clause", *cat, target=target, iter=it, ifs=[], is_async=bool(g.is_async)))
            for st in more:                         # the single assignments of an unpacked target
                if st.kind != "Assign":
                    continue
                one = Node("List", st.line, st.col, st.end_line, st.end_col, elts=[st.value])
                clauses.append(Node("Clause", st.line, st.col, st.end_line, st.end_col, target=st.targets[0],
                                    iter=one, ifs=[], is_async=False))
            clauses[-1].f["ifs"] = ifs
        form = {ast.ListComp: "list", ast.SetComp: "set", ast.DictComp: "dict", ast.GeneratorExp: "gen"}[type(node)]
        if form == "dict":
            key, elt = self.expr(node.key), self.expr(node.value)
        else:
            key, elt = None, self.expr(node.elt)
        self.sc = outer
        return Node("Comprehension", *at, form=form, elt=elt, key=key, clauses=clauses, scope=cs.id)

    # -- targets -----------------------------------------------------------------------------------------------

    def target(self, node, at):
        """(target, the single assignments that unpack it). `at` places what has no place of its own."""
        T = type(node)
        at = self.at(node, at)
        if T is ast.Name:
            return self.store(node.id, at), []
        if T is ast.Attribute:
            return Node("Member", *at, obj=self.expr(node.value), name=_mangle(node.attr, self.sc.priv),
                        optional=False), []
        if T is ast.Subscript:
            got = self.subscript(node, self.expr(node.value), at)
            if got.kind == "Slice":
                parts = [p for p in (got.lower, got.upper, got.step) if p is not None]
                got = Node("Index", *at, obj=got.obj, key=Node("Derived", *at, sources=parts, why="slice"),
                           optional=False)
            return got, []
        if T is ast.Starred:
            return self.target(node.value, at)
        tname, tid = self.temp(at)
        more = []
        if T is ast.Tuple or T is ast.List:
            n = len(node.elts)
            star = None
            for i, e in enumerate(node.elts):
                if type(e) is ast.Starred:
                    star = i
            for i, e in enumerate(node.elts):
                eat = self.at(e, at)
                base = self.name(tname, tid, eat)
                if star is None or i < star:
                    value = Node("Index", *eat, obj=base, key=self.const(i, "num", eat), optional=False)
                elif i == star:
                    upper = self.const(i - n + 1, "num", eat) if i < n - 1 else None
                    value = Node("Slice", *eat, obj=base, lower=self.const(i, "num", eat), upper=upper, step=None)
                else:
                    value = Node("Index", *eat, obj=base, key=self.const(i - n, "num", eat), optional=False)
                sub, deeper = self.target(e, eat)
                more.append(Node("Assign", *eat, targets=[sub], value=value, aug=None, decl=None))
                more.extend(deeper)
        else:
            more.append(Node("UnknownStmt", *at, why="unread: target " + T.__name__))
        return self.name(tname, tid, at), more

    # -- statements --------------------------------------------------------------------------------------------

    def block(self, stmts):
        out = []
        for s in stmts:
            self.stmt(s, out)
        return out

    def stmt(self, node, out):
        how = self._s.get(type(node))
        if type(node) not in self.known:
            self.strange = type(node).__name__
        if how is None:
            # no place for it: what it evaluates and the statements it holds are read, in the order of the text
            at = self.at(node)
            why = "unread: " + type(node).__name__
            held = [self.expr(c) for c in _nearest(node, ast.expr)]
            if held:
                out.append(Node("Expr", *at, value=Node("Derived", *at, sources=held, why=why)))
            for c in _nearest(node, ast.stmt):
                self.stmt(c, out)
            out.append(Node("UnknownStmt", *at, why=why))
        else:
            how(node, out)

    def s_nothing(self, node, out):
        pass

    def s_Expr(self, node, out):
        out.append(Node("Expr", *self.at(node), value=self.expr(node.value)))

    def s_Assign(self, node, out):
        at = self.at(node)
        value = self.expr(node.value)
        targets, more = [], []
        for t in node.targets:
            got, m = self.target(t, at)
            targets.append(got)
            more.extend(m)
        out.append(Node("Assign", *at, targets=targets, value=value, aug=None, decl=None))
        out.extend(more)

    def s_AugAssign(self, node, out):
        at = self.at(node)
        value = self.expr(node.value)
        target, more = self.target(node.target, at)
        out.append(Node("Assign", *at, targets=[target], value=value, aug=_BIN.get(type(node.op), "?"), decl=None))
        out.extend(more)

    def s_AnnAssign(self, node, out):
        at = self.at(node)
        note = self.expr(node.annotation)
        value = self.opt(node.value)
        t = node.target
        if type(t) is ast.Name:
            got = self.store(t.id, self.at(t, at))
            # (a name in parentheses, `(x): int = 1`, is not declared: Python keeps no annotation for it)
            if got.binding is not None and self.bindings[got.binding].annotation is None and node.simple:
                self.bindings[got.binding].annotation = note
            if value is not None:
                out.append(Node("Assign", *at, targets=[got], value=value, aug=None, decl=None))
        elif value is not None:
            got, more = self.target(t, at)
            out.append(Node("Assign", *at, targets=[got], value=value, aug=None, decl=None))
            out.extend(more)
        elif type(t) in (ast.Attribute, ast.Subscript):
            out.append(Node("Expr", *at, value=self.expr(t.value)))
        self.worked_out([(node.annotation, note)], out)

    def acts(self, node, given=False):
        """May working out an annotation do more than give a type? It may call something, bind a name, or hand a variable to
        what reads an index (`given`: the node stands in one)."""
        plain = ("import", "class", "function")
        while type(node) in (ast.BinOp, ast.Attribute, ast.Subscript):     # (a chain, without recursion)
            T = type(node)
            if T is ast.BinOp:
                if self.acts(node.right, True):
                    return True
                node, given = node.left, True
            else:
                if T is ast.Subscript and self.acts(node.slice, True):
                    return True
                # (what is read of a class of the file, or of an object, may be its own to answer)
                node, given, plain = node.value, True, ("import",)
        T = type(node)
        if T is ast.Constant:
            return id(node) in self.texts
        if T is ast.Name:
            b = self.lookup(self.sc, _mangle(node.id, self.sc.priv)) if given else None
            return b is not None and self.bindings[b].kind not in plain
        if T is ast.Tuple or T is ast.List:
            return any(self.acts(x, given) for x in node.elts)
        if T is ast.Starred or T is ast.UnaryOp:
            return self.acts(node.value if T is ast.Starred else node.operand, given)
        return True

    def worked_out(self, notes, out):
        """The annotations of `notes`, each with its lowered form (or None), that do something when they are worked out."""
        body = []
        for node, note in notes:
            if self.acts(node):
                said = [self.expr(self.texts[id(n)]) for n in ast.walk(node) if id(n) in self.texts]
                for x in [self.expr(node) if note is None else note] + said:
                    body.append(Node("Expr", x.line, x.col, x.end_line, x.end_col, value=x))
        if body:
            at = (body[0].line, body[0].col, body[0].end_line, body[0].end_col)
            asked = Node("Function", *at, name=None, params=[], body=body, is_async=False, generator=False, arrow=False,
                         decorators=[], scope=self.scope("function", self.sc, self.sc.priv).id)
            call = Node("Call", *at, func=Node("Unknown", *at, why="annotation"), new=False, optional=False,
                        args=[Node("Arg", *at, value=asked, name=None, spread="")])
            out.append(Node("Expr", *at, value=call))

    def s_Return(self, node, out):
        out.append(Node("Return", *self.at(node), value=self.opt(node.value)))

    def s_Raise(self, node, out):
        out.append(Node("Raise", *self.at(node), value=self.opt(node.exc), cause=self.opt(node.cause)))

    def s_Break(self, node, out):
        out.append(Node("Break" if type(node) is ast.Break else "Continue", *self.at(node), label=None))

    def s_Assert(self, node, out):
        at = self.at(node)
        test = self.expr(node.test)
        if node.msg is not None:        # the message is evaluated only when the test fails
            test = Node("BoolOp", *at, op="or", values=[test, self.expr(node.msg)])
        out.append(Node("Expr", *at, value=test))

    def s_Delete(self, node, out):
        at = self.at(node)
        targets = []
        for t in node.targets:
            for one in (t.elts if type(t) in (ast.Tuple, ast.List) else [t]):
                if type(one) is ast.Name:
                    targets.append(self.store(one.id, self.at(one, at)))
                else:
                    targets.append(self.expr(one))
        out.append(Node("Delete", *at, targets=targets))

    def s_If(self, node, out):
        first = last = None
        while True:                     # an `elif` chain, without recursion
            one = Node("If", *self.at(node), test=self.expr(node.test), body=self.block(node.body), orelse=[])
            if last is None:
                first = one
            else:
                last.f["orelse"] = [one]
            last = one
            if len(node.orelse) == 1 and type(node.orelse[0]) is ast.If:
                node = node.orelse[0]
                continue
            last.f["orelse"] = self.block(node.orelse)
            break
        out.append(first)

    def s_While(self, node, out):
        out.append(Node("While", *self.at(node), test=self.expr(node.test), body=self.block(node.body),
                        orelse=self.block(node.orelse), post_test=False, update=[]))

    def s_For(self, node, out):
        at = self.at(node)
        it = self.expr(node.iter)
        target, more = self.target(node.target, at)
        out.append(Node("For", *at, target=target, iter=it, body=more + self.block(node.body),
                        orelse=self.block(node.orelse), form="await" if type(node) is ast.AsyncFor else "each"))

    def s_With(self, node, out):
        at = self.at(node)
        is_async = type(node) is ast.AsyncWith
        segs = []                       # a new With after each item whose target is unpacked
        cur = []
        for item in node.items:
            ctx = self.expr(item.context_expr)
            cat = (ctx.line, ctx.col, ctx.end_line, ctx.end_col)
            target, more = (None, []) if item.optional_vars is None else self.target(item.optional_vars, cat)
            cur.append(Node("WithItem", *cat, context=ctx, target=target))
            if more:
                segs.append((cur, more))
                cur = []
        if cur:
            segs.append((cur, []))
        body = self.block(node.body)
        for items, more in reversed(segs):
            body = [Node("With", *at, items=items, body=more + body, is_async=is_async)]
        out.extend(body)

    def s_Try(self, node, out):
        at = self.at(node)
        body = self.block(node.body)
        handlers = []
        for h in node.handlers:
            hat = self.at(h, at)
            binding = self.lookup(self.sc, _mangle(h.name, self.sc.priv)) if h.name else None
            handlers.append(Node("Handler", *hat, type=self.opt(h.type), binding=binding, body=self.block(h.body)))
        out.append(Node("Try", *at, body=body, handlers=handlers, orelse=self.block(node.orelse),
                        final=self.block(node.finalbody)))

    def params(self, a, fs, at, notes=None):
        out = []

        def one(arg, default, form):
            pat = self.at(arg, at)
            b = fs.ids[_mangle(arg.arg, fs.priv)]
            if arg.annotation is not None and self.bindings[b].annotation is None:
                self.bindings[b].annotation = self.expr(arg.annotation)
                notes.append((arg.annotation, self.bindings[b].annotation))
            out.append(Node("Param", *pat, binding=b, default=self.opt(default), form=form))
        plain = a.posonlyargs + a.args
        pad = [None] * (len(plain) - len(a.defaults)) + list(a.defaults)
        for i, arg in enumerate(plain):
            one(arg, pad[i], "posonly" if i < len(a.posonlyargs) else "plain")
        if a.vararg is not None:
            one(a.vararg, None, "star")
        for arg, default in zip(a.kwonlyargs, a.kw_defaults):
            one(arg, default, "kwonly")
        if a.kwarg is not None:
            one(a.kwarg, None, "starstar")
        return out

    def s_FunctionDef(self, node, out):
        at = self.at(node)
        decorators = [self.expr(d) for d in node.decorator_list]
        fs = self.by_node[id(node)]
        notes = [(x, None) for tp in getattr(node, "type_params", ()) for x in _bounds(tp)]
        params = self.params(node.args, fs, at, notes)
        if node.returns is not None:
            notes.append((node.returns, None))
        if notes:
            self.worked_out(notes, out)
        saved = self.sc
        pos = list(getattr(node.args, "posonlyargs", ())) + node.args.args
        if saved.kind == "class" and saved.id in self.class_names and pos:
            self.methods[fs.id] = (self.class_names[saved.id], pos[0].arg)
        self.sc = fs
        body = self.block(node.body)
        self.sc = saved
        fn = Node("Function", *at, name=_mangle(node.name, saved.priv), params=params, body=body,
                  is_async=type(node) is ast.AsyncFunctionDef, generator=fs.gen, arrow=False,
                  decorators=decorators, scope=fs.id)
        self.define(node.name, fn, at, out)

    def define(self, ident, value, at, out):
        binding = self.store(ident, at).binding
        if binding is None:             # pragma: no cover  (every def was declared in the first walk)
            out.append(Node("UnknownStmt", *at, why="unread: definition of an unbound name"))
        else:
            out.append(Node("Def", *at, binding=binding, value=value))

    def s_ClassDef(self, node, out):
        at = self.at(node)
        decorators = [self.expr(d) for d in node.decorator_list]
        bases = []
        for b in node.bases:
            if type(b) is ast.Starred:
                bases.append(Node("Arg", *self.at(b, at), value=self.expr(b.value), name=None, spread="*"))
            else:
                v = self.expr(b)
                bases.append(Node("Arg", v.line, v.col, v.end_line, v.end_col, value=v, name=None, spread=""))
        for k in node.keywords:
            v = self.expr(k.value)
            bases.append(Node("Arg", v.line, v.col, v.end_line, v.end_col, value=v, name=k.arg,
                              spread="" if k.arg else "**"))
        cs = self.by_node[id(node)]
        self.class_names[cs.id] = node.name
        self.worked_out([(x, None) for tp in getattr(node, "type_params", ()) for x in _bounds(tp)], out)
        saved = self.sc
        self.sc = cs
        body = []
        for s in node.body:
            self.stmt(s, body)
            self.settled(cs, s)
        self.sc = saved
        cl = Node("Class", *at, name=_mangle(node.name, saved.priv), bases=bases, body=body, decorators=decorators,
                  scope=cs.id)
        self.define(node.name, cl, at, out)

    def settled(self, cs, s):
        """A statement at the top of a class body has run: the names it binds for certain."""
        T = type(s)
        names = []
        if T is ast.Assign:
            names = [t.id for t in s.targets if type(t) is ast.Name]
        elif T is ast.AnnAssign:
            names = [s.target.id] if s.value is not None and type(s.target) is ast.Name else []
        elif T in _FUNCS or T is ast.ClassDef:
            names = [s.name]
        elif T is ast.Import:
            names = [al.asname or al.name.split(".")[0] for al in s.names]
        elif T is ast.ImportFrom:
            names = [al.asname or al.name for al in s.names if al.name != "*"]
        elif T is ast.Delete:
            for t in s.targets:
                if type(t) is ast.Name:
                    cs.assigned.discard(_mangle(t.id, cs.priv))
        for name in names:
            cs.assigned.add(_mangle(name, cs.priv))

    def s_Import(self, node, out):
        at = self.at(node)
        for al in node.names:
            aat = self.at(al, at)
            if al.asname:
                module, bound = al.name, al.asname
            else:
                module = bound = al.name.split(".")[0]
            binding = self.store(bound, aat).binding
            names = [] if binding is None else [Node("ImportName", *aat, name="*", binding=binding)]
            out.append(Node("Import", *aat, module=module, level=0, names=names))

    def s_ImportFrom(self, node, out):
        at = self.at(node)
        names = []
        star = False
        for al in node.names:
            if al.name == "*":
                star = True
                continue
            binding = self.store(al.asname or al.name, self.at(al, at)).binding
            if binding is not None:
                names.append(Node("ImportName", *self.at(al, at), name=al.name, binding=binding))
        out.append(Node("Import", *at, module=node.module or "", level=node.level or 0, names=names))
        if star:
            out.append(Node("UnknownStmt", *at, why="star import"))

    def s_TypeAlias(self, node, out):
        at = self.at(node)
        target, more = self.target(node.name, at)
        out.append(Node("Assign", *at, targets=[target], value=Node("Unknown", *at, why="type alias"), aug=None,
                        decl=None))
        out.extend(more)
        self.worked_out([(node.value, None)] + [(x, None) for tp in node.type_params for x in _bounds(tp)], out)

    def s_Match(self, node, out):
        at = self.at(node)
        subject = self.expr(node.subject)
        sat = (subject.line, subject.col, subject.end_line, subject.end_col)
        if subject.kind != "Name":
            tname, tid = self.temp(sat)
            out.append(Node("Assign", *sat, targets=[self.name(tname, tid, sat)], value=subject, aug=None,
                            decl=None))
            subject = self.name(tname, tid, sat)
        cases = []
        for case in node.cases:
            cat = self.at(case.pattern, at)
            tests, captures = self.pattern(case.pattern, cat)
            assigns = []
            for ident in captures:
                again = self.name(subject.id, subject.binding, cat)
                assigns.append((self.store(ident, cat), Node("Derived", *cat, sources=[again], why="match capture")))
            guard = self.opt(case.guard)
            body = []
            if guard is not None and assigns:
                steps = [Node("AssignExpr", *cat, target=t, value=v, aug=None) for t, v in assigns]
                guard = Node("Sequence", *cat, exprs=steps + [guard])
            else:
                body = [Node("Assign", *cat, targets=[t], value=v, aug=None, decl=None) for t, v in assigns]
            cases.append(Node("Case", *cat, tests=tests, guard=guard, body=body + self.block(case.body),
                              falls=False))
        out.append(Node("Switch", *at, subject=subject, cases=cases))

    def pattern(self, pat, at):
        """(tests, captured names). No test: the pattern takes anything."""
        captures = []
        held = []                       # the expressions inside a pattern that is not read
        literal = True
        stack = [pat]
        tests = []
        top_or = pat.patterns if type(pat).__name__ == "MatchOr" else [pat]
        catch_all = False
        for alt in top_or:
            T = type(alt).__name__
            inner = alt
            while T == "MatchAs" and inner.pattern is not None:
                inner = inner.pattern
                T = type(inner).__name__
            if T == "MatchAs":
                catch_all = True
            elif T == "MatchValue":
                tests.append(self.expr(inner.value))
            elif T == "MatchSingleton":
                v = inner.value
                tests.append(self.const(v, "null" if v is None else "bool", at))
            else:
                literal = False
        while stack:
            p = stack.pop()
            T = type(p).__name__
            if T in ("MatchAs", "MatchStar") and p.name:
                captures.append(p.name)
            if T == "MatchMapping" and p.rest:
                captures.append(p.rest)
            for child in ast.iter_child_nodes(p):
                if isinstance(child, ast.expr):
                    if not literal:
                        held.append(self.expr(child))
                else:
                    stack.append(child)
        if catch_all:
            return [], captures
        if not literal:
            return [Node("Derived", *at, sources=held, why="pattern")], captures
        return tests, captures


def _nearest(node, cls):
    """The nearest nodes of one sort (expressions or statements) under `node`, in the order of the text."""
    out = []
    todo = list(ast.iter_child_nodes(node))
    todo.reverse()
    while todo:
        c = todo.pop()
        if isinstance(c, cls):
            out.append(c)
        elif not isinstance(c, (ast.expr, ast.stmt)):
            more = list(ast.iter_child_nodes(c))
            more.reverse()
            todo.extend(more)
    return out


def _bounds(tp):
    """The expressions a type parameter holds: `T: int = str`."""
    return [x for x in (getattr(tp, "bound", None), getattr(tp, "default_value", None)) if x is not None]


def lower_expr(text):
    """One expression written as text (an annotation in quotes) as a tree, or None when it is not one. It is
    read as if it stood alone in a file that binds nothing, so none of its names has a variable."""
    try:
        if not isinstance(text, str) or len(text) > 2000:
            return None
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            tree = ast.parse(text, mode="eval")
        stmt = ast.copy_location(ast.Expr(value=tree.body), tree.body)
        low = _Lower()
        low.collect(ast.Module(body=[stmt], type_ignores=[]))
        body = low.block([stmt])
        return body[0].value if len(body) == 1 and body[0].kind == "Expr" else None
    except Exception:           # noqa: BLE001  (text nobody can read is no annotation)
        return None


def lower(source, path=""):
    """One Python file as a `jh_ir.Module`. Never raises and never runs the source."""
    def refused(reason):
        return Module("python", path, [], [], [jh_ir.Scope(0, "module", None)], False, reason)
    try:
        if not isinstance(source, (str, bytes, bytearray)):
            return refused("not text")
        if len(source) > MAX_BYTES or (isinstance(source, str) and len(source.encode("utf-8", "replace")) > MAX_BYTES):
            return refused("over a limit: more than %d bytes" % MAX_BYTES)
        try:
            text = decode(source)
        except (SyntaxError, LookupError, UnicodeError, ValueError):
            return refused("syntax error: not text Python can decode")
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                tree = ast.parse(text, filename="<jh_flow>")
        except SyntaxError as e:
            return refused("syntax error: line %s" % (e.lineno,))
        except ValueError:
            return refused("syntax error: not text Python can parse")
        except (RecursionError, MemoryError):   # the parser's own stack: very deep nesting
            return refused("over a limit: too deep for Python's parser")
        low = _Lower()
        low.collect(tree)
        body = low.block(tree.body)
        if low.strange is not None:
            # a type the tables do not name was met: it was read as its fields say, and no proof is kept
            body.append(Node("UnknownStmt", 1, 0, 1, 0, why="unread: " + low.strange))
        scopes = [jh_ir.Scope(s.id, s.kind, None if s.parent is None else s.parent.id) for s in low.scopes]
        return Module("python", path, body, low.bindings, scopes)
    except _Refuse as e:
        return refused(str(e))
    except RecursionError:
        return refused("over a limit: nested too deep (recursion)")
    except MemoryError:
        return refused("over a limit: memory")
    except Exception as e:      # noqa: BLE001  (the contract: an internal error is a reason, never a raise)
        return refused("internal: %s: %s" % (type(e).__name__, str(e)[:200]))
