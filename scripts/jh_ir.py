#!/usr/bin/env python3
"""One tree for every language the value-flow reading understands.

A front end (one per language) parses a source file, resolves every name to its binding and lowers the file to the
nodes below. The flow reading then works on this tree only and needs to know nothing about a language's scoping,
hoisting or syntax. Rules a front end must keep:

* Resolve names. Every `Name` carries `binding`: an index into `Module.bindings`, or None for a name the file does
  not bind (a language builtin or global such as `eval`, `print`, `process`, `require`). Scoping rules (hoisting,
  class bodies, comprehensions, `global`/`nonlocal`, block scope, shadowing, private-name mangling) are the front
  end's job; two names with one binding index are the same variable, and never otherwise.
* Lower, do not guess. Destructuring becomes single assignments from a temporary; a C-style `for` becomes its
  initialiser followed by a `While`; chained comparisons become `BoolOp("and")`; `x += y` is `Assign` with `aug`;
  `i++` is an `AssignExpr` with `aug`. A chained assignment `a = b = v` stays ONE `Assign` with two targets, so the
  reading can see that both names hold the same object.
* When a construct's meaning is not modelled, say so: `Derived(sources)` for a value computed in some unmodelled
  way from other values, `Unknown` for a statement or expression that could not be read at all. Never drop an
  expression that is evaluated, and never invent structure the source does not have.
* Every node carries its place in the source: line and end_line count from 1, col and end_col from 0.
* A statement that only checks and can be compiled away (Python `assert`) is lowered as the evaluation of its
  test (`Expr`), never as a branch: the reading must not take it for a guard.
* An import of everything (`from m import *`) is `Import` with no names followed by `UnknownStmt`: any name the
  file does not bind may come from it.

Standard library only. This module holds the node table, a checker and a JSON form; it runs nothing.
"""
import json
from typing import Any, Dict, Iterator, List, Optional

# field type words: expr, stmt, target (Name | Member | Index), str, int, bool, value (str|int|float|bool|None),
# a kind name in capitals-first form (a node of exactly that kind); "[x]" a list of x; "x?" may be None.
EXPR: Dict[str, Dict[str, str]] = {
    "Const": {"value": "value", "type": "str"},        # type: str bytes num bool null undefined regex
    "Name": {"id": "str", "binding": "int?"},
    "This": {},                                          # `self` is an ordinary parameter in Python, not This
    "Super": {},
    "Member": {"obj": "expr", "name": "str", "optional": "bool"},
    "Index": {"obj": "expr", "key": "expr", "optional": "bool"},
    "Slice": {"obj": "expr", "lower": "expr?", "upper": "expr?", "step": "expr?"},
    "Call": {"func": "expr", "args": "[Arg]", "new": "bool", "optional": "bool"},
    "Concat": {"parts": "[expr]"},                     # text the syntax says is built: f-string, template literal
    "FormatValue": {"value": "expr", "conversion": "str?", "spec": "expr?"},   # a part of a Concat (f-string field)
    "TaggedTemplate": {"tag": "expr", "quasis": "[str]", "values": "[expr]"},
    "BinOp": {"op": "str", "left": "expr", "right": "expr"},
    "UnaryOp": {"op": "str", "operand": "expr"},       # not - + ~ typeof void delete
    "BoolOp": {"op": "str", "values": "[expr]"},       # and or ?? default (value unless missing, else the default)
    "Compare": {"op": "str", "left": "expr", "right": "expr"},   # == != < <= > >= is isnot in notin === !== instanceof
    "Cond": {"test": "expr", "body": "expr", "orelse": "expr"},
    "List": {"elts": "[expr]"}, "Tuple": {"elts": "[expr]"}, "Set": {"elts": "[expr]"},
    "Dict": {"entries": "[Entry]"},
    "Spread": {"value": "expr"},                       # inside List/Tuple/Set elts
    "Function": {"name": "str?", "params": "[Param]", "body": "[stmt]", "is_async": "bool", "generator": "bool",
                 "arrow": "bool", "decorators": "[expr]", "scope": "int"},
    "Class": {"name": "str?", "bases": "[Arg]", "body": "[stmt]", "decorators": "[expr]", "scope": "int"},
    "Await": {"value": "expr"},
    "Yield": {"value": "expr?", "delegate": "bool"},
    "Comprehension": {"form": "str", "elt": "expr", "key": "expr?", "clauses": "[Clause]", "scope": "int"},  # list set dict gen
    "AssignExpr": {"target": "target", "value": "expr", "aug": "str?"},
    "Sequence": {"exprs": "[expr]"},
    "Require": {"module": "str"},                      # require("literal") / import("literal")
    "Element": {"tag": "expr?", "attrs": "[Arg]", "children": "[expr]"},     # JSX; tag None for a fragment
    "Derived": {"sources": "[expr]", "why": "str"},
    "Unknown": {"why": "str"},
}
STMT: Dict[str, Dict[str, str]] = {
    "Assign": {"targets": "[target]", "value": "expr", "aug": "str?", "decl": "str?"},   # decl: var let const, or None
    "Def": {"binding": "int", "value": "expr"},        # a function or class declaration; value is Function or Class
    "Expr": {"value": "expr"},
    "If": {"test": "expr", "body": "[stmt]", "orelse": "[stmt]"},
    "While": {"test": "expr", "body": "[stmt]", "orelse": "[stmt]", "post_test": "bool", "update": "[stmt]"},
    "For": {"target": "target?", "iter": "expr", "body": "[stmt]", "orelse": "[stmt]", "form": "str"},  # each keys await
    "Return": {"value": "expr?"},
    "Raise": {"value": "expr?", "cause": "expr?"},
    "Break": {"label": "str?"}, "Continue": {"label": "str?"},     # label: `break name` / `continue name`
    "Labeled": {"label": "str", "body": "[stmt]"},     # `name: statement`; a loop that ends body is the named loop
    "Try": {"body": "[stmt]", "handlers": "[Handler]", "orelse": "[stmt]", "final": "[stmt]"},
    "With": {"items": "[WithItem]", "body": "[stmt]", "is_async": "bool"},
    "Import": {"module": "str", "level": "int", "names": "[ImportName]"},
    "Delete": {"targets": "[expr]"},
    "Switch": {"subject": "expr", "cases": "[Case]"},
    "UnknownStmt": {"why": "str"},
}
PART: Dict[str, Dict[str, str]] = {
    "Arg": {"value": "expr", "name": "str?", "spread": "str"},        # spread: "" "*" "**" ("*" also JS ...x)
    "Entry": {"key": "expr?", "value": "expr", "spread": "bool"},     # spread: {**x} / {...x}, key None
    "Param": {"binding": "int", "default": "expr?", "form": "str"},   # form: plain posonly kwonly star starstar rest
    "Clause": {"target": "target", "iter": "expr", "ifs": "[expr]", "is_async": "bool"},
    "Handler": {"type": "expr?", "binding": "int?", "body": "[stmt]"},
    "WithItem": {"context": "expr", "target": "target?"},
    "ImportName": {"name": "str", "binding": "int"},                 # name: the exported name, "*" or "default"
    "Case": {"tests": "[expr]", "guard": "expr?", "body": "[stmt]", "falls": "bool"},   # tests empty: the default
}
TARGETS = ("Name", "Member", "Index")
BINDING_KINDS = ("param", "local", "function", "class", "import", "module", "catch", "temp")
SCOPE_KINDS = ("module", "function", "class", "comprehension", "block")
SCHEMA: Dict[str, Dict[str, str]] = {}
for _t in (EXPR, STMT, PART):
    SCHEMA.update(_t)


class Node:
    """A tree node: `kind`, its fields as attributes, and its place in the source."""
    # The fields are the node's own attributes (its `__dict__` is the mapping of them, and `f` is that
    # mapping): reading one is an ordinary attribute read, not a call.
    __slots__ = ("kind", "line", "col", "end_line", "end_col", "__dict__")

    def __init__(self, kind: str, line: int, col: int, end_line: int, end_col: int, **fields: Any) -> None:
        self.kind, self.line, self.col, self.end_line, self.end_col, self.__dict__ = kind, line, col, end_line, end_col, fields

    @property
    def f(self) -> Dict[str, Any]:
        return self.__dict__

    @f.setter
    def f(self, fields: Dict[str, Any]) -> None:
        self.__dict__ = fields

    def __getattr__(self, name: str) -> Any:     # (reached only for a name that is no field)
        raise AttributeError("%s has no field %s" % (object.__getattribute__(self, "kind"), name))

    def __repr__(self) -> str:
        return "<%s %d:%d>" % (self.kind, self.line, self.col)


class Binding:
    """One variable. `annotation` is the declared type as written (an expression node), when the language keeps
    types at run time or a framework reads them (a Python parameter `limit: int`, a class field `name: str`);
    None otherwise. It is never evaluated as part of the program's flow."""
    __slots__ = ("id", "name", "kind", "scope", "line", "exported", "annotation")

    def __init__(self, id: int, name: str, kind: str, scope: int, line: int, exported: bool = False,
                 annotation: Optional[Node] = None) -> None:
        self.id, self.name, self.kind, self.scope, self.line, self.exported = id, name, kind, scope, line, exported
        self.annotation = annotation


class Scope:
    __slots__ = ("id", "kind", "parent")

    def __init__(self, id: int, kind: str, parent: Optional[int]) -> None:
        self.id, self.kind, self.parent = id, kind, parent


class Module:
    """A lowered file. `analysed` False (with `reason`) when the front end could not read the file at all."""
    __slots__ = ("lang", "path", "body", "bindings", "scopes", "analysed", "reason")

    def __init__(self, lang: str, path: str, body: List[Node], bindings: List[Binding], scopes: List[Scope],
                 analysed: bool = True, reason: str = "") -> None:
        self.lang, self.path, self.body, self.bindings, self.scopes = lang, path, body, bindings, scopes
        self.analysed, self.reason = analysed, reason


def children(node: Node) -> Iterator[Node]:
    for value in node.__dict__.values():
        if isinstance(value, Node):
            yield value
        elif isinstance(value, list):
            for item in value:
                if isinstance(item, Node):
                    yield item


def walk(root: Any) -> Iterator[Node]:
    """Every node under a Module, a Node or a list of nodes, parents first, without recursion."""
    stack = list(reversed(root.body if isinstance(root, Module) else root if isinstance(root, list) else [root]))
    pop, extend = stack.pop, stack.extend
    while stack:
        node = pop()
        yield node
        kids = []
        for value in node.__dict__.values():
            if isinstance(value, Node):
                kids.append(value)
            elif isinstance(value, list):
                for item in value:
                    if isinstance(item, Node):
                        kids.append(item)
        if kids:
            kids.reverse()
            extend(kids)


def _fits(value: Any, word: str) -> bool:
    if word.endswith("?"):
        return value is None or _fits(value, word[:-1])
    if word.startswith("["):
        return isinstance(value, list) and all(_fits(v, word[1:-1]) for v in value)
    if word == "str":
        return isinstance(value, str)
    if word == "bool":
        return isinstance(value, bool)
    if word == "int":
        return isinstance(value, int) and not isinstance(value, bool)
    if word == "value":
        return value is None or isinstance(value, (str, int, float, bool))
    if not isinstance(value, Node):
        return False
    if word == "expr":
        return value.kind in EXPR
    if word == "stmt":
        return value.kind in STMT
    if word == "target":
        return value.kind in TARGETS
    return value.kind == word


def check(module: Module, limit: int = 20) -> List[str]:
    """The ways a lowered file breaks the rules above (at most `limit`); empty when it is well formed."""
    out: List[str] = []

    def bad(text: str) -> None:
        if len(out) < limit:
            out.append(text)
    n = len(module.bindings)
    for i, b in enumerate(module.bindings):
        if b.id != i or b.kind not in BINDING_KINDS or not 0 <= b.scope < len(module.scopes) or not isinstance(b.name, str):
            bad("binding %d is malformed" % i)
        if b.annotation is not None and not (isinstance(b.annotation, Node) and b.annotation.kind in EXPR):
            bad("binding %d: annotation is not an expression" % i)
    for i, s in enumerate(module.scopes):
        if s.id != i or s.kind not in SCOPE_KINDS or not (s.parent is None or 0 <= s.parent < i):
            bad("scope %d is malformed" % i)
    if module.scopes and (module.scopes[0].kind != "module" or module.scopes[0].parent is not None):
        bad("scope 0 must be the module")
    for top in module.body:
        if not isinstance(top, Node) or top.kind not in STMT:
            bad("module body holds a non-statement")
    for node in walk(module):
        want = SCHEMA.get(node.kind)
        if want is None:
            bad("%r: no such kind" % node)
            continue
        if set(node.f) != set(want):
            bad("%r: fields %s, expected %s" % (node, sorted(node.f), sorted(want)))
            continue
        for name, word in want.items():
            if not _fits(node.f[name], word):
                bad("%r: field %s does not fit %s" % (node, name, word))
        if not (isinstance(node.line, int) and node.line >= 1 and node.col >= 0
                and (node.end_line, node.end_col) >= (node.line, node.col)):
            bad("%r: bad place" % node)
        for name in ("binding", "scope"):
            ref = node.f.get(name)
            if ref is not None and name in want and not 0 <= ref < (n if name == "binding" else len(module.scopes)):
                bad("%r: %s %r out of range" % (node, name, ref))
        if node.kind == "Name" and node.f.get("binding") is not None and 0 <= node.f["binding"] < n \
                and module.bindings[node.f["binding"]].name != node.f["id"]:
            bad("%r: name %s bound to a binding called %s" % (node, node.f["id"], module.bindings[node.f["binding"]].name))
    return out


def to_json(value: Any) -> Any:
    """A JSON-able form of a Module or node, for tests and inspection."""
    if isinstance(value, Module):
        return {"lang": value.lang, "path": value.path, "analysed": value.analysed, "reason": value.reason,
                "bindings": [[b.name, b.kind, b.scope, b.line, b.exported, to_json(b.annotation)] for b in value.bindings],
                "scopes": [[s.kind, s.parent] for s in value.scopes], "body": [to_json(n) for n in value.body]}
    if isinstance(value, Node):
        out: Dict[str, Any] = {"kind": value.kind, "at": [value.line, value.col, value.end_line, value.end_col]}
        for name, field in value.f.items():
            out[name] = to_json(field)
        return out
    if isinstance(value, list):
        return [to_json(v) for v in value]
    return value


def dumps(module: Module) -> str:
    return json.dumps(to_json(module), sort_keys=True)
