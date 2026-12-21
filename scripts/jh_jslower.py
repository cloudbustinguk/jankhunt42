#!/usr/bin/env python3
"""Resolve JS/TS value bindings and lower jh_jsparse trees to jh_ir.

The first pass builds lexical environments (including those needed only for
default arguments). The second pass emits an IR tree. Subtree calls in the
emitter are generators scheduled by _run, never Python recursion.
"""
import argparse
import os
import re
import sys

if __package__:
    from . import jh_ir as ir, jh_jsparse as js
else:
    if __name__ == "__main__":
        sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import jh_ir as ir
    import jh_jsparse as js


_TYPE_NAME = re.compile(r"\s*:?\s*([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*){0,4})\s*(?:<[^;{}]{0,400}>)?\s*\Z")
_FUNCTIONS = {"ArrowFunctionExpression", "FunctionExpression", "FunctionDeclaration"}
_WRAPPERS = {"ParenthesizedExpression", "AsExpression", "TypeAssertion",
             "NonNullExpression", "SatisfiesExpression", "InstantiationExpression"}
_PATTERNS = {"ObjectPattern", "ArrayPattern", "ObjectExpression", "ArrayExpression"}
_ERASED = {"Type", "InterfaceDeclaration", "TypeAliasDeclaration", "IndexSignature",
           "NamespaceExportDeclaration", "MethodSignature", "PropertySignature"}
_COMPARE = {"==", "!=", "===", "!==", "in", "instanceof", ">", ">=", "<", "<="}
_LOGIC = {"&&": "and", "||": "or", "??": "??"}
_CHAIN = {"BinaryExpression", "LogicalExpression", "MemberExpression", "CallExpression",
          "TaggedTemplateExpression", "JSXMemberExpression"}


def _unwrap(n):
    while n.kind in _WRAPPERS:
        n = n.expression
    return n


def _erased(n):
    k = n.kind
    if k in _ERASED:
        return True
    if not n._fields:
        return False
    if "declare" in n._fields.get("modifiers", ()):
        return True
    if k in _FUNCTIONS or k == "ModuleDeclaration":
        return n.body is None
    if k == "MethodDefinition":
        return n.value.body is None
    if k == "PropertyDefinition":
        return "abstract" in n.modifiers and n.value is None
    return n._fields.get("type_only", False)


def _pattern_parts(n):
    """Walk just binding positions. A computed key or default needs a separate
    body variable environment, even if there is no top-level '='."""
    todo = [n]
    while todo:
        p = todo.pop()
        if p is None:
            continue
        k = p.kind
        if k == "Identifier":
            yield p
        elif k in ("Parameter", "ParameterProperty"):
            todo.append(p.pattern)
        elif k in ("AssignmentPattern", "AssignmentExpression"):
            yield None
            todo.append(p.left)
        elif k in ("RestElement", "SpreadElement"):
            todo.append(p.argument)
        elif k in ("ArrayPattern", "ArrayExpression"):
            todo.extend(reversed(p.elements))
        elif k in ("ObjectPattern", "ObjectExpression"):
            todo.extend(reversed(p.properties))
        elif k == "Property":
            if p.computed:
                yield None
            todo.append(p.value)
        elif k in _WRAPPERS:
            todo.append(p.expression)


def _key(n):
    if n.kind == "Literal":
        return str(n.value)
    if n.kind == "PrivateIdentifier":
        return "#" + js._decode(n.name)
    return n.name


def _string(n):
    return n.kind == "Literal" and n.raw.startswith(("'", '"'))


def _require_alias(f):
    """Is `f` another spelling of the module loader: `module.require`, `process.mainModule.require`,
    `require.main.require`, `process.getBuiltinModule` (each name the global one)?"""
    if f.kind == "Member" and f.name == "getBuiltinModule":
        return f.obj.kind == "Name" and f.obj.id == "process" and f.obj.binding is None
    if f.kind != "Member" or f.name != "require":
        return False
    o = f.obj
    if o.kind == "Name":
        return o.id == "module" and o.binding is None
    return (o.kind == "Member" and o.obj.kind == "Name" and o.obj.binding is None
            and ((o.obj.id == "process" and o.name == "mainModule") or (o.obj.id == "require" and o.name == "main")))


def _module_literal(n):
    n = _unwrap(n)
    if _string(n):
        return n.value
    if n.kind == "TemplateLiteral" and not n.expressions:
        return _cooked(n.quasis[0])
    return None


def _cooked(q):
    return js._decode(q.raw.replace("\r\n", "\n").replace("\r", "\n"))


def _run(frame):
    """Trampoline. A frame yields a child and receives its completed value."""
    stack = []
    result = None
    while True:
        try:
            child = frame.send(result)
        except StopIteration as done:
            result = done.value
            if not stack:
                return result
            frame = stack.pop()
        else:
            stack.append(frame)
            frame = child
            result = None


class _Env:
    __slots__ = ("id", "parent", "names", "_var", "dynamic", "namespace")

    def __init__(self, index, parent, boundary):
        self.id = index
        self.parent = parent
        self.names = {}
        self._var = None if boundary else parent.var
        self.dynamic = False
        self.namespace = None

    @property
    def var(self):
        return self._var or self

    def lookup(self, name, static=False):
        env = self
        while env is not None:
            if env.dynamic and not static:
                return None
            if name in env.names:
                return env.names[name]
            env = env.parent
        return None

    def uncertain(self):
        env = self
        while env is not None:
            if env.dynamic:
                return True
            env = env.parent
        return False

    def destination(self, name, decl):
        # A var declaration creates its binding in the variable environment.
        # Its initializer writes through any intervening catch or with.
        if decl == "var":
            here = self
            while here is not self.var:
                if here.dynamic:
                    return None
                if name in here.names:
                    return here.names[name]
                here = here.parent
        return self.lookup(name, static=True)


class _Scopes:
    def __init__(self, tree, direct_eval=True):
        self.direct_eval = direct_eval
        self.scopes = []
        self.bindings = []
        self.enter = {}
        self.reasons = []
        self.root = self.scope(tree, None, "module", True)
        self.namespaces = {}
        self.public = {}
        self.dotted = []
        self.var_sites = {}
        self._collect(tree)

    def scope(self, node, parent, kind="block", boundary=False):
        i = len(self.scopes)
        self.scopes.append(ir.Scope(i, kind, parent.id if parent else None))
        env = _Env(i, parent, boundary)
        self.enter[node] = env
        return env

    def bind(self, env, name, kind, site):
        if name in env.names:
            b = self.bindings[env.names[name]]
            if kind in ("function", "class") and b.kind == "local":
                b.kind, b.line = kind, site.line
            return b.id
        i = len(self.bindings)
        self.bindings.append(ir.Binding(i, name, kind, env.id, site.line))
        env.names[name] = i
        return i

    def temp(self, env, n):
        # The '*' cannot occur in a JS identifier.
        return self.bind(env, "*tmp%d*" % len(self.bindings), "temp", n)

    def declare(self, env, pattern, kind, keyword=None):
        expressions = False
        for ident in _pattern_parts(pattern):
            if ident is None:
                expressions = True
            elif ident.name != "this":
                index = self.bind(env, ident.name, kind, ident)
                if keyword == "var":
                    self.var_sites.setdefault(index, ident)
                elif keyword and ident.name == "arguments":
                    # Lexical declarations suppress the implicit object.
                    self.bindings[index].line = ident.line
        return expressions

    def _function(self, n, outer, todo):
        parent = outer
        if n.kind != "ArrowFunctionExpression" and n.id:
            if n.kind == "FunctionExpression":
                # A named expression's private name is outside the parameters.
                parent = self.scope(n.id, outer)
            self.bind(parent, n.id.name, "function", n.id)
        env = self.scope(n, parent, "function", True)
        separate = False
        for p in n.params:
            separate |= self.declare(env, p, "param")
        if n.kind != "ArrowFunctionExpression" and "arguments" not in env.names:
            self.bind(env, "arguments", "local", n)
        if n.body.kind == "BlockStatement":
            body = self.scope(n.body, env, boundary=True) if separate else env
            self.enter[n.body] = body
            todo.extend((c, body) for c in reversed(n.body.body))
        else:
            todo.append((n.body, env))
        for p in reversed(n.params):
            item = p.left if p.kind == "AssignmentPattern" else p
            if item.kind in ("Parameter", "ParameterProperty"):
                if item is not p:
                    todo.append((p.right, env))
                todo.append((item.pattern, env))
                todo.extend((d, outer) for d in reversed(item.decorators))
            else:
                todo.append((p, env))

    def _namespace(self, n, outer, todo):
        # Merged declarations share only their public names. Private locals
        # (including var declarations) live in a block for each opening.
        parts = []
        ident = n.id
        while ident and ident.kind == "QualifiedName":
            parts.append(ident.right)
            ident = ident.left
        if not ident or ident.kind != "Identifier" or n.body.kind != "BlockStatement":
            return
        parts.append(ident)
        path = []
        env = outer
        for part in reversed(parts):
            index = self.bind(env, part.name, "module", part)
            path.append((part, index))
            if index not in self.public:
                self.public[index] = self.scope(part, env, boundary=True)
            env = self.public[index]
        self.namespaces[n] = path
        body = self.scope(n.body, env, boundary=True)
        body.namespace = index
        if len(path) > 1:
            self.dotted.append((n, body, outer))
        elif env.parent is not outer:
            # A nested namespace may be reopened inside a different
            # declaration of its parent. Only the public table is shared.
            body.parent = _Env(env.id, outer, True)
            body.parent.names = env.names
        for c in n.body.body:
            if c.kind != "ExportNamedDeclaration" or not c.declaration or _erased(c.declaration):
                continue
            d = c.declaration
            if d.kind == "VariableDeclaration":
                names = (p for item in d.declarations for p in _pattern_parts(item.id) if p)
                kind = "local"
            else:
                kind = {"FunctionDeclaration": "function", "ClassDeclaration": "class",
                        "ModuleDeclaration": "module", "EnumDeclaration": "local",
                        "ImportEqualsDeclaration": "import"}.get(d.kind)
                if not kind or not d.id:
                    continue
                p = d.id
                while p.kind == "QualifiedName":
                    p = p.left
                names = [p] if p.kind == "Identifier" else []
            for p in names:
                body.names[p.name] = self.bind(env, p.name, kind, p)
        todo.extend((c, body) for c in reversed(n.body.body))

    def _index_dotted(self):
        # A qualified name can contain an unbounded number of dots. Resolve
        # references across those segments in one DFS, pushing/popping each
        # public name once. Keep the actual IR parent links intact.
        children, queries = {}, {}
        for n, body, outer in self.dotted:
            path = self.namespaces[n]
            for (_, left), (_, right) in zip(path, path[1:]):
                children.setdefault(left, set()).add(right)
            queries.setdefault(path[-1][1], []).append((n, body, outer))
        roots = children.keys() - {i for group in children.values() for i in group}
        stack = [(i, False) for i in roots]
        visible = {}
        while stack:
            i, leaving = stack.pop()
            env = self.public[i]
            if leaving:
                for key in env.names:
                    visible[key].pop()
                continue
            for key, index in env.names.items():
                visible.setdefault(key, []).append(index)
            for n, body, outer in queries.get(i, ()):
                bridge = _Env(env.id, outer, True)
                for p in js.walk(n.body):
                    if p.kind in ("Identifier", "JSXIdentifier") and visible.get(p.name):
                        bridge.names[p.name] = visible[p.name][-1]
                body.parent = bridge
            stack.append((i, True))
            stack.extend((child, False) for child in children.get(i, ()))

    def _collect(self, tree):
        todo = [(tree, self.root)]
        evals = []
        while todo:
            n, env = todo.pop()
            k = n.kind
            if k in ("Identifier", "Literal", "PrivateIdentifier", "TemplateElement",
                     "JSXIdentifier", "JSXText", "JSXClosingElement", "JSXClosingFragment"):
                continue
            if k in ("BinaryExpression", "LogicalExpression", "AssignmentExpression", "AssignmentPattern"):
                todo.append((n.right, env))
                todo.append((n.left, env))
                continue
            if _erased(n):
                continue
            if k in _FUNCTIONS:
                self._function(n, env, todo)
                continue
            if k in ("ClassDeclaration", "ClassExpression"):
                outer = env
                if n.id and k == "ClassDeclaration":
                    self.bind(env, n.id.name, "class", n.id)
                env = self.scope(n, env, "class")
                if n.id:
                    # The immutable self name survives reassignment of the
                    # outer class declaration.
                    self.bind(env, n.id.name, "class", n.id)
                todo.append((n.body, env))
                if n.super_class:
                    todo.append((n.super_class, env))
                todo.extend((d, outer) for d in reversed(n.decorators))
                continue
            if k == "VariableDeclaration":
                dest = env.var if n.declaration_kind == "var" else env
                for d in n.declarations:
                    self.declare(dest, d.id, "local", n.declaration_kind)
            elif k == "ImportDeclaration":
                for spec in n.specifiers:
                    if not _erased(spec) and spec.local.kind == "Identifier":
                        self.bind(env, spec.local.name, "import", spec.local)
            elif k == "ImportEqualsDeclaration":
                self.bind(env, n.id.name, "import", n.id)
            elif k == "ModuleDeclaration":
                self._namespace(n, env, todo)
                continue
            elif k == "EnumDeclaration":
                if n.id.kind == "Identifier":
                    self.bind(env, n.id.name, "local", n.id)
                env = self.scope(n, env)
                for m in n.members:
                    if not m.computed:
                        self.bind(env, _key(m.id), "local", m.id)
            elif k == "SwitchStatement":
                inner = self.scope(n, env)
                todo.extend((c, inner) for c in reversed(n.cases))
                todo.append((n.discriminant, env))
                continue
            elif k == "StaticBlock":
                env = self.scope(n.body, env, boundary=True)
                if n.body.kind == "BlockStatement":
                    todo.extend((c, env) for c in reversed(n.body.body))
                continue
            elif k == "CatchClause":
                env = self.scope(n, env)
                self.declare(env, n.param, "catch")
            elif k in ("BlockStatement", "ForStatement", "ForOfStatement", "ForInStatement"):
                env = self.scope(n, env)
            elif k == "WithStatement":
                # Only lookups crossing the object environment are uncertain.
                inner = self.scope(n, env)
                inner.dynamic = True
                self.reasons.append("with at %d:%d" % (n.line, n.col))
                todo.append((n.body, inner))
                todo.append((n.object, env))
                continue
            elif k == "CallExpression" and not n.optional:
                callee = _unwrap(n.callee)
                if callee.kind == "Identifier" and callee.name == "eval":
                    evals.append((n, env))
            for child in reversed(js.children(n)):
                todo.append((child, env))
        if self.dotted:
            self._index_dotted()
        # Decisions about eval must see *all* declarations, including later
        # var declarations. Indirect and shadowed calls are ordinary calls.
        for call, env in evals:
            if env.lookup("eval", static=True) is None:
                # (a reader that judges the text handed to eval itself may ask for the names as written:
                # the site is still reported)
                if self.direct_eval:
                    env.var.dynamic = True
                self.reasons.append("direct eval at %d:%d" % (call.line, call.col))


class _Lower(_Scopes):
    def __init__(self, tree, text, direct_eval=True):
        super().__init__(tree, direct_eval)
        self.text = text
        self.starts = [0, 0]
        self.starts.extend(m.end() for m in js._NL.finditer(text))
        self.initialized = set()

    def node(self, site, kind, **fields):
        return ir.Node(kind, site.line, site.col, site.end_line,
                       site.end - self.starts[site.end_line], **fields)

    def ref(self, n, index):
        return self.node(n, "Name", id=self.bindings[index].name, binding=index)

    def const(self, n, value, typ="str"):
        return self.node(n, "Const", value=value, type=typ)

    def literal(self, n):
        if _string(n):
            typ = "str"
        elif n.value is None:
            typ = "null"
        elif isinstance(n.value, bool):
            typ = "bool"
        else:
            typ = "num"
        return self.const(n, n.value, typ)

    def arg(self, n, value, name=None, spread=""):
        return self.node(n, "Arg", value=value, name=name, spread=spread)

    def assign(self, n, target, value, decl=None, aug=None, expression=False):
        if expression:
            return self.node(n, "AssignExpr", target=target, value=value, aug=aug)
        return self.node(n, "Assign", targets=[target], value=value, decl=decl, aug=aug)

    def member(self, n, obj, name):
        return self.node(n, "Member", obj=obj, name=name, optional=False)

    def unknown(self, n, statement=False):
        why = getattr(n, "reason", None) or getattr(n, "error", None) or n.kind
        return self.node(n, "UnknownStmt" if statement else "Unknown", why=why)

    def arguments(self, arguments, env):
        args = []
        for n in arguments or ():
            spread = n.kind == "SpreadElement"
            value = yield self.expr(n.argument if spread else n, env)
            args.append(self.arg(n, value, spread="*" if spread else ""))
        return args

    def chain(self, n, env):
        # Postfix chains and left-associated operators are unbounded even
        # with the parser's group limit. Keep only the spine on the stack.
        pending = []
        while n.kind in _CHAIN:
            pending.append(n)
            if n.kind in ("BinaryExpression", "LogicalExpression"):
                n = n.left
            elif n.kind == "CallExpression":
                n = n.callee
            elif n.kind == "TaggedTemplateExpression":
                n = n.tag
            else:
                n = n.object
            n = _unwrap(n)
        left = yield self.expr(n, env)
        while pending:
            n = pending.pop()
            k = n.kind
            if k == "BinaryExpression":
                right = yield self.expr(n.right, env)
                left = self.node(n, "Compare" if n.operator in _COMPARE else "BinOp",
                                 op=n.operator, left=left, right=right)
            elif k == "LogicalExpression":
                right = yield self.expr(n.right, env)
                left = self.node(n, "BoolOp", op=_LOGIC[n.operator], values=[left, right])
            elif k == "CallExpression":
                if (not n.optional and len(n.arguments) == 1 and not env.uncertain()
                        and ((left.kind == "Name" and left.id == "require" and left.binding is None)
                             or _require_alias(left))):
                    module = _module_literal(n.arguments[0])
                    if module is not None:
                        left = self.node(n, "Require", module=module)
                        continue
                args = yield self.arguments(n.arguments, env)
                left = self.node(n, "Call", func=left, args=args, new=False, optional=n.optional)
            elif k == "TaggedTemplateExpression":
                values = []
                for sub in n.quasi.expressions:
                    values.append((yield self.expr(sub, env)))
                left = self.node(n, "TaggedTemplate", tag=left, values=values,
                                 quasis=[q.raw for q in n.quasi.quasis])
            elif k == "JSXMemberExpression":
                left = self.member(n, left, n.property.name)
            elif n.computed:
                key = yield self.expr(n.property, env)
                left = self.node(n, "Index", obj=left, key=key, optional=n.optional)
            else:
                left = self.node(n, "Member", obj=left, name=_key(n.property), optional=n.optional)
        return left

    def expr(self, n, env):
        n = _unwrap(n)
        k = n.kind
        if k == "JSXIdentifier" and n.name == "this":
            return self.node(n, "This")
        if k in ("Identifier", "JSXIdentifier"):
            return ir.Node("Name", n.line, n.col, n.end_line, n.end - self.starts[n.end_line],
                           id=n.name, binding=env.lookup(n.name))
        if k == "Literal":
            return self.literal(n)
        if k in _CHAIN:
            return (yield self.chain(n, env))
        if k == "ThisExpression":
            return self.node(n, "This")
        if k == "Super":
            return self.node(n, "Super")
        if k == "PrivateIdentifier":
            return self.node(n, "Derived", sources=[], why="private brand " + _key(n))
        if k == "RegExpLiteral":
            return self.const(n, n.raw, "regex")
        if k == "MetaProperty":
            return self.node(n, "Derived", sources=[], why=n.meta.name + "." + n.property.name)
        if k == "NewExpression":
            func = yield self.expr(n.callee, env)
            args = yield self.arguments(n.arguments, env)
            return self.node(n, "Call", func=func, args=args, new=True, optional=False)
        if k == "ImportExpression":
            module = _module_literal(n.source)
            if module is not None and not n.options:
                return self.node(n, "Require", module=module)
            sources = [(yield self.expr(n.source, env))]
            for option in n.options:
                sources.append((yield self.expr(option, env)))
            return self.node(n, "Derived", sources=sources, why="dynamic import with expression or options")
        if k == "TemplateLiteral":
            parts = []
            for q, sub in zip(n.quasis, n.expressions):
                parts.append(self.const(q, _cooked(q)))
                parts.append((yield self.expr(sub, env)))
            q = n.quasis[-1]
            parts.append(self.const(q, _cooked(q)))
            return self.node(n, "Concat", parts=parts)
        if k == "SequenceExpression":
            items = []
            for x in n.expressions:
                items.append((yield self.expr(x, env)))
            return self.node(n, "Sequence", exprs=items)
        if k == "ConditionalExpression":
            test = yield self.expr(n.test, env)
            body = yield self.expr(n.consequent, env)
            other = yield self.expr(n.alternate, env)
            return self.node(n, "Cond", test=test, body=body, orelse=other)
        if k == "UnaryExpression":
            value = yield self.expr(n.argument, env)
            return self.node(n, "UnaryOp", op="not" if n.operator == "!" else n.operator, operand=value)
        if k == "UpdateExpression":
            target = yield self.expr(n.argument, env)
            if target.kind not in ir.TARGETS:
                return self.node(n, "Derived", sources=[target], why="invalid update target")
            return self.assign(n, target, self.const(n, 1, "num"), aug=n.operator[0], expression=True)
        if k == "AssignmentExpression":
            return (yield self.assignment(n, env, True))
        if k == "AssignmentPattern":
            left = yield self.expr(n.left, env)
            right = yield self.expr(n.right, env)
            return self.node(n, "BoolOp", op="default", values=[left, right])
        if k == "AwaitExpression":
            return self.node(n, "Await", value=(yield self.expr(n.argument, env)))
        if k == "YieldExpression":
            v = (yield self.expr(n.argument, env)) if n.argument else None
            return self.node(n, "Yield", value=v, delegate=n.delegate)
        if k in ("SpreadElement", "RestElement"):
            return self.node(n, "Spread", value=(yield self.expr(n.argument, env)))
        if k in ("ArrayExpression", "ArrayPattern"):
            elts = []
            for x in n.elements:
                if x is None:
                    elts.append(self.node(n, "Derived", sources=[], why="array hole"))
                else:
                    elts.append((yield self.expr(x, env)))
            return self.node(n, "List", elts=elts)
        if k in ("ObjectExpression", "ObjectPattern"):
            entries = []
            for p in n.properties:
                if p.kind != "Property":
                    key = None
                    value = yield self.expr(p.argument, env)
                else:
                    prop = p.key or (p.value.left if p.value.kind == "AssignmentPattern" else p.value)
                    accessor = getattr(p, "property_kind", "init") in ("get", "set")
                    if accessor or (k == "ObjectExpression" and not p.computed and not p.shorthand
                                    and not p.method and _key(prop) == "__proto__"):
                        # an accessor runs code on a read or a store of its name, and `__proto__:` sets the
                        # prototype, whose accessors run on a store of any name: no key of it is a plain place
                        key = self.node(p, "Derived", sources=[], why="accessor" if accessor else "prototype")
                    elif p.computed or prop.kind == "Literal":
                        key = yield self.expr(prop, env)
                    else:
                        key = self.const(prop, _key(prop))
                    if p.method and p.value.body is not None:
                        name = None if p.computed else _key(prop)
                        value = yield self.function(p.value, env, name=name, site=p)
                    else:
                        value = yield self.expr(p.value, env)
                entries.append(self.node(p, "Entry", key=key, value=value, spread=key is None))
            return self.node(n, "Dict", entries=entries)
        if k in _FUNCTIONS:
            if n.body is None:
                return self.unknown(n)
            return (yield self.function(n, env))
        if k == "ClassExpression":
            return (yield self.class_value(n, env))
        if k in ("JSXElement", "JSXFragment"):
            return (yield self.element(n, env))
        if k == "JSXText":
            return self.const(n, n.value)
        if k == "JSXNamespacedName":
            return self.const(n, n.text(self.text))
        if k in ("JSXExpressionContainer", "JSXSpreadChild"):
            if not n.expression:
                return self.unknown(n)
            value = yield self.expr(n.expression, env)
            return self.node(n, "Spread", value=value) if k == "JSXSpreadChild" else value
        if k == "Unknown":
            return self.unknown(n)
        sources = []
        for x in js.children(n):
            if x.kind not in _ERASED:
                sources.append((yield self.expr(x, env)))
        return self.node(n, "Derived", sources=sources, why="unmodelled " + k)

    def element(self, n, env):
        tag = n.opening.name
        if tag:
            if (tag.kind == "JSXIdentifier" and tag.name != "this"
                    and ("a" <= tag.name[0] <= "z" or "-" in tag.name)):
                tag = self.const(tag, tag.name)
            else:
                tag = yield self.expr(tag, env)
        attrs = []
        for a in n.opening.attributes:
            if a.kind == "JSXAttribute":
                name = a.name.text(self.text)
                value = (yield self.expr(a.value, env)) if a.value else self.const(a, True, "bool")
                attrs.append(self.arg(a, value, name=name))
            elif a.expression:
                attrs.append(self.arg(a, (yield self.expr(a.expression, env)), spread="*"))
        children = []
        for c in n.children:
            if c.kind == "JSXExpressionContainer" and c.expression is None:
                continue
            children.append((yield self.expr(c, env)))
        return self.node(n, "Element", tag=tag, attrs=attrs, children=children)

    def assignment(self, n, env, expression):
        lhs = _unwrap(n.left)
        aug = n.operator[:-1] or None
        if lhs.kind in _PATTERNS and not aug:
            value = yield self.expr(n.right, env)
            index = self.temp(env, lhs)
            steps = [self.assign(n, self.ref(lhs, index), value, expression=expression)]
            steps.extend((yield self.unpack(lhs, index, env, None, expression)))
            if expression:
                steps.append(self.ref(lhs, index))
                return self.node(n, "Sequence", exprs=steps)
            return steps
        targets = [(yield self.expr(lhs, env))]
        rhs = _unwrap(n.right)
        # AssignExpr has one target. Flatten only in statement position and
        # only across simple assignments, never across a destructuring step.
        while (not expression and not aug and rhs.kind == "AssignmentExpression"
               and rhs.operator == "=" and _unwrap(rhs.left).kind not in _PATTERNS):
            targets.append((yield self.expr(rhs.left, env)))
            rhs = _unwrap(rhs.right)
        value = yield self.expr(rhs, env)
        if any(t.kind not in ir.TARGETS for t in targets):
            derived = self.node(n, "Derived", sources=targets + [value], why="invalid assignment target")
            return derived if expression else [self.node(n, "Expr", value=derived)]
        if expression:
            return self.assign(n, targets[0], value, aug=aug, expression=True)
        return [self.node(n, "Assign", targets=targets, value=value, aug=aug, decl=None)]

    def write(self, pattern, value, env, decl, expression=False, site=None):
        p = _unwrap(pattern)
        site = site or p
        if p.kind in ("AssignmentPattern", "AssignmentExpression"):
            default = yield self.expr(p.right, env)
            value = self.node(p, "BoolOp", op="default", values=[value, default])
            p = _unwrap(p.left)
        if p.kind in _PATTERNS:
            i = self.temp(env, p)
            out = [self.assign(site, self.ref(p, i), value, expression=expression)]
            out.extend((yield self.unpack(p, i, env, decl, expression)))
            return out
        if p.kind == "Identifier" and decl:
            index = env.destination(p.name, decl)
            target = self.node(p, "Name", id=p.name, binding=index)
        else:
            target = yield self.expr(p, env)
        if target.kind not in ir.TARGETS:
            v = self.node(site, "Derived", sources=[value, target], why="invalid pattern target")
            return [v if expression else self.node(site, "Expr", value=v)]
        keyword = decl if decl in ("var", "let", "const") else None
        return [self.assign(site, target, value, keyword, expression=expression)]

    def unpack(self, pattern, index, env, decl, expression=False):
        """Project each component from one stable reference. A nested pattern
        stores its selected value before extracting any of its children."""
        out = []
        if pattern.kind in ("ArrayPattern", "ArrayExpression"):
            for offset, p in enumerate(pattern.elements):
                if p is None:
                    continue
                base = self.ref(p, index)
                key = self.const(p, offset, "num")
                if p.kind in ("RestElement", "SpreadElement"):
                    value = self.node(p, "Derived", sources=[base, key], why="array iterator rest")
                    p = p.argument
                else:
                    value = self.node(p, "Index", obj=base, key=key, optional=False)
                out.extend((yield self.write(p, value, env, decl, expression)))
            return out
        excluded = []
        has_rest = any(p.kind != "Property" for p in pattern.properties)
        for p in pattern.properties:
            base = self.ref(p, index)
            if p.kind != "Property":
                value = self.node(p, "Derived", sources=[base] + excluded, why="object rest excluding keys")
                target = p.argument
                excluded = []
            else:
                target = p.value
                key = p.key or (target.left if target.kind == "AssignmentPattern" else target)
                if p.computed or key.kind == "Literal":
                    prop = yield self.expr(key, env)
                    # In an assignment the key precedes evaluation of the
                    # target reference, which can itself call user code.
                    if p.computed and (has_rest or decl is None):
                        key_id = self.temp(env, key)
                        out.append(self.assign(key, self.ref(key, key_id), prop, expression=expression))
                        prop = self.ref(key, key_id)
                        if has_rest:
                            excluded.append(self.ref(key, key_id))
                    elif has_rest:
                        excluded.append(self.literal(key))
                    value = self.node(p, "Index", obj=base, key=prop, optional=False)
                else:
                    name = _key(key)
                    value = self.member(p, base, name)
                    if has_rest:
                        excluded.append(self.const(key, name))
            out.extend((yield self.write(target, value, env, decl, expression)))
        return out

    def type_name(self, typ, env):
        """The declared type of a parameter when it is a name (`Request`, `express.Request`, with or without
        type arguments), as an expression; None for every other type. Nothing evaluates it: a reader may know
        what a parameter is by it."""
        try:
            m = _TYPE_NAME.match(typ.text(self.text))
        except (AttributeError, TypeError):
            return None
        if m is None:
            return None
        parts = m.group(1).split(".")
        index = env.lookup(parts[0])
        if index is not None and self.bindings[index].name != parts[0]:
            index = None
        out = self.node(typ, "Name", id=parts[0], binding=index)
        for part in parts[1:]:
            out = self.node(typ, "Member", obj=out, name=part, optional=False)
        return out

    def decorators(self, items, env):
        values = []
        for d in items:
            values.append((yield self.expr(d.expression, env)))
        return values

    def function(self, n, outer, name=None, site=None, decorators=(), constructor=False):
        env = self.enter[n]
        arrow = n.kind == "ArrowFunctionExpression"
        if not arrow and n.id:
            name = n.id.name
        decs = yield self.decorators(decorators, outer)
        params, body, properties = [], [], []
        for param in n.params:
            p = param
            default = None
            if p.kind == "AssignmentPattern":
                default = yield self.expr(p.right, env)
                p = p.left
            prop = p.kind == "ParameterProperty"
            typ = None
            if p.kind in ("Parameter", "ParameterProperty"):
                decs.extend((yield self.decorators(p.decorators, outer)))
                typ = p.type_annotation
                p = p.pattern
            rest = p.kind == "RestElement"
            if rest:
                p = p.argument
            if p.kind == "Identifier" and p.name == "this":
                continue
            if p.kind == "Identifier":
                index = env.names[p.name]
                if typ is not None:
                    self.bindings[index].annotation = self.type_name(typ, env)
                if prop and constructor:
                    target = self.member(p, self.node(p, "This"), p.name)
                    properties.append(self.assign(param, target, self.ref(p, index)))
            else:
                index = self.temp(env, p)
                if p.kind in _PATTERNS:
                    body.extend((yield self.unpack(p, index, env, "param")))
                else:
                    body.append(self.unknown(p, True))
            params.append(self.node(param, "Param", binding=index, default=default,
                                    form="rest" if rest else "plain"))
        body.extend(properties)
        if n.body.kind == "BlockStatement":
            inner = self.enter[n.body]
            if inner is not env:
                # A var sharing a name with a parameter in a non-simple
                # parameter list starts as a copy in the body environment.
                for ident, i in inner.names.items():
                    if i in self.var_sites and ident in env.names and self.bindings[i].kind == "local":
                        var = self.var_sites[i]
                        body.append(self.assign(var, self.ref(var, i), self.ref(var, env.names[ident]), "var"))
            body.extend((yield self.statements(n.body.body, inner)))
        elif n.body.kind == "Unknown":
            body.append(self.unknown(n.body, True))
        else:
            value = yield self.expr(n.body, env)
            body.append(self.node(n.body, "Return", value=value))
        return self.node(site or n, "Function", name=name, params=params, body=body,
                         is_async=n.async_, generator=False if arrow else n.generator,
                         arrow=arrow, decorators=decs, scope=env.id)

    def class_value(self, n, outer, extra=()):
        env = self.enter[n]
        name = n.id.name if n.id else None
        decs = yield self.decorators(list(extra) + n.decorators, outer)
        bases, body = [], []
        if n.super_class:
            base = yield self.expr(n.super_class, env)
            bases.append(self.arg(n.super_class, base))
        for m in n.body.body:
            if _erased(m):
                continue
            if m.kind == "StaticBlock":
                decs.extend((yield self.decorators(m.decorators, env)))
                body.extend((yield self.stmt(m.body, env)))
                continue
            if m.kind not in ("MethodDefinition", "PropertyDefinition"):
                body.append(self.unknown(m, True))
                continue
            if m.static and name:
                obj = self.ref(m.key, env.names[name])
            elif m.static:
                obj = self.node(m.key, "Derived", sources=[], why="anonymous class constructor")
            else:
                obj = self.node(m.key, "This")
            if m.computed or m.key.kind == "Literal":
                key = yield self.expr(m.key, env)
                target = self.node(m.key, "Index", obj=obj, key=key, optional=False)
            else:
                target = self.member(m.key, obj, _key(m.key))
            if m.kind == "MethodDefinition":
                method_name = None if m.computed else _key(m.key)
                if method_name is not None and m.method_kind in ("get", "set"):
                    # an accessor is known by its function's name, as in the language itself ("get x")
                    method_name = m.method_kind + " " + method_name
                value = yield self.function(m.value, env, method_name, m, m.decorators,
                                            m.method_kind == "constructor")
            else:
                decs.extend((yield self.decorators(m.decorators, env)))
                value = (yield self.expr(m.value, env)) if m.value else self.const(m, None, "undefined")
            body.append(self.assign(m, target, value))
        return self.node(n, "Class", name=name, bases=bases, body=body, decorators=decs, scope=env.id)

    def statements(self, items, env):
        out = []
        for item in items:
            out.extend((yield self.stmt(item, env)))
        return out

    def effect(self, n, env, site=None):
        exp = _unwrap(n)
        if exp.kind == "AssignmentExpression":
            return (yield self.assignment(exp, env, False))
        if exp.kind == "UnaryExpression" and exp.operator == "delete":
            target = yield self.expr(exp.argument, env)
            return [self.node(site or exp, "Delete", targets=[target])]
        if exp.kind == "Unknown":
            return [self.unknown(exp, True)]
        value = yield self.expr(exp, env)
        return [self.node(site or n, "Expr", value=value)]

    def stmt(self, n, env, extra=()):
        if n is None or _erased(n):
            return []
        k = n.kind
        if k == "BlockStatement":
            return (yield self.statements(n.body, self.enter[n]))
        if k == "ExpressionStatement":
            return (yield self.effect(n.expression, env, n))
        if k == "VariableDeclaration":
            out = []
            keyword = n.declaration_kind
            for d in n.declarations:
                if d.init is None and keyword == "var":
                    # No write: 'var x;' must not reset a previous value.
                    continue
                value = (yield self.expr(d.init, env)) if d.init else self.const(d, None, "undefined")
                if keyword == "using":
                    why = "await using" if n.await_ else "using"
                    value = self.node(d, "Derived", sources=[value], why=why + " resource lifetime")
                out.extend((yield self.write(d.id, value, env, "const" if keyword == "using" else keyword,
                                             site=d)))
            return out
        if k in ("ClassDeclaration", "FunctionDeclaration"):
            if k == "ClassDeclaration":
                value = yield self.class_value(n, env, extra)
                kind = "class"
            else:
                value = yield self.function(n, env, decorators=extra)
                kind = "function"
            index = env.names[n.id.name] if n.id else self.bind(env, "*default*", kind, n)
            return [self.node(n, "Def", binding=index, value=value)]
        if k == "IfStatement":
            test = yield self.expr(n.test, env)
            body = yield self.stmt(n.consequent, env)
            other = yield self.stmt(n.alternate, env)
            return [self.node(n, "If", test=test, body=body, orelse=other)]
        if k in ("WhileStatement", "DoWhileStatement", "ForStatement"):
            prefix, update = [], []
            if k == "ForStatement":
                env = self.enter[n]
                if n.init:
                    if n.init.kind == "VariableDeclaration":
                        prefix = yield self.stmt(n.init, env)
                    else:
                        prefix = yield self.effect(n.init, env)
                if n.update:
                    update = yield self.effect(n.update, env)
            test = (yield self.expr(n.test, env)) if n.test else self.const(n, True, "bool")
            body = yield self.stmt(n.body, env)
            prefix.append(self.node(n, "While", test=test, body=body, orelse=[],
                                    post_test=k == "DoWhileStatement", update=update))
            return prefix
        if k in ("ForInStatement", "ForOfStatement"):
            return (yield self.iteration(n, self.enter[n]))
        if k in ("ReturnStatement", "ThrowStatement"):
            value = (yield self.expr(n.argument, env)) if n.argument else None
            if k == "ReturnStatement":
                return [self.node(n, "Return", value=value)]
            return [self.node(n, "Raise", value=value, cause=None)]
        if k == "TryStatement":
            main = yield self.stmt(n.block, env)
            handlers = []
            if n.handler:
                h = n.handler
                catch = self.enter[h]
                body = []
                index = None
                if h.param:
                    if h.param.kind == "Identifier":
                        index = catch.names[h.param.name]
                    else:
                        index = self.temp(catch, h.param)
                        if h.param.kind in _PATTERNS:
                            body = yield self.unpack(h.param, index, catch, "catch")
                        else:
                            body.append(self.unknown(h.param, True))
                body.extend((yield self.stmt(h.body, catch)))
                handlers.append(self.node(h, "Handler", type=None, binding=index, body=body))
            final = yield self.stmt(n.finalizer, env)
            return [self.node(n, "Try", body=main, handlers=handlers, orelse=[], final=final)]
        if k == "WithStatement":
            context = yield self.expr(n.object, env)
            body = yield self.stmt(n.body, self.enter[n])
            item = self.node(n.object, "WithItem", context=context, target=None)
            return [self.node(n, "With", items=[item], body=body, is_async=False)]
        if k == "SwitchStatement":
            subject = yield self.expr(n.discriminant, env)
            inner = self.enter[n]
            cases = []
            for i, c in enumerate(n.cases):
                tests = [(yield self.expr(c.test, inner))] if c.test else []
                body = yield self.statements(c.consequent, inner)
                falls = i + 1 < len(n.cases) and _completes(c.consequent)
                cases.append(self.node(c, "Case", tests=tests, guard=None, body=body, falls=falls))
            return [self.node(n, "Switch", subject=subject, cases=cases)]
        if k == "LabeledStatement":
            body = yield self.stmt(n.body, env)
            name = _label_name(n.label)
            if name is None:
                return body
            return [self.node(n, "Labeled", label=name, body=body)]
        if k in ("BreakStatement", "ContinueStatement"):
            return [self.node(n, "Break" if k == "BreakStatement" else "Continue",
                              label=_label_name(getattr(n, "label", None)))]
        if k == "EmptyStatement":
            return []
        if k in ("ImportDeclaration", "ImportEqualsDeclaration"):
            return (yield self.imports(n, env))
        if k.startswith("Export"):
            return (yield self.exports(n, env))
        if k == "EnumDeclaration":
            return (yield self.enum(n, env))
        if k == "ModuleDeclaration":
            return (yield self.namespace(n, env))
        return [self.unknown(n, True)]

    def iteration(self, n, env):
        prefix, body = [], []
        lhs = n.left
        decl = None
        if lhs.kind == "VariableDeclaration":
            decl = lhs.declaration_kind
            if any(d.init for d in lhs.declarations):
                prefix = yield self.stmt(lhs, env)
            lhs = lhs.declarations[0].id
        lhs = _unwrap(lhs)
        source = yield self.expr(n.right, env)
        if lhs.kind in _PATTERNS:
            i = self.temp(env, lhs)
            target = self.ref(lhs, i)
            body = yield self.unpack(lhs, i, env, decl)
        else:
            if decl and lhs.kind == "Identifier":
                target = self.node(lhs, "Name", id=lhs.name, binding=env.destination(lhs.name, decl))
            else:
                target = yield self.expr(lhs, env)
            if target.kind not in ir.TARGETS:
                body.append(self.node(lhs, "Expr", value=target))
                target = None
        body.extend((yield self.stmt(n.body, env)))
        form = "keys" if n.kind == "ForInStatement" else "await" if n.await_ else "each"
        prefix.append(self.node(n, "For", target=target, iter=source, body=body, orelse=[], form=form))
        return prefix

    def import_stmt(self, n, module, names, env):
        out = [self.node(n, "Import", module=module, level=0, names=names)]
        if n.attributes:
            attrs = yield self.expr(n.attributes.value, env)
            value = self.node(n.attributes, "Derived", sources=[attrs], why="module attributes")
            out.append(self.node(n.attributes, "Expr", value=value))
        return out

    def imports(self, n, env):
        if n.kind == "ImportEqualsDeclaration":
            value = yield self.expr(n.expression, env)
            return [self.assign(n, self.ref(n.id, env.names[n.id.name]), value, "const")]
        names = []
        for s in n.specifiers:
            if not _erased(s) and s.local.kind == "Identifier":
                names.append(self.node(s, "ImportName", name=s.imported_name,
                                       binding=env.names[s.local.name]))
        if n.specifiers and not names:
            return []
        return (yield self.import_stmt(n, n.source.value, names, env))

    def exported(self, out, env, site, index, alias):
        if index is None:
            return
        self.bindings[index].exported = True
        if env.namespace is not None:
            obj = self.ref(site, env.namespace)
            out.append(self.assign(site, self.member(site, obj, alias), self.ref(site, index)))

    def exports(self, n, env):
        if n.kind in ("ExportAssignment", "ExportDefaultDeclaration"):
            value = n.expression if n.kind == "ExportAssignment" else n.declaration
            if value.kind in ("ClassDeclaration", "FunctionDeclaration"):
                out = yield self.stmt(value, env, n.decorators)
                if out:
                    self.exported(out, env, value, out[0].binding, "default")
                    if value.id is not None and n.kind == "ExportDefaultDeclaration" and out[0].binding is not None:
                        # a declaration with a name of its own, exported as the default: said the way
                        # `export default name` is, so that the default export can be told from a named one
                        index = self.bind(env, "*default*", "module", n)
                        self.bindings[index].exported = True
                        out.append(self.assign(n, self.ref(n, index), self.ref(n, out[0].binding), "const"))
                return out
            if value.kind.endswith("Declaration"):
                return (yield self.stmt(value, env))
            if value.kind == "Unknown":
                return [self.unknown(value, True)]
            rhs = yield self.expr(value, env)
            if rhs.kind == "Name" and rhs.binding is not None:
                self.bindings[rhs.binding].exported = True
            index = self.bind(env, "*default*" if n.kind == "ExportDefaultDeclaration" else "*export=*",
                              "module", n)
            self.bindings[index].exported = True
            return [self.assign(n, self.ref(n, index), rhs, "const")]
        if n.kind == "ExportNamedDeclaration" and n.declaration:
            d = n.declaration
            out = yield self.stmt(d, env, n.decorators)
            if _erased(d):
                return out
            if d.kind == "VariableDeclaration":
                for item in d.declarations:
                    for ident in _pattern_parts(item.id):
                        if ident:
                            index = env.lookup(ident.name, static=True)
                            self.exported(out, env, ident, index, ident.name)
            elif d.kind == "ModuleDeclaration" and d in self.namespaces:
                ident, index = self.namespaces[d][0]
                self.exported(out, env, ident, index, ident.name)
            elif d.kind in ("FunctionDeclaration", "ClassDeclaration", "ImportEqualsDeclaration",
                            "EnumDeclaration") and d.id and d.id.kind == "Identifier":
                self.exported(out, env, d.id, env.names[d.id.name], d.id.name)
            return out
        if n.source:
            # Re-exports have no local name. Give ImportName a non-lexical
            # exported slot so a coincidentally named local cannot be captured.
            names = []
            specs = [n] if n.kind == "ExportAllDeclaration" else n.specifiers
            for s in specs:
                if _erased(s):
                    continue
                original = "*" if s is n else _key(s.local)
                public = _key(s.exported) if s.exported else original
                index = self.bind(env, "*reexport%d:%s*" % (len(self.bindings), public), "import", s)
                self.bindings[index].exported = True
                names.append(self.node(s, "ImportName", name=original, binding=index))
            if specs and not names:
                return []
            return (yield self.import_stmt(n, n.source.value, names, env))
        out = []
        for s in n.specifiers:
            if not _erased(s):
                ident = _key(s.local)
                self.exported(out, env, s, env.lookup(ident, static=True),
                              _key(s.exported) if s.exported else ident)
        return out

    def enum(self, n, outer):
        if n.id.kind != "Identifier":
            return [self.unknown(n, True)]
        env = self.enter[n]
        entries = []
        number = 0
        previous = None
        for m in n.members:
            if m.computed or m.id.kind == "Literal":
                key = yield self.expr(m.id, env)
            else:
                key = self.const(m.id, _key(m.id))
            if m.init:
                value = yield self.expr(m.init, env)
                if value.kind == "Const" and value.type == "num" and isinstance(value.value, (int, float)):
                    number = value.value
                elif (value.kind == "UnaryOp" and value.op in ("+", "-")
                      and value.operand.kind == "Const" and value.operand.type == "num"
                      and isinstance(value.operand.value, (int, float))):
                    number = value.operand.value * (-1 if value.op == "-" else 1)
                else:
                    number = None
            elif number is not None:
                value = self.const(m, number, "num")
            elif previous is not None:
                value = self.node(m, "BinOp", op="+", left=self.ref(m, previous), right=self.const(m, 1, "num"))
            else:
                value = self.node(m, "Derived", sources=[], why="implicit enum value after computed key")
            if number is not None:
                number += 1
            previous = None if m.computed else env.names[_key(m.id)]
            entries.append(self.node(m, "Entry", key=key, value=value, spread=False))
        # Bare references to other members read the initialized value,
        # including when its initializer was effectful. Bind it in place.
        used = {v.binding for v in ir.walk(entries) if v.kind == "Name"}
        for m, entry in zip(n.members, entries):
            if not m.computed:
                index = env.names[_key(m.id)]
                if index in used:
                    entry.f["value"] = self.assign(m, self.ref(m.id, index), entry.value, expression=True)
        rhs = self.node(n, "Dict", entries=entries)
        return [self.assign(n, self.ref(n.id, outer.names[n.id.name]), rhs, "const")]

    def namespace(self, n, outer):
        if n not in self.namespaces:
            return [self.unknown(n, True)]
        out = []
        parent = None
        for part, index in self.namespaces[n]:
            b = self.bindings[index]
            if index not in self.initialized and b.kind == "module":
                out.append(self.assign(part, self.ref(part, index), self.node(part, "Dict", entries=[]), "const"))
                self.initialized.add(index)
            if parent is not None:
                target = self.member(part, self.ref(part, parent), part.name)
                out.append(self.assign(part, target, self.ref(part, index)))
                b.exported = True
            parent = index
        out.extend((yield self.stmt(n.body, outer)))
        return out


def _label_name(label):
    """The name of a statement label (an Identifier node), or None."""
    name = getattr(label, "name", None) if label is not None else None
    return name if isinstance(name, str) else None


def _completes(items):
    """Can a switch arm run into the following arm? Loops and nested
    breakable constructs may complete. Deal with abrupt branches and finally
    explicitly, without descending into functions or expressions."""
    complete = {}
    todo = [(n, False) for n in items]
    while todo:
        n, visited = todo.pop()
        k = n.kind
        if k in ("BreakStatement", "ContinueStatement", "ReturnStatement", "ThrowStatement"):
            complete[n] = False
        elif k in ("BlockStatement", "IfStatement", "TryStatement", "WithStatement"):
            if visited:
                if k == "BlockStatement":
                    complete[n] = all(complete[c] for c in n.body)
                elif k == "IfStatement":
                    complete[n] = complete[n.consequent] or complete.get(n.alternate, True)
                elif k == "WithStatement":
                    complete[n] = complete[n.body]
                else:
                    caught = n.handler is not None and complete[n.handler.body]
                    complete[n] = complete.get(n.finalizer, True) and (complete[n.block] or caught)
                continue
            todo.append((n, True))
            if k == "BlockStatement":
                todo.extend((c, False) for c in n.body)
            elif k == "IfStatement":
                todo.append((n.consequent, False))
                if n.alternate:
                    todo.append((n.alternate, False))
            elif k == "WithStatement":
                todo.append((n.body, False))
            else:
                todo.append((n.block, False))
                if n.handler:
                    todo.append((n.handler.body, False))
                if n.finalizer:
                    todo.append((n.finalizer, False))
        else:
            complete[n] = True
    return all(complete[n] for n in items)


def _flags(path, typescript, jsx):
    ext = os.path.splitext(path)[1].lower()
    if typescript is None:
        if ext in (".ts", ".mts", ".cts", ".tsx"):
            typescript = True
        elif ext in (".js", ".mjs", ".cjs", ".jsx"):
            typescript = False
    if jsx is None:
        if ext in (".tsx", ".jsx"):
            jsx = True
        elif ext in (".ts", ".mts", ".cts"):
            jsx = False
    return typescript, jsx


DEEP_REASON = "over a limit: nested deeper than the parser reads"
RAN_OFF_REASON = "syntax error: the text ends inside something left open"


def lower(text, path="", typescript=None, jsx=None, direct_eval=True):
    """Lower source text. Explicit syntax flags override filename inference. With `direct_eval` False a
    direct eval does not make the names around it uncertain (they are resolved as written); its site is
    reported in the module's reason all the same."""
    lang = "js"
    try:
        path = os.fsdecode(path) if path else ""
        typescript, jsx = _flags(path, typescript, jsx)
        lang = "ts" if typescript else "js"
        if not isinstance(text, str):
            raise TypeError("expected source text")
        tree = js.parse(text, typescript=typescript, jsx=jsx)
        if "error" in tree._fields and "deep" not in tree._fields:
            raise ValueError(tree.error)
        lowerer = _Lower(tree, text, direct_eval)
        if "deep" in tree._fields:
            # the parser stopped at its depth limit: what it could not read is an Unknown in the tree, and the
            # reason says so, for a caller that must not read a file in part
            lowerer.reasons.append(DEEP_REASON)
        if "ran_off" in tree._fields:
            # an element (or a statement) never closed: the rest of the file was read as part of it
            lowerer.reasons.append(RAN_OFF_REASON)
        body = _run(lowerer.statements(tree.body, lowerer.root))
        return ir.Module(lang, path, body, lowerer.bindings, lowerer.scopes,
                         reason=", ".join(lowerer.reasons))
    except RecursionError:
        return ir.Module(lang, path if isinstance(path, str) else "", [], [], [],
                         analysed=False, reason="over a limit: nested too deep (recursion)")
    except Exception as exc:
        return ir.Module(lang, path if isinstance(path, str) else "", [], [], [],
                         analysed=False, reason="%s: %s" % (type(exc).__name__, exc))


def dump(module, stream=None):
    """Print an iterative, field-labelled tree. Bound the indentation on
    maliciously deep chains so the output size stays linear."""
    stream = stream or sys.stdout
    if not module.analysed or module.reason:
        print("analysed=%s %s" % (module.analysed, module.reason), file=stream)
    stack = [(n, "", 0) for n in reversed(module.body)]
    while stack:
        node, label, depth = stack.pop()
        fields, children = [], []
        for key, val in node.f.items():
            if isinstance(val, ir.Node):
                children.append((val, key + " ", depth + 1))
            elif isinstance(val, list) and key != "quasis":
                children.extend((v, key + " ", depth + 1) for v in val)
            elif key == "binding" and val is not None:
                b = module.bindings[val]
                fields.append("binding=%d(%s %s L%d%s)" % (val, b.kind, repr(b.name)[1:-1], b.line,
                                                           " exported" if b.exported else ""))
            else:
                fields.append("%s=%r" % (key, val))
        indent = "  " * min(48, depth) + ("[%d] " % depth if depth > 48 else "")
        where = "%d:%d-%d:%d" % (node.line, node.col, node.end_line, node.end_col)
        print(indent + label + node.kind, where, *fields, file=stream)
        stack.extend(reversed(children))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("file")
    args = parser.parse_args()
    try:
        with open(args.file, encoding="utf-8", newline="") as file:
            module = lower(file.read(), args.file)
    except (OSError, UnicodeError) as exc:
        module = ir.Module("js", args.file, [], [], [], analysed=False, reason=str(exc))
    dump(module)
    return int(not module.analysed)


if __name__ == "__main__":
    sys.exit(main())
