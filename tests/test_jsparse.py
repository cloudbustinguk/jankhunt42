"""Regression and source-data-only property checks for jh_jsparse."""
import collections
import concurrent.futures
import json
import os
from pathlib import Path
import random
import subprocess
import sys
import time
import unittest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "scripts"))
import jh_jsparse as js


def cases(cls, examples):
    """Give each inline example a separate unittest result and failure location."""
    def decorate(check):
        for index, args in enumerate(examples):
            def run(self, args=args):
                check(self, *args)
            run.__doc__ = str(args[0])[:100]
            setattr(cls, "test_%s_%03d" % (check.__name__, index), run)
        return check
    return decorate


class Lexer(unittest.TestCase):
    def test_locations(self):
        text = "\ufeff  //x\r\n  'a\\\nb'/*\u2028*/foo\n💬\x00\ud800"
        stream = js.tokens(text)
        self.assertEqual(text, "".join(t.text for t in stream))
        self.assertEqual([(t.start, t.line, t.col) for t in stream if t.text == "foo"],
                         [(text.index("foo"), 4, 2)])
        self.assertEqual(stream[-1].end, len(text))

    def test_deep_templates(self):
        depth = 5000
        s = "`${" * depth + "item" + "}`" * depth
        parts = js.tokens(s)
        self.assertEqual(len(parts), 2 * depth + 1)
        self.assertEqual(parts[0].pair, 2 * depth)
        self.assertEqual(s, "".join(t.text for t in parts))


@cases(Lexer, [(prefix + r"/a[\/]b+/giu.test(x);", True) for prefix in (
    "", "x = ", "a ? ", "x ? b : ", "x + ", "x / ", "f(", "f(1, ", "[", "x[",
    "if (ok) ", "if ((ok)) ", "if (ok) {} ", "else ", "while(x) ", "with(x) ",
    "for (;;) ", "for (x of ", "for await (x of y) ", "for(x in y) ", "do ",
    "if(x){a();} else {b();} ", "try {} finally {} ", "try {} catch(e) {} ",
    "switch (x) { case ", "switch(x) {} ", "label: {} ", "{}", "function f() {} ",
    "class A {} ", "function* g(){yield ", "async function f(){await ", "return ",
    "return\n", "throw ", "void ", "typeof ", "delete ", "new ", "in ", "instanceof ",
    "() => ", "({x: ", "x && ", "x ||= ", "x ** ", "...", "x;\n", "a = `${",
    "foo => ({bar: ", "/* test */ ", "if (x) /*a*/\n", "x = /**/ ", "this.foo ?? ",
    "x = ()=>{}\n",                                                            # (nothing divides a function of this form)
)] + [(prefix + " / b / c;", False) for prefix in (
    "x", "this", "null", "true", "false", "1", "0.5", "0b11n", "'a'", "`x`",
    "`${x}`", "[]", "[x][1]", "(x)", "(a + b)", "f()", "f()()", "fn?.()",
    "x++", "x--", "x!", "new A()", "x = {}", "x = {a: 1}", "({})",
    "x = function(){}", "x = function named(){}", "x = class {}", "({a(){}})",
    "a.if(b)", "a.for(b)", "obj.return", "obj?.in", "x.foo", "a /**/", "x\n",
    "(a=>{})", "x = /x/", "obj.#foo", "x = <div/>", "let", "async", "of",
)])
def slash(self, source, is_regex):
    ts = js.tokens(source)
    self.assertEqual("".join(t.text for t in ts), source)
    if is_regex:
        self.assertIn(("regex", r"/a[\/]b+/giu"), [(t.kind, t.text) for t in ts])
    else:
        self.assertEqual([t.kind for t in ts if t.text == "/"], ["punctuator"] * 2)


@cases(Lexer, [(s, "number") for s in (
    "0", "099", "0xF_F", "0Xdeadn", "0o7_7", "0b1_0n", "077", "1.", "2.e3",
    "1_000.2_3e-4", ".1e+2", "100n", "3E43", "0B1", "0O26n",
)] + [(s, "identifier") for s in ("$", "_foo", "café", "π", "合計", "a\u200cb", r"\u0061", r"a\u{bc}")]
   + [(s, "punctuator") for s in ("...", ">>", ">>>=", "??=", "**=", "?.", "=>", "===", "!==", "&&=", "||=", "/=")]
   + [("#private", "private"), ("#! /bin/example", "comment"), ("<!--com", "comment"),
      ("--> js", "comment"), ("// com", "comment"), ("/*open", "comment"),
      ("'a\\'b'", "string"), ("'open", "string"), ("`abc\\${x}`", "template_no_substitution"),
      ("\r\n", "newline"), ("\u2029", "newline"), ("\u3000", "whitespace"), ("const", "keyword")])
def exact_token(self, source, kind):
    self.assertEqual([(x.kind, x.text) for x in js.tokens(source)], [(kind, source)])



SCRIPTS = HERE.parent / "scripts"
# The corpus these classes read is not kept in the repository: name its folder in JH_JS_CORPUS to run them.
CORPUS = Path(os.environ.get("JH_JS_CORPUS") or HERE / "fixtures" / "jscorpus")
HAVE_CORPUS = CORPUS.is_dir()


def files(root):
    return sorted(p for p in root.rglob("*") if p.is_file())


def source_of(p):
    return p.read_bytes().decode("utf-8", "surrogateescape")


def node_accepts(path):
    cmd = ["node"]
    if path.suffix.lower() in (".ts", ".mts", ".cts"):
        cmd.append("--experimental-strip-types")
    cmd.extend(("--check", str(path.absolute())))
    env = os.environ.copy()
    env.pop("NODE_OPTIONS", None)
    proc = subprocess.run(cmd, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=30)
    if proc.returncode < 0 or b"bad option:" in proc.stderr:
        raise RuntimeError((str(path), proc.returncode, proc.stderr[-512:]))
    return proc.returncode == 0


def validate(test, tree, source):
    test.assertEqual((tree.kind, tree.start, tree.end), ("Program", 0, len(source)))
    test.assertFalse(getattr(tree, "error", None), getattr(tree, "error", ""))
    seen = set()
    pending = [tree]
    unknown = []
    for n in js.walk(tree):
        test.assertIs(n, pending.pop())
        test.assertNotIn(id(n), seen)
        seen.add(id(n))
        kids = js.children(n)
        pending.extend(reversed(kids))
        end = n.start
        for c in kids:
            test.assertTrue(end <= c.start <= c.end <= n.end, (n, end, c))
            test.assertTrue(n.line <= c.line <= c.end_line <= n.end_line, (n, c))
            end = c.end
        if n.kind == "Unknown":
            unknown.append((n.line, n.col, n.text(source)[:100]))
    test.assertFalse(pending)
    return unknown


@unittest.skipUnless(HAVE_CORPUS, "the JS/TS corpus folder is absent")
class Corpus(unittest.TestCase):
    def test_tsx_files(self):
        # Each reported syntax error has a one-edit control. The source
        # files remain unchanged. Exercise explicit extension flags as well
        # as automatic mode, since Node cannot check these extensions.
        repairs = {
            "0055e0017ff3.tsx": ("function groupBy =", "const groupBy ="),
            "1be97394ad02.tsx": ("function sortByValue =", "const sortByValue ="),
            "1d2fb0039c76.tsx": ('"Bob "the Builder""', r'"Bob \"the Builder\""'),
            "33d31efae9aa.tsx": ("alignItems::", "alignItems:"),
            "4aa9f9d37111.tsx": ("] as const {", "] {"),
            "52fc3ecc37c0.tsx": ("task.id + '} &amp;", "task.id} &amp;"),
            "aabe9447913d.tsx": ('"filter-input" as React.HTMLAttributes<HTMLInputElement>', '"filter-input"'),
            "c0e39221fa9d.tsx": ("] as const {", "] {"),
            "cce09c521fdb.tsx": ("<Badge<number value", "<Badge<number> value"),
        }
        for path in files(CORPUS / "tsx"):
            original = source_of(path)
            corrected = original
            if path.name in repairs:
                bad, good = repairs[path.name]
                self.assertEqual(original.count(bad), 1)
                corrected = original.replace(bad, good)
            for flags in ({}, dict(typescript=path.suffix == ".tsx", jsx=True)):
                with self.subTest(file=path, flags=flags):
                    tree = js.parse(original, **flags)
                    errors = validate(self, tree, original)
                    if original != corrected:
                        self.assertTrue(errors)
                        tree = js.parse(corrected, **flags)
                        errors = validate(self, tree, corrected)
                    self.assertFalse(errors)
                    self.assertTrue(any(n.kind in ("JSXElement", "JSXFragment") for n in js.walk(tree)))
                    self.assertIsNone(js.scopes(tree).error)

    def test_files(self):
        paths = files(CORPUS)
        for extra in os.environ.get("JSPARSE_EXTRA", "").split(os.pathsep):
            if extra:
                root = Path(extra).expanduser()
                self.assertTrue(root.is_dir(), root)
                paths.extend(files(root))
        paths = sorted(set(paths))
        self.assertTrue(paths)
        counts = collections.Counter()
        by_extension = collections.Counter()
        by_folder = collections.Counter()
        misses = []
        rejected_clean = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
            results = pool.map(node_accepts, paths)
            for path, accepted in zip(paths, results):
                with self.subTest(file=path):
                    s = source_of(path)
                    tokens = js.tokens(s)
                    self.assertEqual("".join(t.text for t in tokens), s)
                    offset = 0
                    for tok in tokens:
                        self.assertEqual(tok.start, offset)
                        offset = tok.end
                    del tokens
                    tree = js.parse(s)
                    unknown = validate(self, tree, s)
                    self.assertIsNone(js.scopes(tree).error)
                    counts[accepted, bool(unknown)] += 1
                    by_extension[path.suffix, accepted, bool(unknown)] += 1
                    name = str(path.relative_to(CORPUS)) if path.is_relative_to(CORPUS) else str(path)
                    folder = path.relative_to(CORPUS).parts[0] if path.is_relative_to(CORPUS) else "extra"
                    by_folder[folder, accepted, bool(unknown)] += 1
                    if accepted and unknown:
                        misses.append((name, unknown[:3]))
                    if not accepted and not unknown:
                        rejected_clean.append(name)
        print("\nOracle on %d inputs: accepted/clean %d, accepted/Unknown %d, rejected/clean %d, rejected/Unknown %d"
              % (len(paths), counts[True, False], counts[True, True], counts[False, False], counts[False, True]))
        print("By extension, Node acceptance and presence of Unknown:", dict(by_extension))
        print("By folder, Node acceptance and presence of Unknown:", dict(by_folder))
        print("Rejected by Node, parsed cleanly:", rejected_clean)
        print("Accepted by Node with Unknown:", misses)
        self.assertFalse(misses)

    def test_mutations(self):
        rng = random.Random(0x514A)
        selected = rng.sample(files(CORPUS), 200)
        worst = 0
        for path in selected:
            with self.subTest(file=path):
                s = source_of(path)
                stream = js.tokens(s)
                if stream:
                    tok = rng.choice(stream)
                    s = s[:tok.start] + tok.text * rng.choice((0, 2)) + s[tok.end:]
                start = time.process_time()
                self.assertEqual("".join(x.text for x in js.tokens(s)), s)
                tree = js.parse(s)
                elapsed = time.process_time() - start
                self.assertLess(elapsed, 1.0)
                worst = max(worst, elapsed)
                validate(self, tree, s)
        print("Mutations: %d, slowest lex + parse %.4f s" % (len(selected), worst))



class TreeCase(unittest.TestCase):
    def clean(self, source, **flags):
        tree = js.parse(source, **flags)
        errors = validate(self, tree, source)
        self.assertFalse(errors, (source, errors))
        return tree

    def expression(self, s, **flags):
        body = self.clean(s, **flags).body
        self.assertEqual(len(body), 1, s)
        self.assertEqual(body[0].kind, "ExpressionStatement")
        return body[0].expression

    def path(self, node, path):
        for key in path.split(".") if path else ():
            node = node[int(key)] if key.isdecimal() else getattr(node, key)
        return node


class Syntax(TreeCase):
    def test_exact_spans(self):
        s = "\r\n/* before */\nconst π = (\n  one \r\n + two); // end\n"
        tree = self.clean(s)
        decl = tree.body[0]
        self.assertEqual(tree.text(s), s)
        self.assertEqual((tree.line, tree.end_line), (1, 6))
        self.assertEqual(decl.text(s), "const π = (\n  one \r\n + two);")
        parens = decl.declarations[0].init
        self.assertEqual((parens.line, parens.col, parens.end_line), (3, 10, 5))
        self.assertEqual(parens.expression.text(s), "one \r\n + two")

    def test_quasis_in_order(self):
        s = "db.sql<Row[]>`A${f(3)}B${`n${x}`}C`"
        expr = self.expression(s)
        self.assertEqual(expr.tag.text(s), "db.sql")
        self.assertEqual(expr.type_arguments.text(s), "<Row[]>")
        tpl = expr.quasi
        self.assertEqual([n.raw for n in tpl.quasis], ["A", "B", "C"])
        self.assertEqual([n.text(s) for n in js.children(tpl)],
                         ["`A${", "f(3)", "}B${", "`n${x}`", "}C`"])
        self.assertEqual(tpl.expressions[1].expressions[0].name, "x")

    def test_js_and_ts_ambiguity(self):
        for source in ("a<b>(c)", "a < b > (c)"):
            self.assertEqual(self.expression(source, typescript=True).kind, "CallExpression")
            self.assertEqual(self.expression(source, typescript=False).operator, ">")
        self.assertEqual(self.expression("a < b > (c)").operator, ">")

    def test_jsx_and_ts_ambiguity(self):
        self.assertEqual(self.expression("<T>x", jsx=False).kind, "TypeAssertion")
        self.assertEqual(self.expression("<T>x</T>", jsx=True).kind, "JSXElement")
        self.assertEqual(self.expression("<T,>(x: T) => x", jsx=True).kind, "ArrowFunctionExpression")
        self.assertEqual(self.expression("a < x", jsx=True).operator, "<")

    def test_escaped_identifier(self):
        self.assertEqual(self.expression(r"\u0061b\u{63}").name, "abc")

    def test_comments_asi(self):
        s = "function f(){return/*\r\n*/value}"
        ret, arg = self.clean(s).body[0].body.body
        self.assertIsNone(ret.argument)
        self.assertEqual(arg.expression.name, "value")

    def test_ordinary_await_binding(self):
        stmt = self.clean("var await = f; await(x); await / b / c").body
        self.assertEqual(stmt[1].expression.callee.name, "await")
        self.assertEqual(stmt[2].expression.left.operator, "/")

    def test_yield_line_terminator(self):
        stmts = self.clean("function* g(){ yield\n+1 }").body[0].body.body
        self.assertIsNone(stmts[0].expression.argument)
        self.assertEqual(stmts[1].expression.operator, "+")

    def test_break_label_asi(self):
        s = "outer: while(x){break outer\n/re/.test(y)}"
        body = self.clean(s).body[0].body.body.body
        self.assertEqual(body[1].expression.callee.object.kind, "RegExpLiteral")

    def test_switch_case_block(self):
        s = "switch (x) { case a ? b : c: {} /a/.test(x); }"
        body = self.clean(s).body[0].cases[0].consequent
        self.assertEqual(body[1].expression.callee.object.kind, "RegExpLiteral")


@cases(Syntax, [(op,) for op in "= += -= *= /= %= **= <<= >>= >>>= &= ^= |= &&= ||= ??=".split()])
def assignment(self, op):
    e = self.expression("x " + op + " y = z")
    self.assertEqual((e.kind, e.operator, e.right.kind, e.right.operator),
                     ("AssignmentExpression", op, "AssignmentExpression", "="))
    self.assertEqual(e.right.right.name, "z")


@cases(Syntax, [(op,) for op in
                "|| ?? && | ^ & == != === !== < > <= >= in instanceof << >> >>> + - * / % **".split()])
def binary(self, op):
    s = "a %s b %s c" % (op, op)
    n = self.expression(s)
    self.assertEqual(n.operator, op)
    self.assertEqual(n.kind, "LogicalExpression" if op in ("||", "??", "&&") else "BinaryExpression")
    if op == "**":
        self.assertEqual(n.right.operator, op)
        self.assertEqual(n.left.name, "a")
    else:
        self.assertEqual(n.left.operator, op)
        self.assertEqual(n.right.name, "c")


@cases(Syntax, [
    ("a || b && c", "||", "&&"), ("a && b | c", "&&", "|"),
    ("a | b ^ c", "|", "^"), ("a ^ b & c", "^", "&"), ("a & b == c", "&", "=="),
    ("a == b < c", "==", "<"), ("a === b instanceof C", "===", "instanceof"),
    ("a < b << c", "<", "<<"), ("a in b >> c", "in", ">>"),
    ("x >> b + c", ">>", "+"), ("a >>> b - c", ">>>", "-"),
    ("a + b * c", "+", "*"), ("a - b / c", "-", "/"),
    ("a + b % c", "+", "%"), ("a * b ** c", "*", "**"),
    ("a ** b ** c", "**", "**"), ("x ?? y > z", "??", ">"),
    ("a += b || c", "+=", "||"), ("a = b ?? c", "=", "??"),
    ("a == b <= c", "==", "<="), ("a < b + c", "<", "+"),
    ("x || y !== z", "||", "!=="), ("a |= b ^ c", "|=", "^"),
])
def precedence(self, s, top, right):
    n = self.expression(s)
    self.assertEqual((n.operator, n.right.operator), (top, right))


@cases(Syntax, [(op,) for op in ("!", "~", "+", "-", "void", "delete", "typeof", "++", "--")])
def unary(self, op):
    x = self.expression(op + " obj.x * 2").left
    self.assertEqual(x.operator, op)
    self.assertTrue(x.prefix)
    self.assertEqual(x.argument.kind, "MemberExpression")


@cases(Syntax, [
    ("42", "Literal", "value", 42), ("0x10", "Literal", "value", 16),
    ("0b1111", "Literal", "value", 15), ("0o17", "Literal", "value", 15),
    ("123_456n", "Literal", "raw", "123_456n"), ("1.2e-2", "Literal", "value", .012),
    ("true", "Literal", "value", True), ("false", "Literal", "value", False),
    ("null", "Literal", "value", None), (r"'a\nb'", "Literal", "value", "a\nb"),
    (r"'\x41\u{42}'", "Literal", "value", "AB"),
    ("/foo/i", "RegExpLiteral", "flags", "i"), (r"/a[\/]b+/g", "RegExpLiteral", "pattern", r"a[\/]b+"),
    ("this", "ThisExpression", "col", 0), ("super.x", "MemberExpression", "object.kind", "Super"),
    ("super()", "CallExpression", "callee.kind", "Super"),
    ("import.meta", "MetaProperty", "property.name", "meta"),
    ("new.target", "MetaProperty", "meta.name", "new"),
    ("import('./p')", "ImportExpression", "source.value", "./p"),
    ("import(url, {with: {type: 'json'}})", "ImportExpression", "options.0.kind", "ObjectExpression"),
    ("require('fs')", "CallExpression", "callee.name", "require"),
    ("(x)", "ParenthesizedExpression", "expression.name", "x"),
    ("((a))", "ParenthesizedExpression", "expression.kind", "ParenthesizedExpression"),
    ("(x,y)", "ParenthesizedExpression", "expression.kind", "SequenceExpression"),
    ("a, b, c = 1", "SequenceExpression", "expressions.2.operator", "="),
    ("a ? b : c ? d : e", "ConditionalExpression", "alternate.kind", "ConditionalExpression"),
    ("x = a ? b : c", "AssignmentExpression", "right.kind", "ConditionalExpression"),
    ("a ? x = y : z", "ConditionalExpression", "consequent.kind", "AssignmentExpression"),
    ("a ? (b) : c => d", "ConditionalExpression", "alternate.kind", "ArrowFunctionExpression"),
    ("x && y ? z : w", "ConditionalExpression", "test.operator", "&&"),
    ("a+b<c", "BinaryExpression", "left.operator", "+"),
    ("a < b > c", "BinaryExpression", "left.operator", "<"),
    ("a<b>+c", "BinaryExpression", "right.operator", "+"),
    ("a<b>-c", "BinaryExpression", "right.operator", "-"),
    ("a<b-c>(d)", "BinaryExpression", "left.right.operator", "-"),
    ("a<b>=c", "BinaryExpression", "operator", ">="),
    ("a < b > [c]", "BinaryExpression", "right.kind", "ArrayExpression"),
    ("a>>b>c", "BinaryExpression", "left.operator", ">>"),
    ("a / b / c", "BinaryExpression", "left.operator", "/"),
    ("a / /re/.test(x)", "BinaryExpression", "right.kind", "CallExpression"),
    ("x++", "UpdateExpression", "prefix", False), ("obj.a--", "UpdateExpression", "operator", "--"),
    ("a.b.c", "MemberExpression", "object.property.name", "b"),
    ("a[b,c]", "MemberExpression", "property.kind", "SequenceExpression"),
    ("a?.b", "MemberExpression", "optional", True), ("a?.[k]", "MemberExpression", "computed", True),
    ("a?.(x)", "CallExpression", "optional", True), ("a.b?.(x)", "CallExpression", "callee.property.name", "b"),
    ("a?.b.c", "MemberExpression", "object.optional", True),
    ("a?.b()[x]?.y", "MemberExpression", "object.object.callee.optional", True),
    ("a?.3:0", "ConditionalExpression", "consequent.value", .3),
    ("a.b?.[k]()", "CallExpression", "callee.optional", True),
    ("new C", "NewExpression", "arguments", None),
    ("new C()", "NewExpression", "arguments", []),
    ("new A.B(1)", "NewExpression", "callee.kind", "MemberExpression"),
    ("new F(a).m()", "CallExpression", "callee.object.kind", "NewExpression"),
    ("new new C()()", "NewExpression", "callee.kind", "NewExpression"),
    ("new C()()", "CallExpression", "callee.kind", "NewExpression"),
    ("new C<T>(x)", "NewExpression", "type_arguments.kind", "Type"),
    ("new A<B<C<D>>>", "NewExpression", "type_arguments.kind", "Type"),
    ("a(...args, last,)", "CallExpression", "arguments.0.kind", "SpreadElement"),
    ("f\n(\narg,\n)", "CallExpression", "arguments.0.name", "arg"),
    ("(0, f)(a)", "CallExpression", "callee.expression.kind", "SequenceExpression"),
    ("f<T>()", "CallExpression", "type_arguments.kind", "Type"),
    ("f<Map<string, T[]>>(x)", "CallExpression", "arguments.0.name", "x"),
    ("f<(x: A)=>B>(fn)", "CallExpression", "arguments.0.name", "fn"),
    ("a?.<Row[]>(x)", "CallExpression", "optional", True),
    ("f<T>", "InstantiationExpression", "expression.name", "f"),
    ("f<T>.bind(x)", "CallExpression", "callee.object.kind", "InstantiationExpression"),
    ("a!.b", "MemberExpression", "object.kind", "NonNullExpression"),
    ("a!!", "NonNullExpression", "expression.kind", "NonNullExpression"),
    ("x as Foo", "AsExpression", "type_annotation.kind", "Type"),
    ("x satisfies Config", "SatisfiesExpression", "expression.name", "x"),
    ("x as const satisfies Config", "SatisfiesExpression", "expression.kind", "AsExpression"),
    ("<T>x.y", "TypeAssertion", "expression.kind", "MemberExpression"),
    ("<Foo<Bar>>x", "TypeAssertion", "expression.name", "x"),
    ("await f()", "AwaitExpression", "argument.kind", "CallExpression"),
    ("await f() + y", "BinaryExpression", "left.kind", "AwaitExpression"),
    ("x => x + 1", "ArrowFunctionExpression", "body.operator", "+"),
    ("() => {}", "ArrowFunctionExpression", "body.kind", "BlockStatement"),
    ("x => ({x})", "ArrowFunctionExpression", "body.expression.kind", "ObjectExpression"),
    ("x => y => x + y", "ArrowFunctionExpression", "body.kind", "ArrowFunctionExpression"),
    ("(a,b=1) => a", "ArrowFunctionExpression", "params.1.kind", "AssignmentPattern"),
    ("(...r) => r", "ArrowFunctionExpression", "params.0.kind", "RestElement"),
    ("({a:b}) => b", "ArrowFunctionExpression", "params.0.kind", "ObjectPattern"),
    ("([a, , b]) => b", "ArrowFunctionExpression", "params.0.elements.1", None),
    ("async x => await x", "ArrowFunctionExpression", "async_", True),
    ("async (x) => await x", "ArrowFunctionExpression", "body.kind", "AwaitExpression"),
    ("async => async()", "ArrowFunctionExpression", "async_", False),
    ("async(x)", "CallExpression", "callee.name", "async"),
    ("<T,>(x: T) => x", "ArrowFunctionExpression", "type_parameters.kind", "Type"),
    ("<T extends {}>(x:T):T => x", "ArrowFunctionExpression", "return_type.kind", "Type"),
    ("async <T,>(v:T) => v", "ArrowFunctionExpression", "async_", True),
    ("(v?: X): v is Y => true", "ArrowFunctionExpression", "params.0.optional", True),
    ("(x): (X) => {return x}", "ArrowFunctionExpression", "return_type.kind", "Type"),
    ("(x): (y: Y) => X => y => x", "ArrowFunctionExpression", "body.kind", "ArrowFunctionExpression"),
    ("(function named(){})", "ParenthesizedExpression", "expression.id.name", "named"),
    ("(function*(){yield 1})", "ParenthesizedExpression", "expression.generator", True),
    ("(async function(){})", "ParenthesizedExpression", "expression.async_", True),
    ("(class X extends Y {})", "ParenthesizedExpression", "expression.super_class.name", "Y"),
    ("[,,]", "ArrayExpression", "elements", [None, None]),
    ("[1,,3,]", "ArrayExpression", "elements.1", None),
    ("[...items]", "ArrayExpression", "elements.0.kind", "SpreadElement"),
    ("[a,b=1] = vals", "AssignmentExpression", "left.elements.1.kind", "AssignmentPattern"),
    ("({x: a} = rhs)", "ParenthesizedExpression", "expression.left.kind", "ObjectPattern"),
    ("`foo`", "TemplateLiteral", "quasis.0.raw", "foo"),
    ("`a${x+y}b`", "TemplateLiteral", "expressions.0.operator", "+"),
    ("`${x,y}`", "TemplateLiteral", "expressions.0.kind", "SequenceExpression"),
    ("`${({k: v}).k}`", "TemplateLiteral", "expressions.0.kind", "MemberExpression"),
    ("tag`x`", "TaggedTemplateExpression", "tag.name", "tag"),
    ("obj.tag `${x}`", "TaggedTemplateExpression", "tag.kind", "MemberExpression"),
    ("sql<X[]>`${x}`", "TaggedTemplateExpression", "type_arguments.kind", "Type"),
    ("(a?.b)`c`", "TaggedTemplateExpression", "tag.kind", "ParenthesizedExpression"),
    ("f()`x`.y", "MemberExpression", "object.kind", "TaggedTemplateExpression"),
    ("`${`${y}`}`", "TemplateLiteral", "expressions.0.expressions.0.name", "y"),
    ("`${/}/.test(x)}`", "TemplateLiteral", "expressions.0.kind", "CallExpression"),
    ("#value in obj", "BinaryExpression", "left.kind", "PrivateIdentifier"),
    ("(<A />)", "ParenthesizedExpression", "expression.kind", "JSXElement"),
    ("<A/>", "JSXElement", "opening.self_closing", True),
    ("<A x='yes'/>", "JSXElement", "opening.attributes.0.value.value", "yes"),
    ("<A disabled />", "JSXElement", "opening.attributes.0.value", None),
    ("<Foo {...p}/>", "JSXElement", "opening.attributes.0.kind", "JSXSpreadAttribute"),
    ("<svg:path/>", "JSXElement", "opening.name.kind", "JSXNamespacedName"),
    ("<UI.Button/>", "JSXElement", "opening.name.property.name", "Button"),
    ("<a-b/>", "JSXElement", "opening.name.name", "a-b"),
    ("<A b-c={x}/>", "JSXElement", "opening.attributes.0.name.name", "b-c"),
    ("<div> a\n b </div>", "JSXElement", "children.0.value", " a\n b "),
    ("<><A/>xc<B/></>", "JSXFragment", "children.1.value", "xc"),
    ("<A>{/*empty*/}</A>", "JSXElement", "children.0.expression", None),
    ("<A>{fn(x.y)}</A>", "JSXElement", "children.0.expression.arguments.0.property.name", "y"),
    ("<A>{x && <B/>}</A>", "JSXElement", "children.0.expression.right.kind", "JSXElement"),
    ("<A>{a < b ? x : y}</A>", "JSXElement", "children.0.expression.test.operator", "<"),
    ("<C<T> x={foo} />", "JSXElement", "opening.type_arguments.kind", "Type"),
    ("<A a={/x/.test(v)}/>", "JSXElement", "opening.attributes.0.value.expression.kind", "CallExpression"),
    ("<div>{`hi ${u}`}</div>", "JSXElement", "children.0.expression.kind", "TemplateLiteral"),
    ("<div>{...kids}</div>", "JSXElement", "children.0.kind", "JSXSpreadChild"),
])
def expression_shape(self, s, kind, path, expected):
    n = self.expression(s)
    self.assertEqual(n.kind, kind, s)
    self.assertEqual(self.path(n, path), expected, s)



@cases(Syntax, [(name,) for name in (
    "async", "as", "satisfies", "type", "interface", "of", "module", "declare",
    "using", "get", "set", "from", "accessor", "abstract", "namespace", "override",
    "public", "private", "protected", "implements", "readonly", "is", "asserts",
    "infer", "keyof", "constructor", "static", "yield", "await", "let",
)])
def contextual_identifier(self, name):
    n = self.expression(name + " = 3")
    self.assertEqual((n.kind, n.left.kind, n.left.name), ("AssignmentExpression", "Identifier", name))


@cases(Syntax, [
    ("a", "shorthand", True), ("a: 1", "key.name", "a"),
    ("'a': value", "key.value", "a"), ("1: 2", "key.value", 1),
    ("[x + 1]: y", "computed", True), ("[f()]: y", "key.kind", "CallExpression"),
    ("...o", "kind", "SpreadElement"), ("m() {}", "method", True),
    ("m(x=1) {}", "value.params.0.kind", "AssignmentPattern"),
    ("[name](a) {}", "computed", True), ("*g(){yield v}", "value.generator", True),
    ("async m() {}", "value.async_", True), ("async *m() {}", "value.generator", True),
    ("get x(){return 1}", "property_kind", "get"), ("set x(v){}", "property_kind", "set"),
    ("get get(){}", "key.name", "get"), ("get(){}", "property_kind", "init"),
    ("set(){}", "key.name", "set"), ("async(){}", "value.async_", False),
    ("let: 2", "key.name", "let"), ("default: 3", "value.value", 3),
    ("get: 1", "value.value", 1), ("async: false", "value.value", False),
    ("m<T>(x:T) {return x}", "value.type_parameters.kind", "Type"),
])
def object_prop(self, member, path, value):
    n = self.expression("({" + member + ",})").expression
    self.assertEqual(n.kind, "ObjectExpression")
    self.assertEqual(self.path(n.properties[0], path), value)


@cases(Syntax, [
    ("var v;", "VariableDeclaration", "declaration_kind", "var"),
    ("let x;", "VariableDeclaration", "declarations.0.init", None),
    ("const x=1, y=f();", "VariableDeclaration", "declarations.1.init.kind", "CallExpression"),
    ("using db = connect()", "VariableDeclaration", "declaration_kind", "using"),
    ("await using db = create()", "VariableDeclaration", "await_", True),
    ("var [a,,...r] = x", "VariableDeclaration", "declarations.0.id.elements.2.kind", "RestElement"),
    ("let {x:a} = obj", "VariableDeclaration", "declarations.0.id.properties.0.value.name", "a"),
    ("let {x: {y}} = obj", "VariableDeclaration", "declarations.0.id.properties.0.value.kind", "ObjectPattern"),
    ("let {x:[a]} = obj", "VariableDeclaration", "declarations.0.id.properties.0.value.kind", "ArrayPattern"),
    ("const {y=5}=o", "VariableDeclaration", "declarations.0.id.properties.0.value.kind", "AssignmentPattern"),
    ("const {x, ...rest}=o", "VariableDeclaration", "declarations.0.id.properties.1.kind", "RestElement"),
    ("let {a:b=3}=o", "VariableDeclaration", "declarations.0.id.properties.0.value.right.value", 3),
    ("let {[k]: alias}=o", "VariableDeclaration", "declarations.0.id.properties.0.computed", True),
    ("let x!: Foo;", "VariableDeclaration", "declarations.0.definite", True),
    ("let f: (x: T) => U", "VariableDeclaration", "declarations.0.type_annotation.kind", "Type"),
    ("const {a}: T = x", "VariableDeclaration", "declarations.0.type_annotation.kind", "Type"),
    ("function f(){}", "FunctionDeclaration", "id.name", "f"),
    ("function f(a=1){}", "FunctionDeclaration", "params.0.kind", "AssignmentPattern"),
    ("function f({a = 42}={}){}", "FunctionDeclaration", "params.0.left.kind", "ObjectPattern"),
    ("function f([a,...r]){}", "FunctionDeclaration", "params.0.elements.1.kind", "RestElement"),
    ("function f(...args){}", "FunctionDeclaration", "params.0.argument.name", "args"),
    ("function* g(){yield* gen()}", "FunctionDeclaration", "body.body.0.expression.delegate", True),
    ("function* g(){yield x}", "FunctionDeclaration", "body.body.0.expression.argument.name", "x"),
    ("function* g(){yield\nx}", "FunctionDeclaration", "body.body.0.expression.argument", None),
    ("function* g(){yield /x/}", "FunctionDeclaration", "body.body.0.expression.argument.kind", "RegExpLiteral"),
    ("function* g(){const x=yield;}", "FunctionDeclaration", "body.body.0.declarations.0.init.kind", "YieldExpression"),
    ("async function f(){await foo()}", "FunctionDeclaration", "async_", True),
    ("async function* f(){yield await x}", "FunctionDeclaration", "body.body.0.expression.argument.kind", "AwaitExpression"),
    ("function f(await){return await()}", "FunctionDeclaration", "body.body.0.argument.callee.name", "await"),
    ("function f(yield){return yield+x}", "FunctionDeclaration", "body.body.0.argument.left.name", "yield"),
    ("function f(){return await / yield / x}", "FunctionDeclaration", "body.body.0.argument.operator", "/"),
    ("function f(this: T, x?: U){}", "FunctionDeclaration", "params.0.pattern.name", "this"),
    ("function f(this: T, x?: U){}", "FunctionDeclaration", "params.1.optional", True),
    ("function f<T>(x:T): T;", "FunctionDeclaration", "body", None),
    ("function f(v: unknown): asserts v is A {}", "FunctionDeclaration", "return_type.kind", "Type"),
    ("declare function f<T>(...args:T[]):void", "FunctionDeclaration", "modifiers", ["declare"]),
    ("function f(){return\n42}", "FunctionDeclaration", "body.body.0.argument", None),
    ("function f(){return ({})}", "FunctionDeclaration", "body.body.0.argument.kind", "ParenthesizedExpression"),
    (";", "EmptyStatement", "end", 1), ("{}", "BlockStatement", "body", []),
    ("{ a: x }", "BlockStatement", "body.0.kind", "LabeledStatement"),
    ("{ let x; }", "BlockStatement", "body.0.kind", "VariableDeclaration"),
    ("if(a) x();", "IfStatement", "alternate", None),
    ("if(a) x(); else y()", "IfStatement", "alternate.expression.callee.name", "y"),
    ("if(a) if(b) x(); else y()", "IfStatement", "consequent.alternate.kind", "ExpressionStatement"),
    ("if (x) /abc/.test(s)", "IfStatement", "consequent.expression.callee.object.kind", "RegExpLiteral"),
    ("for(;;);", "ForStatement", "test", None),
    ("for(let i=0;i<5;i++) f(i)", "ForStatement", "update.operator", "++"),
    ("for(i=0,j=1;;){}", "ForStatement", "init.kind", "SequenceExpression"),
    ("for (const key in o) {}", "ForInStatement", "left.declaration_kind", "const"),
    ("for (k in o) break", "ForInStatement", "left.name", "k"),
    ("for (let of things);", "ForOfStatement", "left.name", "let"),
    ("for (const [a,b] of pairs){}", "ForOfStatement", "left.declarations.0.id.kind", "ArrayPattern"),
    ("for ({k:v} of data){}", "ForOfStatement", "left.kind", "ObjectPattern"),
    ("for await (const x of data){}", "ForOfStatement", "await_", True),
    ("while (x--) continue;", "WhileStatement", "test.prefix", False),
    ("do f(); while (x)", "DoWhileStatement", "body.kind", "ExpressionStatement"),
    ("with (o) a", "WithStatement", "object.name", "o"),
    ("switch(v){case 0: x(); break; default: y();}", "SwitchStatement", "cases.1.test", None),
    ("switch(x){case 1: case 2: break}", "SwitchStatement", "cases.0.consequent", []),
    ("try{}catch(e){}", "TryStatement", "handler.param.name", "e"),
    ("try{}catch{}", "TryStatement", "handler.param", None),
    ("try{}finally{}", "TryStatement", "handler", None),
    ("try{}catch({err}){}finally{}", "TryStatement", "handler.param.kind", "ObjectPattern"),
    ("try{}catch(e:unknown){}", "TryStatement", "handler.type_annotation.kind", "Type"),
    ("throw new Error('x')", "ThrowStatement", "argument.kind", "NewExpression"),
    ("return x, y", "ReturnStatement", "argument.kind", "SequenceExpression"),
    ("break label", "BreakStatement", "label.name", "label"),
    ("continue loop", "ContinueStatement", "label.name", "loop"),
    ("loop: for(;;)break loop", "LabeledStatement", "body.kind", "ForStatement"),
    ("debugger;", "DebuggerStatement", "end", 9),
    ("class C extends B {}", "ClassDeclaration", "super_class.name", "B"),
    ("class C extends mix(A){}", "ClassDeclaration", "super_class.kind", "CallExpression"),
    ("@sealed class A {}", "ClassDeclaration", "decorators.0.expression.name", "sealed"),
    ("@lib.wrap(x) class C {}", "ClassDeclaration", "decorators.0.expression.kind", "CallExpression"),
    ("abstract class C<T> implements I<T>, J {}", "ClassDeclaration", "implements.1.kind", "Type"),
    ("class C<T> extends B<T> {}", "ClassDeclaration", "super_type_arguments.kind", "Type"),
    ("declare class C {}", "ClassDeclaration", "modifiers.0", "declare"),
    ("interface Foo<T> extends Bar<T>, X {}", "InterfaceDeclaration", "extends.0.kind", "Type"),
    ("interface Foo { [k:string]: T; }", "InterfaceDeclaration", "body.body.0.kind", "IndexSignature"),
    ("interface Foo { f?(x:A):B }", "InterfaceDeclaration", "body.body.0.optional", True),
    ("interface Foo { (v:T): U }", "InterfaceDeclaration", "body.body.0.kind", "MethodSignature"),
    ("interface Foo { x: T, y?: Q }", "InterfaceDeclaration", "body.body.1.optional", True),
    ("type T<K> = K[];", "TypeAliasDeclaration", "type_parameters.kind", "Type"),
    ("enum E { A=1, B, C=A+3 }", "EnumDeclaration", "members.2.init.operator", "+"),
    ("const enum E { A='a' }", "EnumDeclaration", "modifiers.0", "const"),
    ("declare enum E { B }", "EnumDeclaration", "members.0.id.name", "B"),
    ("namespace App.Sub {export let n=0}", "ModuleDeclaration", "id.kind", "QualifiedName"),
    ("declare module 'lib' { export function f(): void; }", "ModuleDeclaration", "id.value", "lib"),
    ("declare global {interface Window {x:number}}", "ModuleDeclaration", "body.body.0.kind", "InterfaceDeclaration"),
    ("declare const value: string", "VariableDeclaration", "modifiers", ["declare"]),
])
def statement_shape(self, s, kind, path, expected):
    body = self.clean(s).body
    self.assertEqual(len(body), 1, s)
    self.assertEqual(body[0].kind, kind, s)
    self.assertEqual(self.path(body[0], path), expected, s)


@cases(Syntax, [
    ("a = 1;", "value.value", 1), ("#x;", "key.kind", "PrivateIdentifier"),
    ("static x;", "static", True), ("static() {}", "static", False),
    ("static { this.x = 1; }", "kind", "StaticBlock"),
    ("[key] = x;", "computed", True), ("[foo()]() {}", "key.kind", "CallExpression"),
    ("m() {}", "method_kind", "method"), ("get(){}", "key.name", "get"),
    ("get get(){return 1;}", "method_kind", "get"), ("set set(v){}", "method_kind", "set"),
    ("get #name(){}", "key.name", "name"), ("*g(){yield 1;}", "value.generator", True),
    ("async m(){}", "value.async_", True), ("async *gen(){}", "value.generator", True),
    ("static async fn(){}", "value.async_", True),
    ("constructor(x) {this.x=x;}", "method_kind", "constructor"),
    ("constructor(private x:T){}", "value.params.0.kind", "ParameterProperty"),
    ("constructor(public readonly x:T){}", "value.params.0.modifiers.1", "readonly"),
    ("@dec() x=foo();", "decorators.0.expression.kind", "CallExpression"),
    ("@decorator method(){}", "decorators.0.expression.name", "decorator"),
    ("@decorate(x) [k](){}", "computed", True),
    ("accessor x = 1;", "accessor", True),
    ("public readonly x!: Foo;", "definite", True),
    ("private x?: number;", "optional", True), ("override foo(){}", "modifiers.0", "override"),
    ("m<T>(v:T): T {return v}", "value.type_parameters.kind", "Type"),
    ("abstract foo():void;", "value.body", None), ("f(v:string);", "value.body", None),
    ("[key:string]: unknown;", "kind", "IndexSignature"),
    ("declare name: string;", "modifiers.0", "declare"),
])
def class_member(self, s, path, value):
    member = self.clean("class A {" + s + "}").body[0].body.body[0]
    self.assertEqual(self.path(member, path), value)



@cases(Syntax, [
    ("import 'mod'", "ImportDeclaration", "specifiers", []),
    ("import def from 'mod'", "ImportDeclaration", "specifiers.0.imported_name", "default"),
    ("import * as ns from 'mod'", "ImportDeclaration", "specifiers.0.local.name", "ns"),
    ("import a, * as b from 'mod'", "ImportDeclaration", "specifiers.1.imported_name", "*"),
    ("import {a} from 'mod'", "ImportDeclaration", "specifiers.0.local.name", "a"),
    ("import {a as b} from 'mod'", "ImportDeclaration", "specifiers.0.imported.name", "a"),
    ("import def,{a,b as c,} from 'mod'", "ImportDeclaration", "specifiers.2.local.name", "c"),
    ("import {'x-y' as x} from 'mod'", "ImportDeclaration", "specifiers.0.imported_name", "x-y"),
    ("import type {Foo} from 'mod'", "ImportDeclaration", "type_only", True),
    ("import type X from 'mod'", "ImportDeclaration", "type_only", True),
    ("import type from 'mod'", "ImportDeclaration", "type_only", False),
    ("import {type X,Y} from 'mod'", "ImportDeclaration", "specifiers.0.type_only", True),
    ("import {type as T} from 'mod'", "ImportDeclaration", "specifiers.0.imported_name", "type"),
    ("import data from 'a' with {type:'json'}", "ImportDeclaration", "attributes.keyword", "with"),
    ("import data from 'a' assert {type:'json'}", "ImportDeclaration", "attributes.keyword", "assert"),
    ("import x = require('mod')", "ImportEqualsDeclaration", "expression.callee.name", "require"),
    ("import x = A.B", "ImportEqualsDeclaration", "expression.property.name", "B"),
    ("export = x", "ExportAssignment", "expression.name", "x"),
    ("export as namespace X", "NamespaceExportDeclaration", "id.name", "X"),
    ("export import X = require('x')", "ExportNamedDeclaration", "declaration.kind", "ImportEqualsDeclaration"),
    ("export default 1", "ExportDefaultDeclaration", "declaration.value", 1),
    ("export default class {}", "ExportDefaultDeclaration", "declaration.id", None),
    ("export default function(){}", "ExportDefaultDeclaration", "declaration.kind", "FunctionDeclaration"),
    ("export default async function f(){}", "ExportDefaultDeclaration", "declaration.async_", True),
    ("export default () => 2", "ExportDefaultDeclaration", "declaration.kind", "ArrowFunctionExpression"),
    ("export const x = 1", "ExportNamedDeclaration", "declaration.declaration_kind", "const"),
    ("export function foo(){}", "ExportNamedDeclaration", "declaration.id.name", "foo"),
    ("export class A {}", "ExportNamedDeclaration", "declaration.kind", "ClassDeclaration"),
    ("export interface Props {}", "ExportNamedDeclaration", "declaration.kind", "InterfaceDeclaration"),
    ("export type Foo = string", "ExportNamedDeclaration", "declaration.kind", "TypeAliasDeclaration"),
    ("export {a, b as c}", "ExportNamedDeclaration", "specifiers.1.exported.name", "c"),
    ("export {a as default}", "ExportNamedDeclaration", "specifiers.0.exported.name", "default"),
    ("export {a as 'x-y'}", "ExportNamedDeclaration", "specifiers.0.exported.value", "x-y"),
    ("export {a as b} from 'mod'", "ExportNamedDeclaration", "source.value", "mod"),
    ("export * from 'mod'", "ExportAllDeclaration", "source.value", "mod"),
    ("export * as ns from 'mod'", "ExportAllDeclaration", "exported.name", "ns"),
    ("export type * from 'mod'", "ExportAllDeclaration", "type_only", True),
    ("export type {A, B} from 'm'", "ExportNamedDeclaration", "type_only", True),
    ("export {type T as U} from 'm'", "ExportNamedDeclaration", "specifiers.0.type_only", True),
    ("export * from 'm' with {type:'json'}", "ExportAllDeclaration", "attributes.keyword", "with"),
])
def modules(self, s, kind, path, expected):
    n = self.clean(s).body[0]
    self.assertEqual(n.kind, kind)
    self.assertEqual(self.path(n, path), expected)


@cases(Syntax, [(typ,) for typ in (
    "T", "string", "any", "never", "null", "unknown", "undefined", "this", "unique symbol",
    "'foo' | 'bar'", "-1 | 0 | 1", "true | false", "A.B.C", "typeof other.name",
    'typeof import("pkg").f', "import('pkg').Type", "typeof f<T>", "keyof typeof Obj",
    "keyof Model", "K & keyof T", "ReadonlyArray<T>", "A<B<C<D>>>", "Foo<Bar<X>, Y>.Z<T>",
    "T[][]", "T[K]", "T['prop'][number]", "readonly T[]", "[A, B?]",
    "readonly [id: number, ...items: T[]]", "Array<[T, U | V]>", "A & (B | C)",
    "(A | B)[]", "A | B & C", "| A | B", "& Foo & Bar", "T extends U ? X : Y",
    "T extends infer X ? X extends U ? X : never : null", "X extends string ? 0 : Y extends Z ? 1 : 2",
    "{ [P in keyof T]?: T[P] }", "{x: number; fn(a:T): U}", "Record<string, {a:T; b:U}>",
    "() => void", "(x: T, y?: T) => T", "<T extends X>(arg: T) => T",
    "new (arg:T) => Foo<T>", "abstract new <T>() => Box<T>", "((a: T) => U) | null",
    "(s: string) => (x: T) => U", "(x:unknown) => x is string", "Promise<() => void>",
    "`a${string}`", "`pre${keyof T & string}${number}` | false", "`${`a${number}`}`",
)])
def exact_type(self, typ):
    s = "let x : /*type*/ " + typ + " /*end*/ = use(y); next(x)"
    tree = self.clean(s, typescript=True)
    decl = tree.body[0].declarations[0]
    self.assertEqual(decl.type_annotation.kind, "Type")
    self.assertEqual(decl.type_annotation.text(s), typ)
    self.assertEqual(decl.init.callee.name, "use")
    self.assertEqual(tree.body[1].expression.callee.name, "next")


@cases(Syntax, [
    ("return\nx", "ReturnStatement ExpressionStatement"),
    ("return\n{}", "ReturnStatement BlockStatement"),
    ("return\u2028(1)", "ReturnStatement ExpressionStatement"),
    ("break\nlabel", "BreakStatement ExpressionStatement"),
    ("continue\r\nloop", "ContinueStatement ExpressionStatement"),
    ("throw x\ny", "ThrowStatement ExpressionStatement"),
    ("debugger\nfoo()", "DebuggerStatement ExpressionStatement"),
    ("do {} while(x) foo()", "DoWhileStatement ExpressionStatement"),
    ("async\nfunction f(){}", "ExpressionStatement FunctionDeclaration"),
    ("async/*\n*/function f(){}", "ExpressionStatement FunctionDeclaration"),
    ("let n=1\n++n", "VariableDeclaration ExpressionStatement"),
    ("let n=x\n--y", "VariableDeclaration ExpressionStatement"),
    ("a\nb", "ExpressionStatement ExpressionStatement"),
    ("a\n(b)", "ExpressionStatement"), ("a\n[b]", "ExpressionStatement"),
    ("a\n.b", "ExpressionStatement"), ("a\n?.b", "ExpressionStatement"),
    ("a\n+b", "ExpressionStatement"), ("a\n-b", "ExpressionStatement"),
    ("a\n/b/g", "ExpressionStatement"), ("a\n`str`", "ExpressionStatement"),
    ("a\n++b", "ExpressionStatement ExpressionStatement"),
    ("a/*\n*/--b", "ExpressionStatement ExpressionStatement"),
    ("a\u2029b", "ExpressionStatement ExpressionStatement"),
    ("x = 1\nconst y = 2", "ExpressionStatement VariableDeclaration"),
    ("async\nx=>x", "ExpressionStatement ExpressionStatement"),
    ("let x\nlet y", "VariableDeclaration VariableDeclaration"),
    ("let\nx=1", "VariableDeclaration"), ("using\nx=1", "ExpressionStatement ExpressionStatement"),
    ("function f(){} /x/.test(s)", "FunctionDeclaration ExpressionStatement"),
    ("if(x){} /re/.exec(s)", "IfStatement ExpressionStatement"),
    ("{} /x/.test(y)", "BlockStatement ExpressionStatement"),
    ("x = {} / 2 / n", "ExpressionStatement"),
    ("<!-- ignored\nx()\n--> end", "ExpressionStatement"),
    ("#!/usr/bin/js\nfoo()", "ExpressionStatement"),
    ("function f(x: X): X;\nfunction f(x) {return x}", "FunctionDeclaration FunctionDeclaration"),
])
def asi(self, source, sequence):
    self.assertEqual([n.kind for n in self.clean(source).body], sequence.split())


@cases(Syntax, [(s,) for s in (
    "const = ;", "throw\nx;", "x\n=> y;", "(a,b)\n=>z;", "async (x)\n=>x;",
    "a?.b`tag`;", "a?.b.c`tag`;", "a?.`tag`;", "fn?.()`x`;", "let x = ;",
    "x + ;", "let bad = (one; two);", "a = @;", "x = \x00;", "const f = x => ;",
    "const name = 'bad\n;", "if (a + ) {};", "try {}", "foo(;);", "f(a + ,b);",
    "x = {k: ; inner()};", "const x = [1,+];", "const f = (x => );",
)])
def recover(self, broken):
    source = broken + "\nconst next = ok();"
    tree = js.parse(source)
    self.assertTrue(validate(self, tree, source), source)
    self.assertEqual(tree.body[-1].declarations[0].init.callee.name, "ok")



class JSX(TreeCase):
    def trees(self, source, tsx=False):
        # Auto-detection and the extension-specific parser must both
        # produce these shapes. Exercise the trivia-preserving lexer too.
        for flags in ({}, dict(typescript=tsx, jsx=True)):
            stream = js.tokens(source, **flags)
            self.assertEqual("".join(t.text for t in stream), source)
            yield self.clean(source, **flags), stream

    def roots(self, source, tsx=False):
        for tree, tokens in self.trees(source, tsx):
            self.assertEqual(len(tree.body), 1)
            statement = tree.body[0]
            self.assertEqual(statement.kind, "ExpressionStatement")
            root = statement.expression
            self.assertEqual(root.text(source), source)
            yield root, tokens

    def test_location_after_multiline_attribute_and_text(self):
        source = '<p a="one\r\ntwo">\u2028 // x\r\n{user}\n</p>'
        for p, stream in self.roots(source):
            text, container, tail = p.children
            self.assertEqual((text.line, text.col, text.end_line), (2, 5, 4))
            self.assertEqual((container.line, container.col, container.expression.name), (4, 0, "user"))
            self.assertEqual((tail.value, p.closing.line, p.closing.col), ("\n", 5, 0))
            self.assertEqual(stream[0].pair, len(stream) - 1)
            self.assertEqual([t.start for t in stream if t.kind == "jsx_text"], [text.start, tail.start])

    def test_explicit_tsx_bare_angle_is_text(self):
        source = "<T>(x) => x</T>"
        node = self.expression(source, typescript=True, jsx=True)
        self.assertEqual(node.kind, "JSXElement")
        self.assertEqual(node.children[0].value, "(x) => x")
        self.assertEqual([t.text for t in js.tokens(source) if t.kind == "jsx_text"], ["(x) => x"])

    def test_boolean_extends(self):
        for root, _ in self.roots("<Box extends>text</Box>", True):
            attr, = root.opening.attributes
            self.assertEqual((attr.name.name, attr.value), ("extends", None))

    def test_comment_markers_in_many_text_nodes(self):
        # Treating these as JS trivia during lookahead used to scan to
        # EOF for every single tag. No comments, terminators or newlines.
        source = "q ? x : <X>//</X>;(<X>/*</X>);" * 2000
        tree = self.clean(source, typescript=True, jsx=True)
        self.assertEqual(len(tree.body), 4000)
        for first, second in zip(tree.body[::2], tree.body[1::2]):
            self.assertEqual(first.expression.alternate.children[0].value, "//")
            self.assertEqual(second.expression.expression.children[0].value, "/*")

    def test_nested_jsx_depth_preserves_top_level(self):
        source = "const p = " + "<X value={" * 1000 + "x" + "}/>" * 1000 + "; render(<Y/>);"
        tree = js.parse(source, True, True)
        self.assertEqual(len(validate(self, tree, source)), 1)
        self.assertEqual(tree.body[0].declarations[0].init.kind, "JSXElement")
        self.assertEqual(tree.body[1].expression.arguments[0].opening.name.name, "Y")

    def test_cli_extension_modes(self):
        import tempfile
        path = SCRIPTS / "jh_jsparse.py"
        with tempfile.TemporaryDirectory() as tmp:
            for suffix, source, expected in [
                (".ts", "const id = <T>(x:T)=>x;", "ArrowFunctionExpression"),
                (".tsx", "const id = <T>(x:T)=>x;", "Unknown"),
                (".tsx", "const id = <T,>(x:T)=><X/>;", "ArrowFunctionExpression"),
                (".jsx", "const x = <T>(x) => x</T>", "JSXElement"),
                (".js", "const x = <T/>", "JSXElement"),
            ]:
                sample = Path(tmp) / ("test" + suffix)
                sample.write_text(source, encoding="utf8")
                args = [sys.executable, "-I", "-B", str(path), "--stats", str(sample)]
                stats = json.loads(subprocess.check_output(args))
                self.assertEqual(stats["counts"].get(expected), 1)
                self.assertEqual(stats["unknown_count"], int(expected == "Unknown"))

    def test_typed_component_bindings(self):
        source = ("import {UI} from 'kit'; const render = "
                  "({x: value = 1, ...rest}: Props) => <UI.Row {...rest} label={value}>{value}</UI.Row>")
        for tree, _ in self.trees(source, True):
            root = js.scopes(tree)
            self.assertIsNone(root.error)
            fn = root.children[0]
            self.assertEqual(set(fn.bindings), {"value", "rest"})
            row = tree.body[1].declarations[0].init.body
            self.assertIs(root.resolve(row.opening.name.object), root.bindings["UI"])
            self.assertIsNone(root.resolve(row.opening.name.property))
            self.assertIs(root.resolve(row.opening.attributes[0].expression), fn.bindings["rest"])
            self.assertIs(root.resolve(row.opening.attributes[1].value.expression), fn.bindings["value"])
            self.assertIs(root.resolve(row.children[0].expression), fn.bindings["value"])


@cases(JSX, [(raw,) for raw in (
    "'", '"', "don't", 'say "hello"', "‘quotes’", "\\", r"\n\t", "`", "$", "$5.00",
    "//", "https://a.test/x?q=1&v=2", "/* not a comment */", "*/", "#!", "-->", "=>",
    ">", ">>", "a >= b", "}", "}}", "/>", "a && b", "||", "??", " .:;?!,@#%^=+-~| ",
    "(parentheses)", "[a, b]", "0", "null", "return", "function", "class", "async",
    " ", "\t", "\n", "\r", "\r\n", "\u2028", "\u2029", "\xa0", "first\n  second\r\n",
    "\x00", "\ud800", "Résumé — 日本語 🔆", "&", "&amp;", "&lt;&gt;", "&quot;&apos;",
    "&#125;", "&#x7B;", "&#x1F384;", "&nbsp;&copy;&hellip;", "&unknown;", "&amp",
    "it's > 2} // see https://docs.test/ /* ok */",
)])
def raw_child(self, raw):
    source = "<p>" + raw + "{next}</p>"
    for p, stream in self.roots(source):
        self.assertEqual(p.kind, "JSXElement")
        text, expr = p.children
        self.assertEqual((text.kind, text.value, text.text(source)), ("JSXText", raw, raw))
        self.assertEqual((expr.kind, expr.expression.name), ("JSXExpressionContainer", "next"))
        self.assertEqual([(t.kind, t.text) for t in stream if t.start == 3], [("jsx_text", raw)])
        self.assertEqual(p.closing.name.name, "p")


@cases(JSX, [
    ("<A/>", "", None), ("<A></A>", "", None), ("<></>", "", None),
    ("<>foo</>", "JSXText", None),
    ("<A>{}</A>", "JSXExpressionContainer", None),
    ("<A>{/* hello */}</A>", "JSXExpressionContainer", None),
    ("<A>{//hello\n}</A>", "JSXExpressionContainer", None),
    ("<A>{...items}</A>", "JSXSpreadChild", "Identifier"),
    ("<>{...get().items}</>", "JSXSpreadChild", "MemberExpression"),
    ("<A>{...a}{...b}</A>", "JSXSpreadChild JSXSpreadChild", "Identifier"),
    ("<A>{false}</A>", "JSXExpressionContainer", "Literal"),
    ("<A>{x}{y}</A>", "JSXExpressionContainer JSXExpressionContainer", "Identifier"),
    ("<A><B/><C/></A>", "JSXElement JSXElement", None),
    ("<A><><B/></></A>", "JSXFragment", None),
    ("<><>a</><>b</></>", "JSXFragment JSXFragment", None),
    ("<A> <B/> <C/> </A>", "JSXText JSXElement JSXText JSXElement JSXText", None),
    ("<><A>x</A>tail{/*x*/}<B/></>", "JSXElement JSXText JSXExpressionContainer JSXElement", None),
    ("<A>head{n}<B/>{...c}<></>tail</A>",
     "JSXText JSXExpressionContainer JSXElement JSXSpreadChild JSXFragment JSXText", "Identifier"),
])
def child_sequence(self, source, order, kind):
    for node, _ in self.roots(source):
        fragment = source.startswith("<>")
        self.assertEqual(node.kind, "JSXFragment" if fragment else "JSXElement")
        self.assertEqual([kid.kind for kid in node.children], order.split())
        self.assertEqual(node.opening.kind, "JSXOpeningFragment" if fragment else "JSXOpeningElement")
        self.assertEqual(node.closing is None, node.opening.self_closing)
        if node.closing:
            self.assertEqual(node.closing.kind, "JSXClosingFragment" if fragment else "JSXClosingElement")
        expr = next((n.expression for n in node.children if n.kind in
                     ("JSXExpressionContainer", "JSXSpreadChild")), None)
        self.assertEqual(expr.kind if expr else None, kind)


@cases(JSX, [(tag, "JSXIdentifier", "name", tag) for tag in (
    "a", "div", "h1", "input", "my-custom-tag", "X", "X-2", "_View", "$View", "écran", "按钮",
    "class", "function", "return", "default", "this", "await", "async",
)] + [
    ("UI.Button", "JSXMemberExpression", "property.name", "Button"),
    ("UI.Foo.Bar", "JSXMemberExpression", "object.property.name", "Foo"),
    ("this.render", "JSXMemberExpression", "object.name", "this"),
    ("motion.div", "JSXMemberExpression", "object.name", "motion"),
    ("svg:path", "JSXNamespacedName", "property.name", "path"),
    ("xlink:href", "JSXNamespacedName", "object.name", "xlink"),
])
def tag(self, tag, kind, path, value):
    source = "<" + tag + ">text</" + tag + ">"
    for root, _ in self.roots(source):
        for name in (root.opening.name, root.closing.name):
            self.assertEqual((name.kind, name.text(source)), (kind, tag))
            self.assertEqual(self.path(name, path), value)
        self.assertEqual(root.children[0].value, "text")


@cases(JSX, [
    ('disabled', "name.name", "disabled"), ('autoFocus', "value", None),
    ('data-active', "value", None), ('aria-current="page"', "name.name", "aria-current"),
    ('xml:lang="fr"', "name.kind", "JSXNamespacedName"),
    ('xlink:href="#x"', "name.property.name", "href"),
    ('class="x"', "name.name", "class"), ('function={callback}', "value.expression.name", "callback"),
    ('type="button"', "value.value", "button"), ('as="header"', "name.name", "as"),
    ('extends={x}', "value.expression.name", "x"), ('extendsView', "value", None),
    ('satisfies="x"', "name.name", "satisfies"), ('a=""', "value.value", ""),
    ('a="x > y"', "value.value", "x > y"), ("a='a < b'", "value.value", "a < b"),
    ('a="/> </p> {x}"', "value.value", "/> </p> {x}"),
    ('a="https://example.org/"', "value.value", "https://example.org/"),
    ("a='// /* */'", "value.value", "// /* */"),
    ('a="it\'s fine"', "value.value", "it's fine"), ("a='\"ok\"'", "value.value", '"ok"'),
    ('a="a\nb"', "value.value", "a\nb"), ('a="a\r\nb"', "value.value", "a\r\nb"),
    (r'a="\n\u0061"', "value.value", r"\n\u0061"),
    ('a="&gt;&#123;"', "value.value", ">{"),
    ('a={true}', "value.expression.value", True), ('a={null}', "value.expression.value", None),
    ('a={1+2}', "value.expression.operator", "+"),
    ('a={{color:"red"}}', "value.expression.properties.0.value.value", "red"),
    ('a=<Icon/>', "value.opening.name.name", "Icon"),
    ('a=<i>Hi</i>', "value.children.0.value", "Hi"),
    ('a=<><Icon/></>', "value.kind", "JSXFragment"),
    ('a=<UI.Icon b={user}/>', "value.opening.attributes.0.value.expression.name", "user"),
    ('a={<i/>}', "value.expression.opening.self_closing", True),
    ('a={<B c={<D/>}/>}', "value.expression.opening.attributes.0.value.expression.opening.name.name", "D"),
    ('a=<B c=<D/>/>', "value.opening.attributes.0.value.kind", "JSXElement"),
    ('{...p}', "expression.name", "p"), ('{...get()}', "expression.kind", "CallExpression"),
    ('{...{a: 1}}', "expression.properties.0.key.name", "a"),
    ('{...(ok ? x : y)}', "expression.expression.kind", "ConditionalExpression"),
])
def attribute(self, raw, path, value):
    source = "<Box " + raw + " last>child</Box>"
    for root, _ in self.roots(source):
        attr, last = root.opening.attributes
        self.assertEqual(attr.text(source), raw)
        self.assertEqual(attr.kind, "JSXSpreadAttribute" if raw.startswith("{") else "JSXAttribute")
        self.assertEqual(self.path(attr, path), value)
        self.assertEqual((last.name.name, last.value, root.children[0].value), ("last", None, "child"))


@cases(JSX, [
    ("<Box // > { </Box> \" '\n a={v}/>", "// > { </Box> \" '"),
    ("<Box// comment\ra={v}/>", "// comment"),
    ("<Box // one\r\na={v}/>", "// one"),
    ("<Box // two\u2028a={v}/>", "// two"),
    ("<Box // three\u2029a={v}/>", "// three"),
    ("<Box /* < > / */ a={v}/>", "/* < > / */"),
    ("<Box/* x */a={v}/>", "/* x */"),
    ("<Box a /* before = */ ={v}/>", "/* before = */"),
    ("<Box a // before =\n ={v}/>", "// before ="),
    ("<Box a=/* after = */{v}/>", "/* after = */"),
    ("<Box a=// after =\n{v}/>", "// after ="),
    ("<Box a={/* inside */v}/>", "/* inside */"),
    ("<Box a={// start\n v}/>", "// start"),
    ("<Box a={v /* end */}/>", "/* end */"),
    ("<Box a={v // end\n}/>", "// end"),
    ("<Box a={v} /* before slash */ />", "/* before slash */"),
    ("<Box a={v} // before slash />\n />", "// before slash />"),
    ("<Box a={v} // // >\n b/>", "// // >"),
    ('<Box a={v} b="x" // "comment"\n c/>', '// "comment"'),
    ("<Box a={v} /* a\nb */ b/>", "/* a\nb */"),
    ("<Box a={v} // >\n>child</Box>", "// >"),
    ("<Box a={v}>{/* child */}</Box>", "/* child */"),
    ("<Box a={v}>{// child >\n}</Box>", "// child >"),
    ("<Box a={v}>end</Box /* ok */>", "/* ok */"),
    ("<Box a={v}>end</Box // ok\n>", "// ok"),
    ("<Box a={v}>end</ /* close */ Box>", "/* close */"),
    ("<Box a={v} b=<Leaf /* nested */ /> />", "/* nested */"),
    ("<Box a={v} b={<Leaf // nested\n/>} />", "// nested"),
    ("<Box a={v} {.../* spread */rest}/>", "/* spread */"),
    ("<Box a={v} b={() => /* return */ <Icon/>}/>", "/* return */"),
])
def tag_comments(self, source, comment):
    for box, stream in self.roots(source):
        self.assertEqual([t.text for t in stream if t.kind == "comment"], [comment])
        self.assertEqual(box.kind, "JSXElement")
        self.assertEqual((box.opening.name.name, box.opening.attributes[0].name.name), ("Box", "a"))
        self.assertEqual(box.opening.attributes[0].value.expression.name, "v")
        self.assertEqual(stream[0].pair, len(stream) - 1)


@cases(JSX, [("<T>text</ /*x*/ T>", "/*x*/"), ("<T>text</ //x\n T>", "//x"),
             ("< /*x*/ T>text</T>", "/*x*/"), ("<T /*x*/ >text</T>", "/*x*/")])
def plain_tag_comment(self, source, comment):
    for node, stream in self.roots(source, True):
        self.assertEqual((node.opening.name.name, node.closing.name.name), ("T", "T"))
        self.assertEqual(node.children[0].value, "text")
        self.assertEqual([t.text for t in stream if t.kind == "comment"], [comment])


# Each grammar is entered from two different lexer return modes. A final
# attribute or text sibling checks the transition back out of the container.
_CONTAINER_EXPRESSIONS = [
    ("n * (a+b)", "BinaryExpression", "right.expression.operator", "+"),
    ("n < limit", "BinaryExpression", "operator", "<"),
    ("a,b,c", "SequenceExpression", "expressions.2.name", "c"),
    ("user?.profile?.[id]", "MemberExpression", "property.name", "id"),
    ("fn?.(x)", "CallExpression", "optional", True),
    ("{...base, color: 'red'}", "ObjectExpression", "properties.0.kind", "SpreadElement"),
    ("[<i/>, <b/>]", "ArrayExpression", "elements.1.opening.name.name", "b"),
    ("({node: <b/>})", "ParenthesizedExpression", "expression.properties.0.value.kind", "JSXElement"),
    ("() => 1", "ArrowFunctionExpression", "body.value", 1),
    ("x => <X v={x}/>", "ArrowFunctionExpression", "body.opening.attributes.0.value.expression.name", "x"),
    ("() => { return <p/>; }", "ArrowFunctionExpression", "body.body.0.argument.kind", "JSXElement"),
    ("async () => await save()", "ArrowFunctionExpression", "body.kind", "AwaitExpression"),
    ("evt => () => fn(evt)", "ArrowFunctionExpression", "body.body.arguments.0.name", "evt"),
    ("function () { return <x/> }", "FunctionExpression", "body.body.0.argument.opening.name.name", "x"),
    ("ok ? <Yes/> : <No/>", "ConditionalExpression", "alternate.opening.name.name", "No"),
    ("x ? y ? <A/> : <B/> : <C/>", "ConditionalExpression", "consequent.alternate.opening.name.name", "B"),
    ("x ? null : y ? <A/> : <B/>", "ConditionalExpression", "alternate.consequent.opening.name.name", "A"),
    ("q ? (x) : y => <b/>", "ConditionalExpression", "alternate.body.kind", "JSXElement"),
    ("a<b?<b/>:<i/>", "ConditionalExpression", "test.operator", "<"),
    ("a < b && <b/>", "LogicalExpression", "left.operator", "<"),
    ("ready && count && <i/>", "LogicalExpression", "right.opening.name.name", "i"),
    ("ok && (<A/> || <B/>)", "LogicalExpression", "right.expression.operator", "||"),
    ("user?.name ?? <em>none</em>", "LogicalExpression", "right.children.0.value", "none"),
    ("<Card/>", "JSXElement", "opening.name.name", "Card"),
    ("<>x{/* a */}<b/></>", "JSXFragment", "children.1.expression", None),
    ("<A x={<B y={<C/>}/>}/>", "JSXElement",
     "opening.attributes.0.value.expression.opening.attributes.0.value.expression.opening.name.name", "C"),
    ("<A>{x && <B/>}</A>", "JSXElement", "children.0.expression.right.opening.name.name", "B"),
    ("<A x=<B/>/>", "JSXElement", "opening.attributes.0.value.kind", "JSXElement"),
    ("items.map(x => <li>{x}</li>)", "CallExpression", "arguments.0.body.children.0.expression.name", "x"),
    ("items.map((x, i) => (<Row key={i}/>))", "CallExpression", "arguments.0.params.1.name", "i"),
    ("items?.map(({v}) => <>{v}</>)", "CallExpression", "arguments.0.body.kind", "JSXFragment"),
    ("rows.map(x => x.ok && <R/>)", "CallExpression", "arguments.0.body.operator", "&&"),
    ("rows.map(x => x.ok ? <R/> : null)", "CallExpression", "arguments.0.body.consequent.kind", "JSXElement"),
    ("rows.map(x => { /*x*/return <R/> })", "CallExpression", "arguments.0.body.body.0.kind", "ReturnStatement"),
    ("rows.map(x => x.map(y => <b>{y}</b>))", "CallExpression", "arguments.0.body.arguments.0.body.kind", "JSXElement"),
    ("`https://x/${a}/${b}`", "TemplateLiteral", "expressions.1.name", "b"),
    ("`hello ${user.name}!`", "TemplateLiteral", "quasis.1.raw", "!"),
    ("`${on ? `${n}` : ''}`", "TemplateLiteral", "expressions.0.consequent.expressions.0.name", "n"),
    ("`${<p> } // </p>}`", "TemplateLiteral", "expressions.0.children.0.value", " } // "),
    ("tag`${<B x={v}/>}`", "TaggedTemplateExpression", "quasi.expressions.0.opening.name.name", "B"),
    ("`${/* x */v}`", "TemplateLiteral", "expressions.0.name", "v"),
    ("a / b / c", "BinaryExpression", "left.operator", "/"),
    ("/[>}/]/g.test(s)", "CallExpression", "callee.object.pattern", "[>}/]"),
    (r"/<\/a>/.test(s) && <A/>", "LogicalExpression", "left.callee.object.kind", "RegExpLiteral"),
    ("value / /a/.exec(s).length", "BinaryExpression", "right.object.callee.object.kind", "RegExpLiteral"),
    ("<A/> / n / d", "BinaryExpression", "left.left.kind", "JSXElement"),
]

_TSX_EXPRESSIONS = [
    ("user!.name", "MemberExpression", "object.kind", "NonNullExpression"),
    ("v as Foo", "AsExpression", "type_annotation.kind", "Type"),
    ("(v as Foo)!.x", "MemberExpression", "object.expression.expression.kind", "AsExpression"),
    ("v! as const", "AsExpression", "expression.kind", "NonNullExpression"),
    ("v satisfies Foo", "SatisfiesExpression", "expression.name", "v"),
    ("({color: value} satisfies Style)", "ParenthesizedExpression", "expression.kind", "SatisfiesExpression"),
    ("v as T satisfies U", "SatisfiesExpression", "expression.kind", "AsExpression"),
    ("items.filter((v): v is T => !!v)", "CallExpression", "arguments.0.return_type.kind", "Type"),
    ("(x: Item) => <Item value={x}/>", "ArrowFunctionExpression", "params.0.type_annotation.kind", "Type"),
    ("q ? (x: X): Y => <B/> : null", "ConditionalExpression", "consequent.return_type.kind", "Type"),
    ("() : JSX.Element => <b/>", "ArrowFunctionExpression", "body.kind", "JSXElement"),
    ("<T,>(x:T)=> <B v={x}/>", "ArrowFunctionExpression", "type_parameters.kind", "Type"),
    ("<T = unknown,>(x:T)=> <B/>", "ArrowFunctionExpression", "body.opening.name.name", "B"),
    ("v as Map<K, V> / n", "BinaryExpression", "left.kind", "AsExpression"),
    ("fn<T> / n", "BinaryExpression", "left.kind", "InstantiationExpression"),
    ("v! / n", "BinaryExpression", "left.kind", "NonNullExpression"),
    ("v as number < n ? <Y/> : <N/>", "ConditionalExpression", "test.left.kind", "AsExpression"),
    ("f<A<B>>(v) < n && <Y/>", "LogicalExpression", "left.left.type_arguments.kind", "Type"),
    ("fn?.<T>(item)", "CallExpression", "type_arguments.kind", "Type"),
    ("tag<T>`${<Y/>}`", "TaggedTemplateExpression", "type_arguments.kind", "Type"),
    ("<List<Row> rows={rows}/>", "JSXElement", "opening.type_arguments.kind", "Type"),
]


@cases(JSX, [(*example, tsx, attr)
             for tsx, examples in ((False, _CONTAINER_EXPRESSIONS), (True, _TSX_EXPRESSIONS))
             for example in examples for attr in (False, True)])
def container(self, expr, kind, path, value, tsx, attr):
    source = ("<Box v={" + expr + "} end/>" if attr else "<Box>{" + expr + "}end</Box>")
    for box, _ in self.roots(source, tsx):
        if attr:
            item, sibling = box.opening.attributes
            self.assertEqual((item.name.name, sibling.name.name), ("v", "end"))
            container = item.value
        else:
            container, sibling = box.children
            self.assertEqual((sibling.kind, sibling.value), ("JSXText", "end"))
        self.assertEqual(container.kind, "JSXExpressionContainer")
        root = container.expression
        self.assertEqual((root.kind, root.text(source)), (kind, expr))
        self.assertEqual(self.path(root, path), value)


@cases(JSX, [(pattern, path, tag) for pattern, path in [
    ("function f(){return @}", "body.body.0.argument"),
    ("function f(){return /*ok*/ @}", "body.body.0.argument"),
    ("function f(){return (\n @\n)}", "body.body.0.argument.expression"),
    ("const f = x => @", "declarations.0.init.body"),
    ("const f = () => /*no newline rule here*/\n@", "declarations.0.init.body"),
    ("render(@)", "expression.arguments.0"),
    ("(@)", "expression.expression"),
    ("render(x, @)", "expression.arguments.1"),
    ("[x, @]", "expression.elements.1"),
    ("x, @", "expression.expressions.1"),
    ("x ? @ : null", "expression.consequent"),
    ("x ? null : @", "expression.alternate"),
    ("const obj = {node: @}", "declarations.0.init.properties.0.value"),
    ("x && @", "expression.right"),
    ("x || @", "expression.right"),
    ("x ?? @", "expression.right"),
    ("x = @", "expression.right"),
    ("x ??= @", "expression.right"),
    ("const el = @", "declarations.0.init"),
    ("export default @", "declaration"),
    ("function* g(){ yield @; }", "body.body.0.expression.argument"),
    ("function f(){throw @}", "body.body.0.argument"),
    ("const el = x < @", "declarations.0.init.right"),
    ("const el = n < max ? @ : 0", "declarations.0.init.consequent"),
    ("const el = (a<b && @)", "declarations.0.init.expression.right"),
    ("const el = @ < scale", "declarations.0.init.left"),
    ("x / @", "expression.right"),
    ("`before ${ @ } after`", "expression.expressions.0"),
    ("function f(x = @) {}", "params.0.right"),
    ("<A>{x ? <B/> : @}</A>", "expression.children.0.expression.alternate"),
] for tag in ("<p>(ok)</p>", "<><Icon/></>")])
def entry(self, pattern, path, tag):
    source = pattern.replace("@", tag)
    for tree, _ in self.trees(source):
        root = self.path(tree.body[0], path)
        self.assertEqual(root.text(source), tag)
        if tag.startswith("<>"):
            self.assertEqual((root.kind, root.children[0].opening.name.name), ("JSXFragment", "Icon"))
        else:
            self.assertEqual((root.kind, root.children[0].value), ("JSXElement", "(ok)"))


@cases(JSX, [(params,) for params in (
    "<T,>", "<T , >", "<T, U>", "<T,U,>", "<T extends U>", "<T extends {}>",
    "<T extends {id: string},>", "<T extends keyof P>", "<T extends U = U>",
    "<T=unknown,>", "<T = unknown>", "<T = unknown,>", "<T = {x: string},>",
    "<T = Record<string, Array<U>>,>", "<T = () => void,>", "<T = [A, B],>",
    "<T = `prefix-${string}`,>", "<T extends A | B = A,>", "<T = A, U = T>",
    "<T = unknown, U extends T = T>", "<T\n=\nunknown,\n>", "< T /*c*/ , >",
    "<T /* a */ = /* b */ unknown /* c */,>", "<T // d\n= unknown,>",
    "<T   extends   U>", "<T\nextends\nU>", "<T /*a*/extends/*b*/ {v: U}>",
    "<T extends <U>(u: U) => U>", "<const T,>", "<const T extends readonly string[]>",
    "<Value = unknown,>", "<_X extends object>", "<Σ = number,>",
)])
def generic_prefix(self, params):
    source = "const fn = " + params + "(x: T): JSX.Element => <T>{x}</T>;"
    for tree, stream in self.trees(source, True):
        arrow = tree.body[0].declarations[0].init
        self.assertEqual(arrow.kind, "ArrowFunctionExpression")
        self.assertEqual(arrow.type_parameters.text(source), params)
        self.assertEqual(arrow.params[0].type_annotation.text(source), "T")
        self.assertEqual(arrow.return_type.text(source), "JSX.Element")
        self.assertEqual(arrow.body.kind, "JSXElement")
        self.assertEqual(arrow.body.children[0].expression.name, "x")
        self.assertFalse([tok for tok in stream if tok.kind == "jsx_text"])


@cases(JSX, [(arg,) for arg in (
    "Item", "string", "A.B", "T | null", "[number, string]", "Record<string, Array<T>>",
    "Props<T>, State<U>", "T[]", "typeof ui.Button", "{ k: string; render: () => JSX.Element }",
    "T extends U ? A : B", "(x: P) => React.ReactNode", "<T>(x: T) => T",
    "Map<T, (k: T) => T[]>", "`user-${string}`", "/* type */ Item", "'a' | 'b'",
)])
def jsx_type_arguments(self, arg):
    source = "<UI.Select<" + arg + "> value={<Choice/>}>after</UI.Select>"
    for root, _ in self.roots(source, True):
        self.assertEqual(root.opening.type_arguments.text(source), "<" + arg + ">")
        self.assertEqual(root.opening.name.property.name, "Select")
        self.assertEqual(root.opening.attributes[0].value.expression.opening.name.name, "Choice")
        self.assertEqual(root.children[0].value, "after")


@cases(JSX, [(s, kind) for s, kind in [
    ("<T>(x) => x", "ArrowFunctionExpression"),
    ("<V>(x: V): V => x", "ArrowFunctionExpression"),
    ("<T /*x*/ >(x:T)=>x", "ArrowFunctionExpression"),
    ("<T>\n(x:T)=>x", "ArrowFunctionExpression"),
    ("async <T>(x: T) => x", "ArrowFunctionExpression"),
    ("async <T>(x) => x", "ArrowFunctionExpression"),
    ("<T>value", "TypeAssertion"),
    ("<P>(value)", "TypeAssertion"),
    ("<A.B>x", "TypeAssertion"),
    ("<Foo<Bar>>x", "TypeAssertion"),
    ("<number>+x", "TypeAssertion"),
]])
def ts_only_angle(self, s, kind):
    expr = self.expression(s, typescript=True, jsx=False)
    self.assertEqual(expr.kind, kind)
    tree = js.parse(s, typescript=True, jsx=True)
    self.assertTrue(validate(self, tree, s))
    self.assertEqual(tree.body[0].kind, "Unknown")
    self.assertFalse(any(node.kind in ("TypeAssertion", "ArrowFunctionExpression") for node in js.walk(tree)))


@cases(JSX, [
    ("type P = { onChange: (v: string) => void; }", "TypeAliasDeclaration"),
    ("type P = { f?(v: number): void; cb?: () => void }", "TypeAliasDeclaration"),
    ("type P = { cb: (x: string) => {ok: boolean} } & Extra", "TypeAliasDeclaration"),
    ("type P = { cb: <T>(v: T) => void; }", "TypeAliasDeclaration"),
    ("type P = { cb: <T = unknown>(x: T) => T }", "TypeAliasDeclaration"),
    ("type P = (x: T) => void", "TypeAliasDeclaration"),
    ("type P = <T>(x: T) => void", "TypeAliasDeclaration"),
    ("type P = () => <T>(x:T) => T", "TypeAliasDeclaration"),
    ("type P<T> = { [K in keyof T]?: (v: T[K]) => void }", "TypeAliasDeclaration"),
    ("type P = {fn: () => JSX.Element} | {fn?: never}", "TypeAliasDeclaration"),
    ("type P = React.ComponentProps<typeof Button>", "TypeAliasDeclaration"),
    ("type P = { title: `name-${string}`; onChange?: (x: string) => void }", "TypeAliasDeclaration"),
    ("interface P { onChange: (v: string) => void; }", "InterfaceDeclaration"),
    ("interface P { onChange?: (v: string) => void, key: string }", "InterfaceDeclaration"),
    ("interface P { id: string\n cb: (v: T) => void\n opt?: T }", "InterfaceDeclaration"),
    ("interface P { readonly value?: T; cb: <T>(x: T) => void; }", "InterfaceDeclaration"),
    ("interface P { (x: T): boolean; (v: U): void }", "InterfaceDeclaration"),
    ("interface P { <T>(x:T): T; cb<T>(x:T): T }", "InterfaceDeclaration"),
    ("interface P extends React.HTMLAttributes<HTMLDivElement> {}", "InterfaceDeclaration"),
    ("interface P<T extends {}> { [name: string]: (v: T) => void }", "InterfaceDeclaration"),
    ("interface P { test(v: unknown): v is T; set(v: T): void; }", "InterfaceDeclaration"),
    ("declare function F<T>(p: T): JSX.Element;", "FunctionDeclaration"),
    ("declare namespace UI { type P = { f: () => void } }", "ModuleDeclaration"),
    ("import type { Props as P } from 'ui';", "ImportDeclaration"),
    ("export type {Props as P} from 'ui';", "ExportNamedDeclaration"),
])
def type_between_components(self, declaration, kind):
    source = ("const before = <T/>;\n" + declaration + "\n"
              "export function View({x, cb = () => {}, ...rest}: P) {"
              "return (<T // } > \"\n {...rest} onClick={() => cb(x)}>done</T>); }")
    for tree, _ in self.trees(source, True):
        before, middle, after = tree.body
        self.assertEqual(before.declarations[0].init.kind, "JSXElement")
        self.assertEqual((middle.kind, middle.text(source)), (kind, declaration))
        if kind == "TypeAliasDeclaration":
            self.assertEqual(middle.type_annotation.text(source), declaration.split(" = ", 1)[1])
        fn = after.declaration
        self.assertEqual((fn.kind, fn.id.name), ("FunctionDeclaration", "View"))
        param, = fn.params
        self.assertEqual((param.pattern.kind, param.type_annotation.text(source)), ("ObjectPattern", "P"))
        self.assertEqual(param.pattern.properties[1].value.right.kind, "ArrowFunctionExpression")
        self.assertEqual(param.pattern.properties[2].kind, "RestElement")
        result = fn.body.body[0].argument.expression
        self.assertEqual(result.opening.attributes[0].kind, "JSXSpreadAttribute")
        self.assertEqual(result.opening.attributes[1].value.expression.body.arguments[0].name, "x")
        self.assertEqual(result.children[0].value, "done")


@cases(JSX, [
    ("type F = string\nview = <X/>", "expression.right.opening.name.name", "X"),
    ("type F<T extends {}> = <T>(x:T)=>T; const el=<T>hi</T>", "declarations.0.init.children.0.value", "hi"),
    ("type P<T extends {}>={onChange:<T>(v:T)=>void}; const c=<T>ok</T>",
     "declarations.0.init.opening.name.name", "T"),
    ("interface P<T extends {}> { onChange:<T>(v:T)=>void }\nexport function F(){return <T>hi</T>}",
     "declaration.body.body.0.argument.opening.name.name", "T"),
    ("function L({f}: {f:<T>(x:T)=>T}){ return <T>ok</T> }", "body.body.0.argument.kind", "JSXElement"),
    ("const x: <T>(v:T)=>T = x=>x; const y=<T>ok</T>", "declarations.0.init.closing.name.name", "T"),
    ("const f = <T,>(x:T) => <X/>; const g = async <T extends A>(y:T)=> <Y/>",
     "declarations.0.init.body.opening.name.name", "Y"),
    ("function F({x: n = 1, ...rest}: Props = initial){return <View {...rest}>{n}</View>}",
     "params.0.left.pattern.properties.0.value.left.name", "n"),
    ("export default async function F({user}: {user: Promise<U>}) {return <User value={await user}/>}",
     "declaration.body.body.0.argument.opening.attributes.0.value.expression.kind", "AwaitExpression"),
    ("const F = ({user: {id}, xs:[first,...rest]}: P) => <div>{id}</div>",
     "declarations.0.init.params.0.pattern.properties.1.value.elements.1.argument.name", "rest"),
    ("const F = React.forwardRef<React.ElementRef<typeof UI.Box>, React.ComponentPropsWithoutRef<typeof UI.Box>>"
     "(({as: Tag = 'div', ...props}, ref) => <Tag ref={ref} {...props} />);",
     "declarations.0.init.arguments.0.body.opening.attributes.1.expression.name", "props"),
    ("const F = React.memo(<T = unknown,>({item}: P<T>) => <Row<T> item={item}/>);",
     "declarations.0.init.arguments.0.body.opening.type_arguments.kind", "Type"),
    ("const F = <T extends Record<string, unknown>>({xs}: Props<T>) => xs.map((x:T)=><X x={x}/>)",
     "declarations.0.init.body.arguments.0.body.opening.attributes.0.value.expression.name", "x"),
    ("export function Banner({open}: P){return render(<UI.Alert type='info' // > } \n open={open}/>)}",
     "declaration.body.body.0.argument.arguments.0.opening.attributes.1.value.expression.name", "open"),
    ("type P={onChange:(v:string)=>void;}\nexport function F({onChange}:P){"
     "return <input // >\n onChange={onChange}/>}", "declaration.body.body.0.argument.kind", "JSXElement"),
    ("function A(){ return\n<X/>; }", "body.body.1.expression.opening.name.name", "X"),
    ("function A(){return /*\n*/<X/>}", "body.body.0.argument", None),
    ("const x=<A>{a < b > /re/.test(s)}</A>", "declarations.0.init.children.0.expression.operator", ">"),
    ("const x=<A>{a < b && c > /re/.test(s) ? <B/> : <C/>}</A>",
     "declarations.0.init.children.0.expression.test.right.right.callee.object.kind", "RegExpLiteral"),
    ("const el=<A>{ok ? (x ? a : b) : y => <B/>}</A>",
     "declarations.0.init.children.0.expression.alternate.body.kind", "JSXElement"),
    ("const el=<UI /*comment*/ . B>hello</UI.B>", "declarations.0.init.opening.name.object.name", "UI"),
    ("const el=<UI.B>hello</UI . /*comment*/ B>", "declarations.0.init.closing.name.property.name", "B"),
    ("const a=<Box{...props}/>;", "declarations.0.init.opening.attributes.0.kind", "JSXSpreadAttribute"),
    ("const a=<A class function/>; if(ready) {} /r/.test(a);", "expression.callee.object.kind", "RegExpLiteral"),
    ("class C extends React.Component<Props, State>{static displayName='C'; state:State={n:0};"
     " render():JSX.Element{return <div>{this.state.n}</div>}}",
     "body.body.2.value.body.body.0.argument.children.0.expression.property.name", "n"),
    ("class C extends Base<Props, State>{static init=<span/>;static {this.ready=true;} render=()=> <>{this.x}</>}",
     "body.body.2.value.body.children.0.expression.property.name", "x"),
    ("class C<P> extends React.Component<P, {ready:boolean}> {state={ready:true}; "
     "render(){return this.state.ready ? <Ready/> : null}}",
     "body.body.1.value.body.body.0.argument.consequent.kind", "JSXElement"),
])
def component(self, source, path, expected):
    for tree, _ in self.trees(source, True):
        self.assertEqual(self.path(tree.body[-1], path), expected)
        self.assertTrue(any(node.kind == "JSXElement" for node in js.walk(tree)))


@cases(JSX, [(prefix,) for prefix in (
    "", "function View():JSX.Element {return <X/>} ", "function f():{n:number}{return {n:0}} ",
    "class C extends React.Component<{name:string},{user:User}> { render(){return <a/>} } ",
    "interface P {onChange:(v:string)=>void} ", "if (ok) ", "if (ok) {} ", "while (ok) ",
    "const el = <A/>; ", "const match = ", "const x = ready && ", "const x = a > ",
)])
def regex_before_jsx(self, prefix):
    source = prefix + r"/[<>}\/]/iu.test(s) ? <Yes/> : <No/>"
    for tree, stream in self.trees(source, True):
        self.assertEqual([t.text for t in stream if t.kind == "regex"], [r"/[<>}\/]/iu"])
        choice, = (node for node in js.walk(tree) if node.kind == "ConditionalExpression")
        self.assertEqual((choice.consequent.opening.name.name, choice.alternate.opening.name.name), ("Yes", "No"))
        regex, = (node for node in js.walk(choice.test) if node.kind == "RegExpLiteral")
        self.assertEqual(regex.flags, "iu")


@cases(JSX, [(lhs,) for lhs in (
    "x", "x!", "count()", "a.b", "(x + y)", "3", "fn<T>()", "x as T", "x as A<B<C>>",
    "fn<T>", "<A/>", "<div>x</div>", "<></>", "(<A/>)", "function (a:T): JSX.Element {return <A/>}",
)])
def division_before_jsx(self, lhs):
    source = "const x = " + lhs + " / n / d ? <Tree/> : null;"
    for tree, stream in self.trees(source, True):
        self.assertFalse(any(t.kind == "regex" for t in stream))
        choice = tree.body[0].declarations[0].init
        self.assertEqual(choice.consequent.kind, "JSXElement")
        self.assertEqual((choice.test.operator, choice.test.left.operator), ("/", "/"))
        self.assertEqual(choice.test.left.left.text(source), lhs)


@cases(JSX, [(bad,) for bad in (
    "<A></B>", "<X><Y/></Z>", "<A foo={x + }/>", "<A<B prop={1}/>", "<A. />",
    "const view = <div a={}/> +", "var x = a {b}", "const x = { alignItems:: 'center' }",
    "function f = <T,>(x:T)=>x", "function f(): [number] as const {return [1]}",
)])
def recover_component(self, bad):
    source = bad + ";\nconst next = <Good/>;"
    tree = js.parse(source, typescript=True, jsx=True)
    self.assertTrue(validate(self, tree, source))
    self.assertEqual(tree.body[0].kind, "Unknown")
    self.assertEqual(tree.body[-1].declarations[0].init.opening.name.name, "Good")


class Bindings(unittest.TestCase):
    def build(self, source):
        tree = js.parse(source)
        self.assertFalse(validate(self, tree, source), source)
        root = js.scopes(tree)
        self.assertIsNone(root.error, source)
        self.assertEqual(root.kind, "module")
        return root

    def named(self, root, name):
        return [root.resolve(node) for node in js.walk(root.node)
                if node.kind == "Identifier" and node.name == name]

    def test_hoist_and_shadow(self):
        s = "x = 0; var x; f(); function f(){x++; if (ok) {var x = 1; let y=x; y++;} x++;}"
        root = self.build(s)
        f = root.children[0]
        self.assertEqual(f.kind, "function")
        self.assertEqual(root.bindings["x"].writes, 1)
        self.assertEqual(f.bindings["x"].writes, 3)
        self.assertEqual(f.children[0].bindings["y"].writes, 2)
        self.assertEqual(self.named(root, "x"), [root.bindings["x"]] * 2 + [f.bindings["x"]] * 4)
        self.assertEqual(self.named(root, "f"), [root.bindings["f"]] * 2)

    def test_lexical_shadow(self):
        root = self.build("let a = 0; {a++; let a = 2;} a++")
        outer, inner = root.bindings["a"], root.children[0].bindings["a"]
        self.assertEqual(self.named(root, "a"), [outer, inner, inner, outer])
        self.assertEqual(inner.writes, 2)
        self.assertEqual(outer.writes, 2)

    def test_resolution_roles(self):
        root = self.build("const x = 1; x: { fn(x, {x, x: x, [x]: obj.x}); break x; }")
        b = root.bindings["x"]
        self.assertEqual(self.named(root, "x"), [b, None, b, b, None, b, b, None, None])
        self.assertEqual(self.named(root, "fn"), [None])

    def test_import_sites(self):
        root = self.build("import {foo as bar} from 'm'; export {bar as baz}; bar()")
        self.assertEqual(self.named(root, "foo"), [None])
        self.assertEqual(self.named(root, "baz"), [None])
        self.assertEqual(self.named(root, "bar"), [root.bindings["bar"]] * 3)

    def test_parameter_destructuring(self):
        root = self.build("const read = ({a, b: alias = 1}, [c, ...tail], ...rest) => { alias++; }")
        scope = root.children[0]
        self.assertEqual(set(scope.bindings), {"a", "alias", "c", "tail", "rest"})
        self.assertEqual(scope.bindings["alias"].writes, 2)
        self.assertTrue(all(b.kind == "parameter" for b in scope.bindings.values()))

    def test_default_precedes_body(self):
        root = self.build("let x = 1; function f(a = x) { var x = 2; return x; }")
        declaration, default, local, use = self.named(root, "x")
        self.assertIs(declaration, default)
        self.assertIs(local, use)
        self.assertIsNot(local, default)

    def test_enum_member(self):
        root = self.build("enum Kind { First = 1, Second = First + 1 }")
        self.assertEqual(self.named(root, "First"), [root.children[0].bindings["First"]] * 2)

    def test_switch_discriminant(self):
        root = self.build("let x; switch(x){ case 1: let x; break; }")
        self.assertEqual(self.named(root, "x"), [root.bindings["x"]]*2 + [root.children[0].bindings["x"]])

    def test_catch(self):
        root = self.build("let e; try {} catch ({error:e}) { e++; var x;} e=0;")
        catch = root.children[1]
        self.assertEqual((catch.kind, catch.bindings["e"].kind), ("catch", "catch"))
        self.assertEqual(catch.bindings["e"].writes, 2)
        self.assertEqual(root.bindings["e"].writes, 1)
        self.assertIn("x", root.bindings)

    def test_class_and_static_block(self):
        root = self.build("class C { static {var x=0;} constructor(private readonly v:T){v++;} }")
        c = root.children[0]
        self.assertEqual(c.kind, "class")
        self.assertNotIn("x", root.bindings)
        self.assertEqual(c.children[0].bindings["x"].kind, "var")
        self.assertEqual(c.children[1].bindings["v"].writes, 2)

    def test_name_inside_expression(self):
        root = self.build("const f = function self(){return self()}; const c = class Named {};")
        self.assertEqual(set(root.bindings), {"c", "f"})
        self.assertEqual(self.named(root, "self"), [root.children[0].bindings["self"]] * 2)
        self.assertEqual(root.children[1].bindings["Named"].kind, "class")

    def test_shadowed_require(self):
        root = self.build("const {read} = require('file'); function require(key) {return obj}")
        self.assertIsNone(root.bindings["read"].module)

    def test_loop_let(self):
        root = self.build("let x; for(let x of xs){x++} x = 5")
        self.assertEqual(root.bindings["x"].writes, 1)
        self.assertEqual(root.children[0].bindings["x"].writes, 2)

    def test_overloads(self):
        root = self.build("function f(x:T):T; function f(x){return x}")
        self.assertEqual(len(root.bindings["f"].declarations), 2)
        self.assertEqual(root.bindings["f"].writes, 1)

    def test_type_declarations(self):
        root = self.build("type A = number; interface B {} const A=0;")
        self.assertEqual(set(root.type_bindings), {"A", "B"})
        self.assertEqual(root.bindings["A"].kind, "const")

    def test_escaped_name(self):
        root = self.build(r"let \u0061 = 1; a++")
        self.assertEqual(root.bindings["a"].writes, 2)


@cases(Bindings, [
    ("import x from 'a'", "import", "default"), ("import * as x from 'a'", "import", "*"),
    ("import {x} from 'a'", "import", "x"), ("import {raw as x} from 'a'", "import", "raw"),
    ("import {'k-x' as x} from 'a'", "import", "k-x"),
    ("import type {T as x} from 'a'", "import", "T"),
    ("import x = require('a')", "import", "*"),
    ("const x = require('a')", "const", "*"), ("var x = require('a').b", "var", "b"),
    ("const x = require('a')['c']", "const", "c"),
    ("let {x} = require('a')", "let", "x"), ("let {p:x} = require('a')", "let", "p"),
    ("const {p:x=fn} = require('a')", "const", "p"),
    ("const {x=fn} = require('a')", "const", "x"),
    ("const {p:{q:x}} = require('a')", "const", "p.q"),
    ("const {['y']:x} = require('a')", "const", "y"),
    ("const {q,...x} = require('a')", "const", "*"),
    ("let x; ({a:x} = require('a'))", "let", "a"),
    ("const [,x] = require('a')", "const", "1"),
    ("const x = await import('a')", "const", "*"),
    ("const {default:x} = await import('a')", "const", "default"),
    ("const {name:x} = (await import('a'))", "const", "name"),
    ("const x = (await import('a')).name", "const", "name"),
    ("const {x} = require('a') as Lib", "const", "x"),
    ("const x = (require)('a')?.ns", "const", "ns"),
    ("const x = require(`a`)", "const", "*"),
    (r"const x = require('\x61')", "const", "*"),
])
def source_binding(self, s, kind, name):
    root = self.build(s)
    x = root.bindings["x"]
    self.assertEqual((x.kind, x.module, x.imported), (kind, "a", name))
    self.assertEqual(x.identifier.name, "x")
    self.assertIs(root.resolve(x.identifier), x)
    self.assertTrue(x.bound_once)


@cases(Bindings, [(op_s, 2) for op_s in ("let x=0; x " + op + " y" for op in
                                        "= += -= *= /= %= **= >>= <<= >>>= &= ^= |= &&= ||= ??=".split())]
       + [("let x;", 0), ("var x; var x;", 0), ("let x; x = 1", 1),
          ("var x=1; var x=2", 2), ("let x=1; x++", 2), ("let x; --x", 1),
          ("let x; x = x = 0", 2), ("let x; (x) = y", 1), ("let x; x!.y=1", 0),
          ("const x={}; x.a++; x.b=y", 1), ("let x; for (x of items) {}", 1),
          ("let x; for (x in obj) {}", 1), ("let x; for ({p:x} of list) {}", 1),
          ("let x; for ([x] of list) {}", 1), ("let x; [x] = values", 1),
          ("let x; [x=1] = values", 1), ("let x; [...x] = values", 1),
          ("let x; ({x} = values)", 1), ("let x; ({a:x=0}=obj)", 1),
          ("let x; ({a:{b:[x]}}=obj)", 1), ("let x; ({a,...x}=obj)", 1),
          ("let x; ({[x]:y}=obj)", 0), ("let x; [obj[x]]=items", 0),
          ("let x=0; function f(){x++}", 2), ("let x=0; function f(x){x++}", 1),
          ("let x; x ??= fn(); x++; ++x;", 3), ("class x {}", 1),
          ("using x = handle()", 1), ("function x(){}", 1), ("for(var x of list) {}", 1)])
def write_count(self, s, count):
    b = self.build(s).bindings["x"]
    self.assertEqual(b.writes, count, s)
    self.assertEqual(b.bound_once, count == 1)



class Safety(unittest.TestCase):
    def test_deep_object_preserves_siblings(self):
        s = "const x={first:1,..." + "{v:false,..." * 1000 + "obj" + "}" * 1000 + ",last:2};"
        tree = js.parse(s)
        self.assertEqual(len(validate(self, tree, s)), 1)
        obj = tree.body[0].declarations[0].init
        self.assertEqual((obj.properties[0].key.name, obj.properties[-1].key.name), ("first", "last"))

    def test_a_cut_short_program_says_so(self):
        # past its depth limit the parser keeps what it can and marks the program, whichever way the part it
        # could not read was given up (an Unknown in place, or the statement around it)
        for s in ("x = " + "(" * 5000 + "1" + ")" * 5000 + ";",
                  "fs.readFile('f', (e, d) => { " * 1000 + "go();" + " });" * 1000,
                  "if (a) {" * 2000 + "}" * 2000):
            tree = js.parse(s)
            self.assertGreater(tree.deep, 0, s[:40])
        for s in ("x = " + "(" * 20 + "1" + ")" * 20 + ";", "p" + ".then()" * 10000, "a+" * 5000 + "b",
                  "fs.readFile('f', (e, d) => { " * 30 + "go();" + " });" * 30):
            self.assertNotIn("deep", js.parse(s)._fields, s[:40])

    def test_switch_and_type_depth(self):
        s = "switch(x){case 0:" * 190 + "type T = " + "()=>" * 1000 + "X;" + "}" * 190 + "ok();"
        tree = js.parse(s)
        self.assertTrue(validate(self, tree, s))
        self.assertEqual(tree.body[-1].expression.callee.name, "ok")

    def test_long_chain(self):
        source = "p" + ".then()" * 10000
        tree = js.parse(source)
        self.assertFalse(validate(self, tree, source))
        self.assertEqual(sum(1 for n in js.walk(tree) if n.kind == "CallExpression"), 10000)
        self.assertIsNone(js.scopes(tree).error)

    def test_operators(self):
        source = "a<b<c<" * 12000 + "x"
        p = js._Parser(source, True, False)
        tree = p.program()
        self.assertEqual(len(p.angles), 36000)
        self.assertTrue(all(end == -1 for end in p.angles.values()))
        self.assertEqual(sum(n.kind == "BinaryExpression" for n in js.walk(tree)), 36000)

    def test_invalid_inputs(self):
        rng = random.Random(0xFE96)
        alphabet = "a0b\\#{}()'\"`$[] \x00\ufeff\n\r\u2029/+-*%<=>?@.:\udcaa\ud800π"
        for _ in range(1000):
            s = "".join(rng.choices(alphabet, k=rng.randrange(100)))
            stream = js._lex(s)
            self.assertEqual("".join(t.text for t in stream), s)
            tree = js.parse(s)
            validate(self, tree, s)
            self.assertIsNone(js.scopes(tree).error)

    def test_malformed_suffixes(self):
        for s in ("/[" * 5000, "{\n" * 10000, "/*" + "a" * 100000, "@@" * 5000,
                  "do\n{" * 10000 + "x();" + "}" * 10000):
            self.assertEqual("".join(t.text for t in js.tokens(s)), s)
            validate(self, js.parse(s), s)

    def test_cli(self):
        import tempfile
        path = SCRIPTS / "jh_jsparse.py"
        with tempfile.TemporaryDirectory() as tmp:
            sample = Path(tmp) / "t.ts"
            sample.write_text("export const id = <T>(x: T): T => x;\nlet n: number = id(1) + 2;\n", encoding="utf8")
            for flag, key in (("", "body"), ("--tokens", None), ("--scopes", "bindings"), ("--stats", "counts")):
                args = [sys.executable, "-I", "-B", str(path)] + ([flag] if flag else []) + [str(sample)]
                output = json.loads(subprocess.check_output(args))
                if key:
                    self.assertIn(key, output)
                else:
                    self.assertEqual("".join(t["text"] for t in output), source_of(sample))


@cases(Safety, [
    ("[", "]"), ("(", ")"), ("({k:", "})"), ("f(", ")"), ("`${", "}`"),
    ("<a>", "</a>"), ("!", ""), ("a=", ""), ("function f(){", "}"),
    ("x=>", ""), ("new ", ""), ("if(x)", ""), ("a ** ", ""), ("a ? ", " : 0"),
])
def depth_guard(self, prefix, suffix):
    source = prefix * 1200 + "x" + suffix * 1200 + "; after();"
    tree = js.parse(source)
    self.assertTrue(validate(self, tree, source))
    self.assertEqual(tree.body[-1].expression.callee.name, "after")


def jsx_sample(kind, size):
    if kind == "jsx":
        row = '<li id={i}><i/>{ok && <b>{x}</b>} text</li>'
        count = (size - 9) // len(row)
        return ("<ul>" + row * count + "</ul>").ljust(size), count
    if kind == "jsx_slashes":
        unit = "q ? x : <X>//</X>;(<X>/*</X>);"
        count = size // len(unit)
        return (unit * count).ljust(size), count * 2
    component = "function C%06d({x}: P) { return <A x={x}>{x}</A> }\n"
    count = size // len(component % 0)
    return "".join(component % i for i in range(count)).ljust(size), count


def check_jsx_sample(tree, kind, count):
    if kind == "jsx":
        assert len(tree.body[0].expression.children) == count
        expected = 1 + 3 * count
    else:
        assert len(tree.body) == count
        expected = count
    elements = 0
    for node in js.walk(tree):
        assert node.kind != "Unknown", node
        elements += node.kind == "JSXElement"
    assert elements == expected


def profile_jsx():
    import cProfile
    import gc
    import pstats

    for kind in ("jsx", "components"):
        s, count = jsx_sample(kind, 1000000)
        gc.collect()
        profiler = cProfile.Profile()
        tree = profiler.runcall(js.parse, s)
        check_jsx_sample(tree, kind, count)
        print(kind, count, flush=True)
        pstats.Stats(profiler).strip_dirs().sort_stats("tottime").print_stats(15)
        del tree


def benchmark():
    """Run separately so ordinary unittest discovery needs no large heap."""
    import gc

    def data(kind, n):
        def fill(unit, end="", start=""):
            return (start + unit * ((n - len(start) - len(end)) // len(unit)) + end).ljust(n)
        if kind == "ordinary":
            return fill("function run(a, b) { const v = a?.field ?? b; return use(v + 3); }\n")
        if kind == "minified":
            return fill("x=a?origin:'*';cors({origin:x});")
        if kind == "brackets":
            depth = min(100000, n // 2)
            return fill("[" * depth + "]" * depth)
        if kind == "template":
            return fill(" item ${fn(`key ${obj.id}`)}", "`", "`")
        if kind == "comparisons":
            return fill("a<b<c<", "x;")
        if kind == "chain":
            return fill(".then()", start="p")
        return "/" * n

    for kind in ("ordinary", "minified", "brackets", "template", "comparisons", "chain", "slashes",
                 "jsx", "components", "jsx_slashes"):
        sizes = [10000, 100000, 1000000, 5000000]
        if kind == "brackets":
            sizes.insert(2, 200000)
        if kind == "chain":
            sizes.insert(3, 1400001)
        for n in sizes:
            if kind in ("jsx", "components", "jsx_slashes"):
                s, count = jsx_sample(kind, n)
            else:
                s = data(kind, n)
            gc.collect()
            start = time.perf_counter()
            tree = js.parse(s)
            elapsed = time.perf_counter() - start
            rate = elapsed * 1e6 / n
            print("%-12s %8d %10.6f s %8.4f s/MB" % (kind, n, elapsed, rate), flush=True)
            if getattr(tree, "error", None):
                raise RuntimeError(tree.error)
            if kind == "chain":
                node = tree.body[0].expression
                length = 0
                while node.kind == "CallExpression":
                    length += 1
                    node = node.callee.object
                assert length == (n - 1) // 7
            elif kind == "comparisons":
                node = tree.body[0].expression
                length = 0
                while node.kind == "BinaryExpression":
                    length += 1
                    node = node.left
                assert length == (n - 2) // 6 * 3
            elif kind == "template":
                assert tree.body[0].expression.kind == "TemplateLiteral"
            elif kind == "brackets":
                assert any(n.kind == "Unknown" for n in js.walk(tree))
            elif kind == "slashes":
                assert not tree.body
            elif kind in ("jsx", "components", "jsx_slashes"):
                check_jsx_sample(tree, kind, count)
            else:
                assert all(n.kind != "Unknown" for n in tree.body)
            del tree


if __name__ == "__main__":
    if sys.argv[1:] == ["--benchmark"]:
        benchmark()
    elif sys.argv[1:] == ["--profile-jsx"]:
        profile_jsx()
    else:
        unittest.main()

