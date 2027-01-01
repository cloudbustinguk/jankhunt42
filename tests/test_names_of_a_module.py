"""for (const name in module) copy[name] = module[name]: the copy has what the module has, and under the same names.

A name that nobody knows can be any of them, so what is taken by it is taken for the dangerous function that the module has. Stored under that same
name it is a copy, though, and copy.resolve is as harmless as module.resolve is, while copy.exec is exec. Every compiler of TypeScript and every
bundler writes such copies. Stored under any other name it stays what it was taken for.

And a loop over names that are all known gives no name that nobody knows, a loop over a list gives places, and what a function says of the kind of a
value ("Function") is no name that somebody has put together."""
import base64
import itertools
import unittest

import _util  # noqa: F401
import jh_core
import jh_rules
import jh_values

MODULE = "const cp = require('child_process');\n"
OUT = MODULE + "const out = {};\n"
TS_HELPERS = """var bind = Object.create ? (function (o, m, k, k2) { if (k2 === undefined) k2 = k;
  Object.defineProperty(o, k2, { enumerable: true, get: function () { return m[k]; } }); })
  : (function (o, m, k, k2) { if (k2 === undefined) k2 = k; o[k2] = m[k]; });
var star = function (mod) { if (mod && mod.__esModule) return mod; var result = {};
  if (mod != null) for (var k in mod) if (k !== "default" && Object.prototype.hasOwnProperty.call(mod, k)) bind(result, mod, k);
  result["default"] = mod; return result; };
"""
BUNDLER = """var def = Object.defineProperty, names = Object.getOwnPropertyNames, has = Object.prototype.hasOwnProperty;
var copy = (to, from, except) => { if (from && typeof from === "object" || typeof from === "function")
  for (let key of names(from)) if (!has.call(to, key) && key !== except) def(to, key, { get: () => from[key], enumerable: true }); return to; };
var whole = (mod, node, target) => (target = mod != null ? Object.create(Object.getPrototypeOf(mod)) : {},
  copy(node || !mod || !mod.__esModule ? def(target, "default", { value: mod, enumerable: true }) : target, mod));
"""
TS_LIST = """var bind = function (o, m, k, k2) { if (k2 === undefined) k2 = k; o[k2] = m[k]; };
var star = (function () { var own = function (o) { own = Object.getOwnPropertyNames || function (o) { var ar = [];
    for (var k in o) if (Object.prototype.hasOwnProperty.call(o, k)) ar[ar.length] = k; return ar; }; return own(o); };
  return function (mod) { if (mod && mod.__esModule) return mod; var result = {};
    if (mod != null) for (var k = own(mod), i = 0; i < k.length; i++) if (k[i] !== "default") bind(result, mod, k[i]);
    result["default"] = mod; return result; }; })();
"""
BUNDLE = """var mods = { 1: ((module, exports, need) => { exports.exec = function (a) { return a; };
    const p = star(need(3)); const c = star(need(2)); exports.go = function () { p.resolve(q); %s }; }),
  2: ((module) => { module.exports = require("child_process"); }), 3: ((module) => { module.exports = require("path"); }) };
var cache = {};
function need(id) { var c = cache[id]; if (c !== undefined) return c.exports; var module = cache[id] = { exports: {} };
  mods[id].call(module.exports, module, module.exports, need); return module.exports; }
need(1);
"""
COPIES = {
    "for in": OUT + "for (const k in cp) out[k] = cp[k];\n",
    "by way of a value": OUT + "for (const k in cp) { const v = cp[k]; out[k] = v; }\n",
    "the names of it": OUT + "for (const k of Object.getOwnPropertyNames(cp)) out[k] = cp[k];\n",
    "its keys, one by one": OUT + "Object.keys(cp).forEach(function (k) { out[k] = cp[k]; });\n",
    "a getter": OUT + "for (const k of Object.keys(cp)) Object.defineProperty(out, k, { get: () => cp[k], enumerable: true });\n",
    "its entries": OUT + "for (const [k, v] of Object.entries(cp)) out[k] = v;\n",
    "from its entries": MODULE + "const out = Object.fromEntries(Object.entries(cp));\n",
    "a function that copies": MODULE + "function f(m) { const o = {}; for (const k in m) o[k] = m[k]; return o; }\nconst out = f(cp);\n",
    "a compiler's helper": TS_HELPERS + "const out = star(require('child_process'));\n",
    "a bundler's helper": BUNDLER + "const out = whole(require('child_process'));\n",
}
PYTHON = "import os\nclass Out: pass\nout = Out()\n"
PYTHON_COPIES = {
    "one by one": PYTHON + "for k in dir(os):\n    setattr(out, k, getattr(os, k))\n",
    "its table": PYTHON + "out.__dict__.update(vars(os))\n",
}
EACH = "function each(o, f) { for (var k in o) { f.call(0, k); } }\n"


def script(text):
    """What is believed to be called"""
    return sorted({call[2] for call in jh_values.in_script(text, False).calls})


def python(text):
    return sorted({call[2] for call in jh_values.in_python(text).calls})


def rules(name, text):
    result = jh_rules.scan_sources([jh_core.source_from_text(name, name, text)])
    return {f.rule for f in result.findings}, result


class ACopyOfAModule(unittest.TestCase):
    def test_what_is_dangerous_in_it(self):
        for name, text in COPIES.items():
            with self.subTest(name):
                self.assertEqual(script(text + "out.exec(q);\n"), ["child_process.exec"])
                self.assertIn("JH103", rules("a.js", text + "out.exec(q);\n")[0])

    def test_and_nothing_else(self):
        for name, text in COPIES.items():
            with self.subTest(name):
                self.assertEqual(script(text + "out.fork(q);\nout.on(q);\n"), [])

    def test_a_copy_of_another_module(self):
        both = TS_HELPERS + "const c = star(require('child_process')); const p = star(require('path'));\n"
        self.assertEqual(script(both + "p.resolve(q);\nc.fork(q);\n"), [])
        self.assertEqual(script(both + "p.resolve(q);\nc.exec(q);\n"), ["child_process.exec"])

    def test_its_names_are_known_too(self):
        """A key that is known at one place, and that nobody knows at the other"""
        for key in ("'exec'", "'ex' + 'ec'"):
            with self.subTest(key):
                self.assertEqual(script(OUT + "const k = %s;\nout[k] = cp[k];\nout.exec(q);\n" % key), ["child_process.exec"])

    def test_a_bundle(self):
        """One module of it has a function called exec, by its own name: exports.exec = ..., and the names of a module are handed out as a list"""
        for what, is_told in (("c.fork(q);", []), ("c.exec(q);", ["child_process.exec"])):
            with self.subTest(what):
                self.assertEqual(script(TS_LIST + BUNDLE % what), is_told)

    def test_python(self):
        for name, text in PYTHON_COPIES.items():
            with self.subTest(name):
                self.assertEqual(python(text + "out.system(q)\n"), ["os.system"])
                self.assertEqual(python(text + "out.listdir(q)\n"), [])


class UnderAnotherName(unittest.TestCase):
    """Then nobody knows what it is, and it stays what it was taken for"""
    LETTERS = "const d = s => Buffer.from(s, 'base64').toString();\nconst out = {};\n"

    def test_script(self):
        for text in (MODULE + self.LETTERS + "out[d('cnVu')] = cp[d('ZXhlYw==')];\nout.run(q);\n",
                     OUT + "const names = {run: 'exec', list: 'fork'};\nfor (const k in names) out[k] = cp[names[k]];\nout.run(q);\n",
                     OUT + "for (const k in cp) out['my' + k] = cp[k];\nout.myexec(q);\n",
                     OUT + "for (const k in cp) out[k.toUpperCase()] = cp[k];\nout.EXEC(q);\n",
                     OUT + "for (const k in cp) out[k] = cp[k].bind(cp);\nout.exec(q);\n",
                     OUT + "for (const k in cp) out[k] = (...a) => cp[k](...a);\nout.exec(q);\n"):
            with self.subTest(text):
                self.assertEqual(script(text), ["child_process.exec"])

    def test_python(self):
        for text in (PYTHON + "names = {'run': 'system', 'ls': 'listdir'}\nfor k in names:\n    setattr(out, k, getattr(os, names[k]))\nout.run(q)\n",
                     PYTHON + "for k in dir(os):\n    setattr(out, 'my_' + k, getattr(os, k))\nout.my_system(q)\n"):
            with self.subTest(text):
                self.assertTrue(python(text))


class EachWayToStoreIt(unittest.TestCase):
    """Taken by one key and stored under another, in all the ways there are here. What is called afterwards is dangerous, or it is not: that follows
    from how the program is made."""
    SCRIPT = {
        "at once": "o[%(to)s] = cp[%(by)s];\n",
        "one name for both": "let k = %(by)s;\nconst f = cp[k];\nk = %(to)s;\no[k] = f;\n",
        "a function": "function bind(o, m, k, l) { if (l === undefined) l = k; o[l] = m[k]; }\nbind(o, cp, %(by)s, %(to)s);\n",
        "a getter": "const k = %(by)s;\nObject.defineProperty(o, %(to)s, { get: () => cp[k] });\n",
        "pairs": "for (const [x, y] of [[%(by)s, %(to)s]]) o[y] = cp[x];\n",
        "a table": "const t = {};\nt[%(to)s] = %(by)s;\nfor (const n in t) o[n] = cp[t[n]];\n",
        "a list": "const l = [%(by)s, %(to)s];\no[l[1]] = cp[l[0]];\n",
        "by way of a copy": "const h = {};\nfor (const n in cp) h[n] = cp[n];\no[%(to)s] = h[%(by)s];\n",
        "by way of its entries": "const h = Object.fromEntries(Object.entries(cp));\no[%(to)s] = h[%(by)s];\n",
        "one at a time": "let n = %(by)s;\nfor (const v of [cp[n]]) { n = %(to)s; o[n] = v; }\n",
    }
    PYTHON = {
        "at once": "setattr(o, %(to)s, getattr(os, %(by)s))\n",
        "one name for both": "k = %(by)s\nf = getattr(os, k)\nk = %(to)s\nsetattr(o, k, f)\n",
        "a function": "def bind(o, m, k, l=None):\n    if l is None: l = k\n    setattr(o, l, getattr(m, k))\nbind(o, os, %(by)s, %(to)s)\n",
        "pairs": "for x, y in [(%(by)s, %(to)s)]: setattr(o, y, getattr(os, x))\n",
        "a table": "t = {%(to)s: %(by)s}\nfor n in t: setattr(o, n, getattr(os, t[n]))\n",
        "a list": "l = [%(by)s, %(to)s]\nsetattr(o, l[1], getattr(os, l[0]))\n",
        "by way of a copy": "h = O()\nfor n in dir(os): setattr(h, n, getattr(os, n))\nsetattr(o, %(to)s, getattr(h, %(by)s))\n",
        "by way of its table": "h = dict(vars(os))\nsetattr(o, %(to)s, h[%(by)s])\n",
    }
    KEYS = {"said": "'%s'", "sum": "'%s' + '%s'", "handed on": "same('%s')"}

    @classmethod
    def keys(cls, name):
        return {how: form % ((name[:2], name[2:]) if how == "sum" else name) for how, form in cls.KEYS.items()}

    def every(self, forms, head, call, dangerous, harmless, ask):
        for (how, form), real, to in itertools.product(forms.items(), (dangerous, harmless), ("run", dangerous, harmless)):
            for (_, a), (_, b) in itertools.product(self.keys(real).items(), self.keys(to).items()):
                with self.subTest(how, real=real, to=to, a=a, b=b):
                    got = ask(head + form % {"by": a, "to": b} + call % to)
                    if real == dangerous:
                        self.assertTrue(got)
                    elif to != dangerous:                           # (a harmless one under a dangerous name: told of in some of these)
                        self.assertEqual(got, [])

    def test_script(self):
        self.every(self.SCRIPT, MODULE + "const same = x => x;\nconst o = {};\n", "o.%s(q);\n", "exec", "fork", script)

    def test_python(self):
        self.every(self.PYTHON, "import os\nclass O: pass\no = O()\ndef same(x): return x\n", "o.%s(q)\n", "system", "listdir", python)


class NamesThatALoopFinds(unittest.TestCase):
    CALL = "each(%s, function (m) { window[m](q); });\n"

    def test_all_known_and_harmless(self):
        for source in ("{a: 1}", "{a: 1, b: 2}", "['a', 'b']", "'abc'", "7", "{}", "[]", "Math"):
            with self.subTest(source):
                self.assertEqual(script(EACH + self.CALL % source), [])

    def test_from_elsewhere(self):
        for source in ("given", "given.names", "given()", "new Given()"):
            with self.subTest(source):
                self.assertEqual(script(EACH + self.CALL % source), [])

    def test_one_of_them_is_dangerous(self):
        for before, source in (("", "{eval: 1}"), ("var t = {}; t['ev' + 'al'] = 1;\n", "t"), ("var t = []; t['ev' + 'al'] = 1;\n", "t")):
            with self.subTest(before + source):
                self.assertEqual(script(EACH + before + self.CALL % source), ["eval"])

    def test_what_stands_there(self):
        for text in ("var t = {a: 'eval'};\nfor (var k in t) window[t[k]](q);\n",
                     "var t = ['ev', 'al'], s = '';\nfor (var k in t) s += t[k];\nwindow[s](q);\n",
                     "var t = 'eval', s = '';\nfor (var k in t) s += t[k];\nwindow[s](q);\n"):
            with self.subTest(text):
                self.assertEqual(script(text), ["eval"])


class NamesThatAreHandedOut(unittest.TestCase):
    """Object.keys(table)[0]: whoever reads a name there has not put it together. Where it is used, it is the name it is."""
    def test_read_and_used(self):
        for before, key in (("const t = {}; t['ev' + 'al'] = 1;\n", "Object.keys(t)[0]"), ("const t = {eval: 1};\n", "Object.keys(t)[0]"),
                            ("const t = {ev: 1, al: 1};\n", "Object.keys(t)[0] + Object.keys(t)[1]"), ("const t = {ev: 1, al: 1};\n", "Object.keys(t).join('')")):
            with self.subTest(before + key):
                self.assertEqual(script(before + "window[%s](q);\n" % key), ["eval"])


class WhatThereIsSoFar(unittest.TestCase):
    """list.reduce(f, start): the first thing that f is given is the start or what f gave back, and never an item by itself"""
    LIST = "const cp = require('child_process');\nconst run = cp['ex' + 'ec'];\nconst l = [];\nwhile (w.next()) l.push(run);\n"

    def test_reduce(self):
        for f, start, is_told in (("{ so(q); return so; }", ", other", 0), ("so", ", other", 0), ("{ so(q); return one; }", ", other", 1), ("{ one(q); return so; }", ", other", 1),
                                  ("{ so(q); return so; }", ", run", 1), ("one", ", other", 1), ("so", ", run", 1), ("{ so(q); return so; }", "", 1)):
            with self.subTest(f=f, start=start):
                text = self.LIST + "const r = l.reduce((so, one) => %s%s);\nr(q);\n" % (f, start)
                told = {text[call[0]:call[1]] for call in jh_values.in_script(text, False).calls}
                self.assertEqual(bool(told & {"so", "one", "r"}), bool(is_told), told)


class AKindIsNoName(unittest.TestCase):
    """{}.toString.call(x).slice(8, -1) is "Function" for each function that is asked"""
    TEXT = """var L = { util: { type: function (e) { return %s; } },
  languages: { extend: function () { return L.languages.walk(L.languages, function (k, v) { v === g && (this[k] = o); }); },
    walk: function e(r, cb, t) { for (let i in r) if (r.hasOwnProperty(i)) { cb.call(r, i, r[i], t || i);
      let v = r[i], k = L.util.type(v); k !== 'Object' || seen[v] ? k !== 'Array' || seen[v] || e(v, cb, i) : e(v, cb, null); } } } };
L.languages.markup = { comment: [{ pattern: /x/ }] };
"""
    ASKED = "{}.toString.call(e).slice(8, -1)"

    def test_the_language_says_it(self):
        self.assertEqual(script(self.TEXT % self.ASKED), [])

    def test_somebody_puts_it_together(self):
        for text in (self.TEXT % self.ASKED + "const n = ['Func', 'tion'].join('');\n",
                     self.TEXT % self.ASKED + "function add(a, b) { return a + b; }\nconst n = add('Func', 'tion');\n",
                     self.TEXT % "'[object Function]'.slice(8, -1)",
                     self.TEXT % "''.trim.call('[object Function]').slice(8, -1)",
                     self.TEXT % "[].join.call(['[object', 'Function]'], ' ').slice(8, -1)"):
            with self.subTest(text[-90:]):
                self.assertEqual(script(text), ["new Function"])


class OverAndOver(unittest.TestCase):
    """A token whose signs come again and again was drawn by nobody. The report counts it."""
    KEY = ["gh", "p_9aZ7kQ2", "mX4vB8nL1", "cR6tY3wE5uJ0", "sD7fG2hK"]                   # (invented; as in test_grown_in_place)

    def said(self, token):
        """Is it a finding, and is it counted: written plainly, and put together"""
        out = []
        for text in ('x = "%s"\n' % token, 'a = "%s"\nx = a + "%s"\n' % (token[:3], token[3:])):
            told, result = rules("a.py", text)
            out.append(("JH101" in told, result.set_aside.get("secrets_called_examples", {}).get("count", 0)))
        return out

    def test_made_up(self):
        for signs in ("a1B2c3" * 6, "ab" * 18, ("a1B2c3D4e5F6g7" * 3)[:36], ("9f3a7c1e5b2d8064" * 3)[:36]):
            with self.subTest(signs):
                self.assertEqual(self.said("ghp_" + signs), [(False, 1)] * 2)

    def test_a_key_with_such_signs(self):
        key = "".join(self.KEY)
        few = "ghp_" + "kQzXvBnMwRtYpLsDfGhJcVbNqWxZrTyPmKee"                  # (invented: hardly a figure in it, and the last sign twice)
        for token in (few, key, key + "ab" * 12, "ghp_" + "ab" * 6 + key[4:28], key[:22] + key[4:22], key + key[4:]):
            with self.subTest(len(token)):
                self.assertEqual([told for told, _ in self.said(token)], [True, True])



class ABasicHeader(unittest.TestCase):
    """Authorization: Basic ..., and what stands there is user:password in base64. A blank to fill in is no password, and it is none in base64 either"""

    def said(self, password):
        value = base64.b64encode(("your_username:" + password).encode()).decode()
        return ["JH101" in rules(name, text % value)[0] for name, text in
                (("a.json", '{"content": "Example: Authorization: Basic %s"}\n'), ("a.py", 'h = {"Authorization": "Basic %s"}\n'), ("a.js", "h.set('Authorization', 'Basic ' + '%s');\n"))]

    def test_a_blank(self):
        for password in ("your_password", "your-password", "<password>", "${PASSWORD}"):
            with self.subTest(password):
                self.assertEqual(self.said(password), [False] * 3)

    def test_a_password(self):
        for password in ("Vq7mK2xRt9zLw4p", "your_passwordVq7mK2xRt9zLw4p", "yourVq7mK2xRt9zLw4p", "password", "<Vq7mK2xRt9zLw4p"):
            with self.subTest(password):
                self.assertEqual(self.said(password), [True] * 3)


if __name__ == "__main__":
    unittest.main()
