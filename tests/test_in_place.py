"""Lists and texts that are changed, step by step, by any of their names. Every program puts a dangerous name together out of pieces, and its twin a harmless one out of
the same pieces in another order (reported too where the way it was made is not worked out). What the list holds at the end is worked out here on a list of numbers; the pieces are given to the numbers afterwards."""
import argparse
import random
import unittest
from unittest import mock

import _util  # noqa: F401  (puts the scripts on the path)
import jh_values
import jh_words
from test_paths import told

# {a}: a name of the list, {b}: another list, {x}, {y}, {z}: pieces, {i}, {j}: places, {n}: how many
STEPS = {
    "append": ("{a}.append({x})", "{a}.push({x});", "{a} << {x}", "{a}[] = {x};"),
    "first": ("{a}.insert(0, {x})", "{a}.unshift({x});", "{a}.unshift({x})", "array_unshift({a}, {x});"),
    "insert": ("{a}.insert({i}, {x})", "{a}.splice({i}, 0, {x});", "{a}.insert({i}, {x})", "array_splice({a}, {i}, 0, [{x}]);"),
    "pop": ("{a}.pop()", "{a}.pop();", "{a}.pop", "array_pop({a});"),
    "shift": ("{a}.pop(0)", "{a}.shift();", "{a}.shift", "array_shift({a});"),
    "set": ("{a}[{i}] = {x}", "{a}[{i}] = {x};", "{a}[{i}] = {x}", "{a}[{i}] = {x};"),
    "swap": ("{a}[{i}], {a}[{j}] = {a}[{j}], {a}[{i}]", "[{a}[{i}], {a}[{j}]] = [{a}[{j}], {a}[{i}]];", "{a}[{i}], {a}[{j}] = {a}[{j}], {a}[{i}]", "[{a}[{i}], {a}[{j}]] = [{a}[{j}], {a}[{i}]];"),
    "swap by hand": ("t = {a}[{i}]\n{a}[{i}] = {a}[{j}]\n{a}[{j}] = t", "t = {a}[{i}]; {a}[{i}] = {a}[{j}]; {a}[{j}] = t;", "t = {a}[{i}]\n{a}[{i}] = {a}[{j}]\n{a}[{j}] = t",
                     "$t = {a}[{i}]; {a}[{i}] = {a}[{j}]; {a}[{j}] = $t;"),
    "reverse": ("{a}.reverse()", "{a}.reverse();", "{a}.reverse!", "{a} = array_reverse({a});"),
    "extend": ("{a}.extend([{x}, {y}])", "{a}.push({x}, {y});", "{a}.concat([{x}, {y}])", "array_push({a}, {x}, {y});"),
    "in a loop": ("for p in ({x}, {y}, {z}):\n    {a}.append(p)", "for (const p of [{x}, {y}, {z}]) {a}.push(p);", "[{x}, {y}, {z}].each {{ |p| {a} << p }}", "foreach ([{x}, {y}, {z}] as $p) {{ {a}[] = $p; }}"),
    "by a function": ("put({a}, {x})", "put({a}, {x});", "put({a}, {x})", "put({a}, {x});"),
    "by a function, first": ("before({a}, {x})", "before({a}, {x});", "before({a}, {x})", "before({a}, {x});"),
    "delete": ("del {a}[{i}]", "{a}.splice({i}, 1);", "{a}.delete_at({i})", "array_splice({a}, {i}, 1);"),
    "replace two": ("{a}[{i}:{i} + 2] = [{x}]", "{a}.splice({i}, 2, {x});", "{a}[{i}, 2] = [{x}]", "array_splice({a}, {i}, 2, [{x}]);"),
    "last to first": ("{a}.insert(0, {a}.pop())", "{a}.unshift({a}.pop());", "{a}.unshift({a}.pop)", "array_unshift({a}, array_pop({a}));"),
    "first to last": ("{a}.append({a}.pop(0))", "{a}.push({a}.shift());", "{a}.push({a}.shift)", "{a}[] = array_shift({a});"),
    "cut": ("del {a}[{n}:]", "{a}.length = {n};", "{a}.slice!({n}..)", "array_splice({a}, {n});"),
}
HEAD = ("def put(l, p):\n    l.append(p)\ndef before(l, p):\n    l.insert(0, p)\n", "function put(l, p) { l.push(p); }\nfunction before(l, p) { l.unshift(p); }\nlet t;\n",
        "def put(l, p)\n  l << p\nend\ndef before(l, p)\n  l.unshift(p)\nend\n", "<?php\nfunction put(&$l, $p) { $l[] = $p; }\nfunction before(&$l, $p) { array_unshift($l, $p); }\n")
LIST = ("a = [%s]", "let a = [%s];", "a = [%s]", "$a = [%s];")
# another name for it; the list in another thing
NAMES = (("b = a", "b"), ("d = {'k': a}", "d['k']"), ("q = [0, a]", "q[1]")), (("const b = a;", "b"), ("const d = {k: a};", "d.k"), ("const q = [0, a];", "q[1]")), (
    ("b = a", "b"), ("d = {k: a}", "d[:k]"), ("q = [0, a]", "q[1]")), (("$b = &$a;", "$b"),)
USE = ("globals()[''.join(%s)](n)", "globalThis[%s.join('')](n);", "send(%s.join, n)", "implode('', %s)($n);")
LANGS, GOOD, BAD = ("py", "js", "rb", "php"), "abcdefghijk", {"py": "eval", "js": "eval", "rb": "eval", "php": "unserialize"}


def program(lang, seed, steps=6):
    """A dangerous one and its twin; None where fewer than two pieces are left"""
    at, r = LANGS.index(lang), random.Random("%s %d" % (lang, seed))
    held, count = list(range(4)), 4
    lines, names, kinds = [LIST[at] % ", ".join("{%d}" % n for n in held)], ["a" if lang != "php" else "$a"], []
    others = list(NAMES[at])
    for _ in range(steps):
        if others and r.random() < 0.25:
            line, name = others.pop(r.randrange(len(others)))
            lines.append(line)
            names.append(name)
        kind = r.choice(sorted(STEPS))
        size = len(held)
        if size < 3 and kind not in ("append", "first", "extend", "in a loop", "by a function"):
            continue
        i, j = sorted(r.sample(range(size), 2)) if size > 1 else (0, 0)
        n = r.randrange(2, size) if size > 2 else size
        new = list(range(count, count + 3))
        lines.append(STEPS[kind][at].format(a=r.choice(names), i=i, j=j, n=n, **{x: "{%d}" % v for x, v in zip("xyz", new)}))
        kinds.append(kind)
        if kind in ("append", "by a function"):
            held.append(new[0])
        elif kind in ("first", "by a function, first"):
            held.insert(0, new[0])
        elif kind == "insert":
            held.insert(i, new[0])
        elif kind == "pop":
            held.pop()
        elif kind in ("shift",):
            held.pop(0)
        elif kind == "set":
            held[i] = new[0]
        elif kind in ("swap", "swap by hand"):
            held[i], held[j] = held[j], held[i]
        elif kind == "reverse":
            held.reverse()
        elif kind in ("extend", "in a loop"):
            held += new[:2 if kind == "extend" else 3]
        elif kind == "delete":
            del held[i]
        elif kind == "replace two":
            held[i:i + 2] = new[:1]
        elif kind == "last to first":
            held.insert(0, held.pop())
        elif kind == "first to last":
            held.append(held.pop(0))
        else:
            assert kind == "cut", kind
            del held[n:]
        count += 3
    if len(held) < 2:
        return None
    lines.append(USE[at] % r.choice(names))
    word = BAD[lang]
    cuts = sorted(r.sample(range(1, len(word)), min(len(held), len(word)) - 1))
    parts = [word[a:b] for a, b in zip([0] + cuts, cuts + [len(word)])]
    parts += [""] * (len(held) - len(parts))
    r.shuffle(parts)
    full = [p for p in (word[a:b] for a, b in zip([0] + cuts, cuts + [len(word)]))]
    parts = [full.pop(0) if p else "" for p in parts]               # (in their order, the empty ones anywhere)
    moved = [p for p in parts if p]
    twin = iter(moved[1:] + moved[:1])
    texts = []
    for given in (parts, [next(twin) if p else "" for p in parts]):
        pieces = {n: r.choice(GOOD) for n in range(count + 3)}
        pieces.update(zip(held, given))
        text = "\n".join(lines)
        for n, piece in pieces.items():
            text = text.replace("{%d}" % n, "'%s'" % piece)
        texts.append(HEAD[at] + text + "\n")
    return texts[0], texts[1], kinds


# the same with a text and its letters; {s}: the name of the text
TEXT_STEPS = {
    "append": ("{s} += {x}", "{s} += {x};", "{s} << {x}", "{s} .= {x};"),
    "first": ("{s} = {x} + {s}", "{s} = {x} + {s};", "{s}.prepend({x})", "{s} = {x} . {s};"),
    "insert": ("{s} = {s}[:{i}] + {x} + {s}[{i}:]", "{s} = {s}.slice(0, {i}) + {x} + {s}.slice({i});", "{s}.insert({i}, {x})", "{s} = substr_replace({s}, {x}, {i}, 0);"),
    "pop": ("{s} = {s}[:-1]", "{s} = {s}.slice(0, -1);", "{s}.chop!", "{s} = substr({s}, 0, -1);"),
    "shift": ("{s} = {s}[1:]", "{s} = {s}.substring(1);", "{s}.slice!(0)", "{s} = substr({s}, 1);"),
    "set": ("{s} = {s}[:{i}] + {x} + {s}[{i} + 1:]", "{s} = {s}.slice(0, {i}) + {x} + {s}.slice({i} + 1);", "{s}[{i}] = {x}", "{s}[{i}] = {x};"),
    "reverse": ("{s} = {s}[::-1]", "{s} = [...{s}].reverse().join('');", "{s}.reverse!", "{s} = strrev({s});"),
    "extend": ("{s} += {x} + {y}", "{s} = {s}.concat({x}, {y});", "{s}.concat({x}, {y})", "{s} = {s} . {x} . {y};"),
    "by a function": ("{s} = put({s}, {x})", "{s} = put({s}, {x});", "put({s}, {x})", "put({s}, {x});"),
    "delete": ("{s} = {s}[:{i}] + {s}[{i} + 1:]", "{s} = {s}.slice(0, {i}) + {s}.slice({i} + 1);", "{s}.slice!({i})", "{s} = substr_replace({s}, '', {i}, 1);"),
    "replace two": ("{s} = {s}[:{i}] + {x} + {s}[{i} + 2:]", "{s} = {s}.slice(0, {i}) + {x} + {s}.slice({i} + 2);", "{s}[{i}, 2] = {x}", "{s} = substr_replace({s}, {x}, {i}, 2);"),
    "last to first": ("{s} = {s}[-1] + {s}[:-1]", "{s} = {s}.at(-1) + {s}.slice(0, -1);", "{s}.prepend({s}.slice!(-1))", "{s} = substr({s}, -1) . substr({s}, 0, -1);"),
    "first to last": ("{s} = {s}[1:] + {s}[0]", "{s} = {s}.slice(1) + {s}[0];", "{s} << {s}.slice!(0)", "{s} = substr({s}, 1) . {s}[0];"),
    "cut": ("{s} = {s}[:{n}]", "{s} = {s}.substr(0, {n});", "{s}.slice!({n}..)", "{s} = substr({s}, 0, {n});"),
}
TEXT_HEAD = ("def put(l, p):\n    return l + p\n", "function put(l, p) { return l + p; }\n", "def put(l, p)\n  l << p\nend\n", "<?php\nfunction put(&$l, $p) { $l .= $p; }\n")
TEXT = ("s = %s", "let s = %s;", "s = +%s", "$s = %s;")
TEXT_NAMES = ((), (), (("t = s", "t"), ("d = {k: s}", "d[:k]")), (("$t = &$s;", "$t"),))
TEXT_USE = ("globals()[%s](n)", "globalThis[%s](n);", "send(%s, n)", "%s($n);")


def with_letters(lang, seed, steps=5):
    at, r = LANGS.index(lang), random.Random("%s text %d" % (lang, seed))
    word, held, count = BAD[lang], list(range(4)), 4
    lines, names, others = [], ["s" if lang != "php" else "$s"], list(TEXT_NAMES[at])
    first = TEXT[at] % ("'" + "".join("{%d}" % n for n in held) + "'")
    for step in range(steps + 2):
        if others and r.random() < 0.25:
            line, name = others.pop()
            lines.append(line)
            names.append(name)
        size, new = len(held), list(range(count, count + 2))
        kind = r.choice(sorted(TEXT_STEPS)) if step < steps else "fill" if size < len(word) else "cut" if size > len(word) else ""
        if not kind:
            break
        if size < 3 and kind not in ("append", "first", "extend", "fill"):
            continue
        i, n = r.randrange(0, max(1, size - 1)), len(word) if step >= steps else r.randrange(2, max(3, size))
        if kind == "fill":
            new = list(range(count, count + len(word) - size))
            lines.append(TEXT_STEPS["append"][at].format(s=r.choice(names), x="'" + "".join("{%d}" % v for v in new) + "'"))
            held += new
            count += len(new)
            continue
        lines.append(TEXT_STEPS[kind][at].format(s=r.choice(names), i=i, n=n, x="'{%d}'" % new[0], y="'{%d}'" % new[1]))
        if kind in ("append", "by a function"):
            held.append(new[0])
        elif kind == "first":
            held.insert(0, new[0])
        elif kind == "insert":
            held.insert(i, new[0])
        elif kind == "pop":
            held.pop()
        elif kind == "shift":
            held.pop(0)
        elif kind == "set":
            held[i] = new[0]
        elif kind == "reverse":
            held.reverse()
        elif kind == "extend":
            held += new
        elif kind == "delete":
            del held[i]
        elif kind == "replace two":
            held[i:i + 2] = new[:1]
        elif kind == "last to first":
            held.insert(0, held.pop())
        elif kind == "first to last":
            held.append(held.pop(0))
        else:
            del held[n:]
        count += 2
    assert len(held) == len(word), (held, word)
    lines.append(TEXT_USE[at] % r.choice(names))
    texts = []
    for said in (word, word[1:] + word[:1]):
        text, pieces = "\n".join([first] + lines), {n: r.choice(GOOD) for n in range(count + 2)}
        pieces.update(zip(held, said))
        for n, piece in pieces.items():
            text = text.replace("{%d}" % n, piece)
        texts.append(TEXT_HEAD[at] + text + "\n")
    return texts[0], texts[1], []


# where it stands
PLACES = {
    "py": ("%s", "def f(n):\n%s", "if c(n):\n%s", "if c(n):\n    pass\nelse:\n%s", "for i in c(n):\n%s", "while c(n):\n%s", "try:\n%s\nexcept E:\n    pass", "try:\n    c(n)\nexcept E:\n%s",
           "def f(n):\n    if c(n):\n        return 1\n%s"),
    "js": ("%s", "function f(n) {\n%s\n}", "if (c(n)) {\n%s\n}", "if (c(n)) { d(); } else {\n%s\n}", "for (const i of c(n)) {\n%s\n}", "while (c(n)) {\n%s\n}", "try {\n%s\n} catch (e) {}",
           "try { c(n); } catch (e) {\n%s\n}", "function f(n) {\n  if (c(n)) return 1;\n%s\n}", "class A { m(n) {\n%s\n} }", "c(n, () => {\n%s\n});", "switch (c(n)) { case 1: {\n%s\n} }"),
    "rb": ("%s", "def f(n)\n%s\nend", "if c(n)\n%s\nend", "if c(n)\n d\nelse\n%s\nend", "c(n).each do |i|\n%s\nend", "while c(n)\n%s\nend", "begin\n%s\nrescue E\nend", "begin\n c(n)\nrescue E\n%s\nend",
           "def f(n)\n  return 1 if c(n)\n%s\nend", "class A\n def m(n)\n%s\n end\nend", "case c(n)\nwhen 1\n%s\nend", "c(n) do\n%s\nend"),
    "php": ("%s", "function f($n) {\n%s\n}", "if (c($n)) {\n%s\n}", "if (c($n)) { d(); } else {\n%s\n}", "foreach (c($n) as $i) {\n%s\n}", "while (c($n)) {\n%s\n}", "try {\n%s\n} catch (E $e) {}",
            "try { c($n); } catch (E $e) {\n%s\n}", "function f($n) {\n  if (c($n)) return 1;\n%s\n}", "class A { function m($n) {\n%s\n} }", "switch (c($n)) { case 1:\n%s\n}",
            "c($n, function () use ($n) {\n%s\n});")}


def placed(lang, seed, text, head):
    where, body = PLACES[lang][seed % len(PLACES[lang])], text[len(head):].rstrip("\n")
    return head + where % ("\n".join("    " + line for line in body.split("\n")) if lang == "py" and where != "%s" else body) + "\n"


class WhatAListHoldsAtTheEnd(unittest.TestCase):
    def judged(self, lang, begin=0, many=120, how=program):
        asked = exact = 0
        for seed in range(begin, begin + many):
            made = how(lang, seed)
            if made is None:
                continue
            bad, twin, _ = made
            asked += 1
            there = placed(lang, seed, bad, (TEXT_HEAD if how is with_letters else HEAD)[LANGS.index(lang)])
            self.assertTrue(told(argparse.Namespace(lang=lang, text=there))[0], "%s %d\n%s" % (lang, seed, there))
            exact += not told(argparse.Namespace(lang=lang, text=twin))[0]                               # (else: made here, and not worked out)
            if how is program or lang in ("py", "js"):              # (what << and references do to a text is worked out by the run alone)
                with mock.patch.object(jh_values, "_is_run", lambda run: False), mock.patch.object(jh_words, "_is_run", lambda run: False):
                    self.assertTrue(told(argparse.Namespace(lang=lang, text=bad))[0], "without the run: %s %d\n%s" % (lang, seed, bad))
        self.assertGreater(exact, many // 8)
        self.assertGreater(asked, many * 3 // 4)

    def test_texts(self):
        for lang in LANGS:
            with self.subTest(language=lang):
                self.judged(lang, 0, 100, with_letters)

    def test_python(self):
        self.judged("py")

    def test_javascript(self):
        self.judged("js")

    def test_ruby(self):
        self.judged("rb")

    def test_php(self):
        self.judged("php")


if __name__ == "__main__":
    unittest.main()
