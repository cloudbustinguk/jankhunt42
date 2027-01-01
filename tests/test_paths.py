"""Which of the values that a name is given can be there where it is used. Programs made of nothing but control flow (branches, loops, switches, exceptions, ways out
of them), and in each of them one of the values is a dangerous name: every use that it can come to has to be reported, and no other.

What can come where is worked out here once more, on the tree that the program was made from, by going through it with sets until nothing changes."""
import argparse
import collections
import random
import unittest
from unittest import mock

import _util  # noqa: F401  (puts the scripts on the path)
import jh_core
import jh_rules
import jh_values
import jh_versions
import jh_words

GOOD, BAD = {"py": "'ab' + 's'", "js": "'al' + 'ert'", "rb": "'pu' + 'ts'", "php": "'tr' . 'im'"}, {"py": "'ev' + 'al'", "js": "'ev' + 'al'", "rb": "'ev' + 'al'", "php": "'unserial' . 'ize'"}
USE = {"py": "globals()[x](n)", "js": "globalThis[x](n);", "rb": "send(x, n)", "php": "$x($n);"}
RULE = {"py": "JH102", "js": "JH102", "rb": "JH102", "php": "JH106"}


class Out:
    """How a statement can be left, and with which values of x: at its end, by break or continue out of the how manieth loop, by an exception, by a return"""

    def __init__(self, end=frozenset()):
        self.end, self.breaks, self.nexts, self.thrown, self.back = frozenset(end), collections.defaultdict(frozenset), collections.defaultdict(frozenset), frozenset(), frozenset()

    def add(self, other, end=True):
        self.end |= other.end if end else frozenset()
        self.thrown |= other.thrown
        self.back |= other.back
        for mine, his in ((self.breaks, other.breaks), (self.nexts, other.nexts)):
            for n, some in his.items():
                mine[n] |= some
        return self


class Program:
    def __init__(self, lang, seed, size=12):
        self.lang, self.rnd = lang, random.Random("%s %d" % (lang, seed))
        self.writes = self.left = 0
        self.uses = {}                                              # line -> the writes that can come there
        self.line = {0: {"py": 2, "js": 2, "rb": 2, "php": 3}[lang]}                                    # write -> its line
        self.left = size
        self.after = []                                             # functions that can be called when this one is done
        self.kinds = {"py": "if ifelse elif while whileelse for forelse try tryelse finally with and or cond ifset whileset same", "js": "if ifelse elif while for forthree dowhile switch try finally and or cond label block ifset whileset same",
                      "rb": "if ifelse elif while until unless case try tryelse finally loop and or cond postif ifset whileset same", "php": "if ifelse elif while for forthree dowhile switch try finally and or cond ifset whileset same"}[lang].split()
        self.tree = self.body(0, 0, False)
        self.bad = self.rnd.randrange(self.writes) + 1 if self.writes else 0
        self.lines = {"py": ["def f(n):", "    x = " + GOOD["py"]], "js": ["function f(n) {", "  let x = " + GOOD["js"] + ";"], "rb": ["def f(n)", "  x = " + GOOD["rb"]],
                      "php": ["<?php", "function f($n) {", "  $x = " + GOOD["php"] + ";"]}[lang]
        self.write(self.tree, 1)
        self.lines += {"py": [], "js": ["}"], "rb": ["end"], "php": ["}"]}[lang]
        done = self.go(self.tree, frozenset((0,)))
        for line in self.after:
            self.uses[line] |= done.end | done.thrown | done.back
        self.text = "\n".join(self.lines) + "\n"

    # -- a tree -------------------------------------------------------------------------------------------------------------

    def body(self, deep, loops, switch):
        out = []
        for _ in range(self.rnd.choice((1, 2, 2, 3))):
            out.append(self.one(deep, loops, switch))
            if out[-1][0] in ("break", "next", "return", "raise"):
                break
        return out

    def set_(self):
        self.writes += 1
        return ["set", self.writes]

    def one(self, deep, loops, switch):
        r = self.rnd
        self.left -= 1
        if deep > 4 or self.left < 0 or r.random() < 0.45:
            some = ["set", "set", "set", "use", "use"] + ["later"] * (r.random() < 0.3) + ["break", "next"] * bool(loops) + ["break"] * (switch and not loops) + ["return", "raise"] * (deep > 0)
            kind = r.choice(some)
            if kind == "set":
                return self.set_()
            far = r.randrange(loops) if loops and self.lang in ("js", "php") and r.random() < 0.7 else 0
            return [kind, far] if kind in ("break", "next") else [kind]
        kind = r.choice(self.kinds)
        inner = lambda more=0, sw=False: self.body(deep + 1, loops + more, sw or switch and not more)                          # noqa: E731
        if kind in ("if", "unless", "with", "block"):
            return [kind, inner()]
        if kind == "label":
            return [kind, inner()]
        if kind in ("and", "or", "postif"):
            return [kind, self.set_()]
        if kind == "cond":
            return [kind, self.set_(), self.set_()]
        if kind == "same":
            return [kind]
        if kind == "ifset":
            return [kind, inner(), self.set_()]
        if kind == "whileset":
            return [kind, inner(1), self.set_()]
        if kind in ("ifelse",):
            return [kind, inner(), inner()]
        if kind == "elif":
            return [kind, [inner() for _ in range(r.choice((2, 3)))], inner() if r.random() < 0.5 else None]
        if kind in ("while", "until", "for", "loop", "dowhile"):
            return [kind, inner(1)]
        if kind == "forthree":
            return [kind, self.set_() if r.random() < 0.5 else None, self.set_() if r.random() < 0.5 else None, inner(1)]
        if kind in ("whileelse", "forelse"):
            return [kind, inner(1), inner()]
        if kind in ("switch", "case"):                              # (a switch counts as a loop for break; for continue in PHP too)
            rows = [inner(1, True) if kind == "switch" else inner() for _ in range(r.choice((1, 2, 3)))]
            return [kind, rows, r.randrange(len(rows) + 1) if kind == "switch" else r.random() < 0.5 and inner()]
        if kind == "try":
            return [kind, inner(), [inner() for _ in range(r.choice((1, 1, 2)) if self.lang != "js" else 1)], None, None]
        if kind == "tryelse":
            return ["try", inner(), [inner()], inner(), None]
        assert kind == "finally", kind
        last = [one for one in self.body(deep + 1, 0, False) if one[0] not in ("return", "raise")] or [["use"]]
        return ["try", inner(), [inner()] if r.random() < 0.6 else [], None, last]

    # -- the program ----------------------------------------------------------------------------------------------------------

    def said(self, one):
        self.line[one[1]] = len(self.lines) + 1
        value = (BAD if one[1] == self.bad else GOOD)[self.lang]
        return {"py": "x = ", "js": "x = ", "rb": "x = ", "php": "$x = "}[self.lang] + value

    def write(self, body, deep, loops=()):
        put = lambda text, more=0: self.lines.append(("    " if self.lang == "py" else "  ") * (deep + more) + text)          # noqa: E731
        lang = self.lang
        c = lambda: {"py": "c(n)", "js": "c(n)", "rb": "c(n)", "php": "c($n)"}[lang]                                         # noqa: E731
        braces = lang in ("js", "php")
        end = "}" if braces else "end" if lang == "rb" else ""
        for one in body:
            kind = one[0]
            inside = lambda some, more=(): self.write(some, deep + 1, loops + tuple(more))                                   # noqa: E731
            stop = lambda: put(end) if end else None                                                                         # noqa: E731
            if kind == "set":
                put(self.said(one) + ";" * braces)
            elif kind == "use":
                put(USE[lang])
                self.uses[len(self.lines)] = frozenset()
                one.append(len(self.lines))
            elif kind == "later":
                put({"py": "def g():", "js": "const g%d = () => {" % len(self.lines), "rb": "g = lambda do", "php": "$g = function () use (&$x, $n) {"}[lang])
                put(USE[lang], 1)
                self.uses[len(self.lines)] = frozenset()
                one.append(len(self.lines))
                put({"py": "keep(g)", "js": "};", "rb": "end", "php": "};"}[lang])
            elif kind in ("break", "next"):
                word = "break" if kind == "break" else "next" if lang == "rb" else "continue"
                far = one[1]
                if lang == "php":
                    put("%s%s;" % (word, " %d" % (far + 1) if far else ""))
                elif lang == "js" and (far or kind == "next" and loops[-1][0] == "s"):
                    names = [name for name in loops if kind == "break" or name[0] != "s"]
                    at = names[max(0, len(names) - 1 - far)] if names else None
                    one[1] = len(loops) - 1 - loops.index(at) if at else -1
                    put("%s %s;" % (word, at) if at else ";")
                else:
                    put(word + (" 1" if lang == "rb" and self.rnd.random() < 0.3 else ";" * braces))
            elif kind == "same":
                put({"py": "x += ''", "js": "x += '';", "rb": "x += ''", "php": "$x .= '';"}[lang])
            elif kind == "ifset":
                a = self.said(one[2])
                put("if (x := %s) and c(n):" % a[4:] if lang == "py" else "if (%s) && c(n)" % a if lang == "rb" else "if ((%s) && %s) {" % (a, c()))
                inside(one[1])
                stop()
            elif kind == "return":
                put("return" + ";" * braces)
            elif kind == "raise":
                put({"py": "raise E(n)", "js": "throw new E(n);", "rb": "raise E", "php": "throw new E($n);"}[lang])
            elif kind in ("and", "or"):
                if lang == "py":
                    put("%s %s (x := %s)" % (c(), kind, self.said(one[1])[4:]))
                else:
                    put("%s %s (%s)%s" % (c(), "&&" if kind == "and" else "||", self.said(one[1]), ";" * braces))
            elif kind == "cond":
                a, b = self.said(one[1]), self.said(one[2])
                put("(x := %s) if %s else (x := %s)" % (a[4:], c(), b[4:]) if lang == "py" else "%s ? (%s) : (%s)%s" % (c(), a, b, ";" * braces))
            elif kind == "postif":
                put("%s if %s" % (self.said(one[1]), c()))
            elif kind in ("if", "unless"):
                put("%s (%s) {" % (kind, c()) if braces else "%s %s%s" % (kind, c(), ":" if lang == "py" else ""))
                inside(one[1])
                stop()
            elif kind == "with":
                put("with c(n):")
                inside(one[1])
            elif kind == "block":
                put("{")
                inside(one[1])
                stop()
            elif kind == "label":
                put("{")
                inside(one[1])
                stop()
            elif kind in ("ifelse", "elif"):
                rows = [one[1]] if kind == "ifelse" else one[1]
                for n, row in enumerate(rows):
                    if braces:
                        put("%sif (%s) {" % ("} else " * bool(n), c()))
                    else:
                        put("%s %s%s" % ("if" if not n else "elif" if lang == "py" else "elsif", c(), ":" if lang == "py" else ""))
                    inside(row)
                if one[2] is not None:
                    put("} else {" if braces else "else:" if lang == "py" else "else")
                    inside(one[2])
                stop()
            elif kind in ("while", "until", "for", "loop", "dowhile", "forthree", "whileelse", "forelse", "whileset"):
                name = "l%d" % len(self.lines)
                label = name + ": " if lang == "js" else ""
                if kind == "forthree":
                    put("%sfor (%s; %s; %s) {" % (label, self.said(one[1]) if one[1] else "", c(), self.said(one[2]) if one[2] else ""))
                elif kind == "whileset":
                    a = self.said(one[2])
                    put("while (x := %s) and c(n):" % a[4:] if lang == "py" else "while (%s) && c(n)" % a if lang == "rb" else "%swhile ((%s) && %s) {" % (label, a, c()))
                elif lang == "py":
                    put("while c(n):" if kind.startswith("while") else "for i in c(n):")
                elif lang == "rb":
                    put("loop do" if kind == "loop" else "%s c(n)" % kind)
                elif kind == "dowhile":
                    put(label + "do {")
                elif kind == "for":
                    put(label + "for (const i of c(n)) {" if lang == "js" else "foreach (c($n) as $i) {")
                else:
                    put("%swhile (%s) {" % (label, c()))
                inside(one[-1] if kind == "forthree" else one[1], (name,))
                if kind in ("whileelse", "forelse"):
                    put("else:")
                    inside(one[2])
                put("} while (%s);" % c()) if kind == "dowhile" else stop()
            elif kind == "switch":
                name = "s%d" % len(self.lines)
                put("%sswitch (%s) {" % (name + ": " if lang == "js" else "", c()))
                for n, row in enumerate(one[1]):
                    put("default:" if n == one[2] else "case %d:" % n)
                    inside(row, (name,))
                stop()
            elif kind == "case":
                put("case c(n)")
                for n, row in enumerate(one[1]):
                    put("when %d" % n)
                    inside(row)
                if one[2]:
                    put("else")
                    inside(one[2])
                stop()
            elif kind == "try":
                put({"py": "try:", "js": "try {", "rb": "begin", "php": "try {"}[lang])
                inside(one[1])
                for n, row in enumerate(one[2]):
                    put({"py": "except E%d:" % n, "js": "} catch (e) {", "rb": "rescue E%d" % n, "php": "} catch (E%d $e) {" % n}[lang])
                    inside(row)
                if one[3] is not None:
                    put({"py": "else:", "rb": "else"}[lang])
                    inside(one[3])
                if one[4] is not None:
                    put({"py": "finally:", "rb": "ensure"}.get(lang, "} finally {"))
                    inside(one[4])
                stop()
            else:
                raise AssertionError(kind)

    # -- what can come where --------------------------------------------------------------------------------------------------

    def go(self, body, now):
        """now: what x can be before it. A question c(n) and a use can throw"""
        out = Out(now)
        for one in body:
            if not out.end:
                break
            got = self.goes(one, out.end)
            out.end = frozenset()
            out.add(got)
        return out

    def goes(self, one, now):
        kind, out = one[0], Out()
        if kind == "set":
            return Out((one[1],))
        if kind == "use":
            self.uses[one[1]] |= now
            out.end = out.thrown = now
            return out
        if kind == "later":
            self.uses[one[1]] |= now
            self.after.append(one[1])
            return Out(now)
        if kind in ("break", "next"):
            if one[1] < 0:
                return Out(now)
            (out.breaks if kind == "break" else out.nexts)[one[1]] = now
            return out
        if kind == "return":
            out.back = now
            return out
        if kind == "raise":
            out.thrown = now
            return out
        out.thrown = now                                            # (the question itself)
        if kind in ("and", "or", "postif"):
            out.end = now | {one[1][1]}
        elif kind == "cond":
            out.end = frozenset((one[1][1], one[2][1]))
        elif kind == "same":
            out.end = now
            out.thrown = frozenset()
        elif kind == "ifset":
            out.end = out.thrown = frozenset((one[2][1],))
            out.add(self.go(one[1], out.end))
        elif kind in ("if", "unless"):
            out.end = now
            out.add(self.go(one[1], now))
        elif kind in ("with", "block", "label"):
            out.add(self.go(one[1], now))
        elif kind == "ifelse":
            out.add(self.go(one[1], now)).add(self.go(one[2], now))
        elif kind == "elif":
            for row in one[1]:
                out.add(self.go(row, now))
            out.end |= now if one[2] is None else frozenset()
            out.add(self.go(one[2] or [], now), end=one[2] is not None)
        elif kind == "case":
            for row in one[1]:
                out.add(self.go(row, now))
            out.end |= now if not one[2] else frozenset()
            if one[2]:
                out.add(self.go(one[2], now))
        else:
            getattr(self, "goes_" + ("try" if kind == "try" else "switch" if kind == "switch" else "loop"))(one, now, out)
        return out

    def within(self, got):
        """What leaves a loop or a switch: one of them less to leave"""
        for name in ("breaks", "nexts"):
            some = getattr(got, name)
            moved = collections.defaultdict(frozenset, {n - 1: s for n, s in some.items() if n})
            setattr(got, name, moved)
        return got

    def goes_loop(self, one, now, out):
        kind, body = one[0], one[-1] if one[0] in ("forthree",) else one[1]
        if kind == "forthree" and one[1]:
            now = frozenset((one[1][1],))
        if kind == "whileset":
            now = frozenset((one[2][1],))
            out.thrown = frozenset()
        entry, seen, ends = now, frozenset(), frozenset()
        broken = frozenset()
        while entry - seen:
            seen |= entry
            got = self.go(body, seen)
            again = got.end | got.nexts[0]
            broken |= got.breaks[0]
            if kind == "forthree" and one[2] and again:
                out.thrown |= again
                again = frozenset((one[2][1],))
            again = now if kind == "whileset" else again
            ends |= again
            entry = seen | again
            out.add(self.within(got), end=False)
        asked = ends if kind == "dowhile" else seen
        out.thrown |= asked
        if kind == "loop":
            out.end = broken
        elif kind in ("whileelse", "forelse"):
            out.add(self.go(one[2], asked))
            out.end |= broken
        else:
            out.end = asked | broken

    def goes_switch(self, one, now, out):
        """In JavaScript continue leaves the loop around it, and in PHP it is a break there"""
        falls, broken = frozenset(), frozenset()
        for row in one[1]:
            got = self.go(row, now | falls)
            falls = got.end
            broken |= got.breaks[0] | (got.nexts[0] if self.lang == "php" else frozenset())
            out.add(self.within(got), end=False)
        out.end = falls | broken | (frozenset() if one[2] < len(one[1]) else now)

    def goes_try(self, one, now, out):
        got = self.go(one[1], now)
        ends = Out()
        if one[3] is not None:
            ends.add(self.go(one[3], got.end)) if got.end else None
            ends.add(got, end=False)
        else:
            ends.add(got)
        ends.thrown = ends.thrown if one[3] is not None or not one[2] else frozenset()
        for row in one[2]:
            if got.thrown:
                ends.add(self.go(row, got.thrown))
        ends.thrown |= got.thrown                                   # (an exception that none of them is for)
        if one[4] is None:
            out.thrown = frozenset()
            out.add(ends)
            return
        out.thrown = frozenset()
        last = lambda some: self.go(one[4], some) if some else Out()                                                        # noqa: E731
        for name in ("end", "thrown", "back"):
            done = last(getattr(ends, name))
            setattr(out, name, getattr(out, name) | done.end)
            out.thrown |= done.thrown
        for name in ("breaks", "nexts"):
            for n, some in list(getattr(ends, name).items()):
                done = last(some)
                getattr(out, name)[n] |= done.end
                out.thrown |= done.thrown


def reached(program):
    """The scan once more, and what it says of every use in between: the lines of the writes that can come there"""
    seen = []

    def after(real):
        def asked(*given):
            seen.append(real(*given))
            if len(seen) == 1 and seen[0] is not None:
                got, out = seen[0], {}
                line = lambda node: node.lineno if program.lang == "py" else program.text.count("\n", 0, node.start) + 1        # noqa: E731
                made = {one: node for node, one in got.place.items() if not (program.lang == "py" and type(node.ctx).__name__ == "Load") and line(node) not in program.uses}
                for node, one in got.place.items():
                    if line(node) in program.uses:
                        todo, done, lines = [one], set(), set()
                        while todo:
                            at = todo.pop()
                            if at in done:
                                continue
                            done.add(at)
                            if at in got.joins:
                                todo += got.joins[at]
                            elif at in made and made[at] in got.before:
                                todo.append(got.before[made[at]])
                            elif at in made:
                                lines.add(line(made[at]))
                        out[line(node)] = out.get(line(node), set()) | lines
                seen[0] = out
                return real(*given)
            return seen[-1]
        return asked
    with mock.patch.object(jh_versions, "in_python", after(jh_versions.in_python)), mock.patch.object(jh_versions, "in_script", after(jh_versions.in_script)):
        found = told(program)
    return found, seen[0] if seen else None


def told(program):
    name = {"py": "a.py", "js": "a.js", "rb": "a.rb", "php": "a.php"}[program.lang]
    result = jh_rules.scan_sources([jh_core.source_from_text(name, name, program.text)])
    return {f.line for f in result.findings if f.rule == RULE[program.lang]}, bool(result.set_aside.get("checks_failed"))


class EveryWayThrough(unittest.TestCase):
    def judged(self, lang, begin=0, many=400):
        uses = wanted = more = asked = further = 0
        for seed in range(begin, begin + many):
            program = Program(lang, seed)
            if not program.uses or not program.bad:
                continue
            there = {line for line, some in program.uses.items() if program.bad in some}
            (found, named), all_ = reached(program)
            if all_ is not None:
                for line, some in program.uses.items():
                    lines = {program.line[n] for n in some}
                    self.assertLessEqual(lines, all_.get(line, set()), "%s %d: what can come to line %d\n%s" % (lang, seed, line, program.text))
                    asked, further = asked + len(lines), further + len(all_.get(line, set()) - lines)
            self.assertEqual((sorted(there - found), named), ([], False), "%s %d: not reported, or the file is named\n%s" % (lang, seed, program.text))
            uses, wanted, more = uses + len(program.uses), wanted + len(there), more + len(found - there)
        self.assertGreater(wanted, many // 4)
        self.assertGreater(asked, many)
        self.assertLess(further, 2 * asked)
        self.assertLess(more, uses // 5)                            # (behind a way out nobody comes by, and an exception can come at any time)

    def test_a_name_that_something_else_gives_a_value_to(self):
        """A definition, an import, a parameter, an exception: the name is not only what is written behind an = """
        bad, js = BAD["py"], BAD["js"]
        for lang, text in (
                ("py", "x = 1\nx(n)\ndef x():\n    return %s\nglobals()[x()](n)\n" % bad),
                ("py", "x = 1\nx(n)\nclass x:\n    a = %s\nglobals()[x.a](n)\n" % bad),
                ("py", "def f(x=%s):\n    if n:\n        x = 'ab' + 's'\n    globals()[x](n)\nf()\n" % bad),
                ("py", "x = 'ab' + 's'\ndef f():\n    global x\n    x = %s\nf()\nglobals()[x](n)\nx = 'ab' + 's'\n" % bad),
                ("py", "def f():\n    x = 'ab' + 's'\n    def g():\n        nonlocal x\n        x = %s\n    g()\n    globals()[x](n)\n    x = 'ab' + 's'\nf()\n" % bad),
                ("js", "function f(x = %s) {\n  if (n) x = 'al' + 'ert';\n  globalThis[x](n);\n}\nf();\n" % js),
                ("js", "function f({x = %s}) {\n  if (n) x = 'al' + 'ert';\n  globalThis[x](n);\n}\nf({});\n" % js),
                ("js", "class A {\n  constructor(x) {\n    if (n) x = 'al' + 'ert';\n    globalThis[x](n);\n  }\n}\nnew A(%s);\n" % js),
                ("js", "var x = 1;\nx = 2;\nfunction x() { return %s; }\nx = 3;\nglobalThis[x()](n);\n" % js),
                ("js", "let x = 'al' + 'ert';\nfunction g() { x = %s; }\ng();\nglobalThis[x](n);\nx = 'al' + 'ert';\n" % js),
                ("js", "let x = 'al' + 'ert';\n[x, y] = [%s, 1];\nglobalThis[x](n);\nx = 'al' + 'ert';\n" % js),
                ("js", "let x = 'al' + 'ert';\nclass B { a = (x = %s); }\nnew B();\nglobalThis[x](n);\nx = 'al' + 'ert';\n" % js),
                ("rb", "def f(x = %s)\n  x = 'pu' + 'ts' if n\n  send(x, n)\nend\nf\n" % BAD["rb"]),
                ("php", "<?php\nfunction f($n, $x = %s) {\n  if ($n) $x = 'tr' . 'im';\n  $x($n);\n}\nf(1);\n" % BAD["php"]),
                ("php", "<?php\nfunction g(&$x) { $x = %s; }\n$x = 'tr' . 'im';\ng($x);\n$x($n);\n$x = 'tr' . 'im';\n" % BAD["php"])):
            with self.subTest(text=text):
                self.assertTrue(told(argparse.Namespace(lang=lang, text=text))[0])
                with mock.patch.object(jh_values, "_is_run", lambda run: False), mock.patch.object(jh_words, "_is_run", lambda run: False):
                    self.assertTrue(told(argparse.Namespace(lang=lang, text=text))[0], "without the run through the program")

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
