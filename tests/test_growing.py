"""A small program can make a thing twice as large in each turn of a loop that never ends: a text, a list, or a list that holds the one before
twice. The readers stop following it at their limits. Each of these programs once took more than 25 seconds or a gigabyte of memory; each is read
in a fraction of a second now. They are read in a process of their own, that may take only so much of both."""
import os
import subprocess
import sys
import unittest

from _util import SCRIPTS
import jh_values

SECONDS = 60        # of processor time, for all the programs of one language, on a slow machine: 1 to 9 seconds on a fast one
MEMORY = 500        # megabytes, for all of them: 90 to 280; the process is held to twice as much, where the system can do that
OVER = 300_000      # steps: so much may be counted after the last one that is allowed
HEAD = 100          # signs: only the calls and the texts that begin in these are counted
READER = """
import sys
sys.dont_write_bytecode = True
sys.path.insert(0, sys.argv[1])
try:
    import resource
except ImportError:
    resource = None
try:
    resource.setrlimit(resource.RLIMIT_CPU, (int(sys.argv[5]),) * 2)
    resource.setrlimit(resource.RLIMIT_AS, (int(sys.argv[3]) << 21,) * 2)
except (AttributeError, ValueError, OSError):
    pass
import jh_shell
import jh_values
import jh_words
over, end = [0], jh_values._taken_apart


def ended(s, sweep):
    over[0] = max(over[0], s.steps - s.last_step)                   # steps that were counted, and did not stop it
    end(s, sweep)


def most_held():
    '''Megabytes, of this process alone: on Linux ru_maxrss begins at what the process had held that started this one'''
    try:
        with open("/proc/self/status", encoding="ascii", errors="replace") as fh:
            return next(int(line.split()[1]) >> 10 for line in fh if line.startswith("VmHWM:"))
    except (OSError, StopIteration, ValueError, IndexError):
        return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss >> (20 if sys.platform == "darwin" else 10) if resource else 0


jh_values._taken_apart = ended
for number, text in enumerate(sys.stdin.read().split("\\x00")):
    if sys.argv[2] == "python":
        found = jh_values.in_python(text)
    elif sys.argv[2] == "js":
        found = jh_values.in_script(text, False)
    elif sys.argv[2] == "shell":
        found = jh_shell.in_shell(text, "shell", None, "a.sh")
    else:
        found = jh_words.in_words(text, sys.argv[2])
    peak = most_held()
    whole = found[1] if sys.argv[2] == "shell" else found.whole and not found.brief
    print(number, peak, *(sum(one[0] < int(sys.argv[4]) for one in told) for told in ((found.calls, found.texts) if sys.argv[2] != "shell" else ((), ()))), over[0], int(bool(whole)), flush=True)
"""
NESTED = {
    "python": ("import base64, copy\ny = ['a']\nwhile go():\n    y = %s\n    x = %s\nprint(x)\n",
               ("[y, y]", "(y, y)", "{'a': y, 'b': y}"), ("repr(y)", "'%s' % (y,)", "base64.b64encode(y)", "y == copy.deepcopy(y)", "sorted([y, y])")),
    "php": ("     \n$y = ['a'];\nwhile (go()) { $y = %s; $x = %s; }\necho $x;\n",
            ("[$y, $y]", "['a' => $y, 'b' => $y]"), ("json_encode($y)", "serialize($y)", "var_export($y, true)", "print_r($y, true)", "count($y, 1)", "max([$y], [$y])")),
    "ruby": ("y = ['a']\nwhile go\n  y = %s\n  x = %s\nend\nputs x\n", ("[y, y]", "{ 'a' => y, 'b' => y }"), ("y.inspect", "{ y => 1 }", "y == y.dup", "y.hash", "[y] <=> [y.dup]")),
    "js": ("let y = ['a'], x;\nwhile (go()) { y = %s; x = %s; }\nconsole.log(x);\n", ("[y, y]", "{ a: y, b: y }"), ("JSON.stringify(y)", "String(y)", "structuredClone(y)", "[y].flat(Infinity)")),
}
LARGER = {
    "python": ("x = 'a'\nwhile go():\n    x = repr(x)\nprint(x)\n", "x = ['a']\nwhile go():\n    x = [*map(repr, x)]\nprint(x)\n", "x = ['a', 'b']\nwhile go():\n    x = [*x, *x]\nprint(x)\n",
               "x = b'ab'\ny = 'a'\nwhile go():\n    if a: x = [*map(repr, y)]\n    y = [x, y]\n    x = x.__add__(x)\nprint(x)\n"),
    "php": ("     \n$x = ['a', 'b'];\nwhile (go()) { $x = [...$x, ...$x]; }\necho $x;\n",
            "     \n$x = array_fill(0, 4000, 'a'); $y = [];\nfor ($i = 0; $i < 20000; $i++) { $y[] = [...$x, ...$x]; }\necho $y;\n", "     \n$x = ['a', 'b'];\nwhile (go()) { array_push($x, ...$x); }\necho $x;\n",
            "     \n$x = '7a';\nwhile (go()) { $x = base_convert($x, 36, 2); }\necho $x;\n"),
    "ruby": ("x = Array.new(4000, 'a')\ny = []\n20000.times do\n  y.push([x, x].transpose)\nend\nputs y\n", "x = Array.new(4000, 'a')\nputs x.combination(2).to_a\n",
             "x = ['a', 'b']\nwhile go\n  x = [*x, *x]\nend\nputs x\n", "x = ['a', 'b']\nwhile go\n  x.push(*x)\nend\nputs x\n", "x = 'ab'\nwhile go\n  x << x\nend\nputs x\n", "x = 'ab'\nwhile go\n  x.concat(x, x)\nend\nputs x\n",
             "x = ['a', 'b']\nwhile go\n  x.unshift(*x)\nend\nputs x\n",
             "x = ['a', 'b']\nwhile go\n  x = x.inspect\nend\nputs x\n", "f = ->(*a) { [*a, *a] }\nx = ['a', 'b']\nwhile go\n  x = f.call(*x)\nend\nputs x\n",
             "def f(a, &b); { a => f(a), k: a, b: b }; end\nx = 'abca'\nwhile go\n  x = f(x)\nend\nputs x\n",
             "x = 'ab'\ny = 'a'\nwhile go\n  x = x.size.times.map { |i| x }.flatten if a\n  y = x.to_a\n  x = x.append(*y)\nend\nputs x\n"),
    "js": ("let x = 'ab'.repeat(9000), y = [];\nfor (let i = 0; i < 20000; i++) { y.push({...x, b: x}); }\nconsole.log(y);\n",
           "let x = 'ab', y = 'a';\nwhile (go()) { if (a()) x = String.fromCharCode(...y, ...x);\n y = x.padEnd(y.length * 2, 'a');\n x = y.repeat(2); }\nconsole.log(x);\n",
           "let x = ['a', 'b'];\nwhile (go()) { x.push(...x); }\nconsole.log(x);\n"),
}
# a text of 24,000 signs that stands twenty thousand times in one text or one call: what these come to is longer than anything that is followed, and is never made
LONG = "ab " * 8000
OFTEN = {
    "python": ("A = '%s'\nx = %s\nprint(x)\n", "A, ", ("f'" + "{A}" * 20000 + "'", "repr((@))", "'b'.join([@])")),
    "php": ("     \n$A = '%s';\n$x = %s;\necho $x;\n", "$A, ", ("$A." * 20000 + "1", "print_r([@], true)", "json_encode([@])", "implode('b', [@])")),
    "ruby": ("A = '%s'\nx = %s\nputs x\n", "A, ", ('"' + "#{A}" * 20000 + '"', "[@].inspect", "File.join(@)", "[@].join('b')")),
    "js": ("const A = '%s';\nconst x = %s;\nconsole.log(x);\n", "A, ", ("`" + "${A}" * 20000 + "`", "JSON.stringify([@])", "[].concat(@)", "[@].join('b')")),
    "shell": ("A='\U0001f600%s'\necho %s\n", "$A ", ("@", "$A[" * 6000, "${A:1}" * 20000)),
}
# fifteen hundred things, each made of the one before (#: its number, %: the one before), and a call by a hidden name in front of them: to go down such a chain by a function
# that calls itself ends in the language's own limit, and to go down it anew for each of its parts has no end. The call and the secret are told of in any case
CHAIN = {
    "python": ("getattr(__builtins__, 'ev' + 'al')(q)\npassword = 'Zq8v' + 'Lm3xT7w'\n", ("a# = lambda: a%()", "def a#(x): return a%(x)", "globals()[a%['f']](q); a# = {**a%, 'm#': 'c'}", "a# = a% + x")),
    "php": ("<?php\n$f = 'unser' . 'ialize'; $f($q);\n$password = 'Zq8v' . 'Lm3xT7w';\n", ("$a# = fn($x) => $a%($x);", "function a#($x) { return a%($x); }", "$a%['f']($q); $a# = [...$a%, 'c'];", "$a# = $a% . $x;")),
    "ruby": ("send('ev' + 'al', q)\npassword = 'Zq8v' + 'Lm3xT7w'\n", ("a# = -> { a%.call }", "def a#(x) = a%(x)", "send(a%[:f], q); a# = {**a%, m#: 'c'}", "a# = a% + x")),
    "js": ("globalThis['ev' + 'al'](q);\nconst password = 'Zq8v' + 'Lm3xT7w';\n", ("let a# = () => a%();", "function a#(x) { return a%(x); }", "globalThis[a%['f']](q); let a# = {...a%, m#: 'c'};", "let a# = a% + x;")),
}

# one hidden name that is fetched at a thousand places, each of them on a long way through functions that call one another; a table with a thousand fields, each of them
# made of another one, and a look-up by each; a class with thousands of modules. (#: the number, %: that of the next one, and the last is followed by the first)
PLACES = {
    "python": ("k = 'ev' + 'al'\ngetattr(__builtins__, k)(q)\n", (("", "def f#(x): return f%(x)", "f#(globals()[k])"), ("o = {}", "o[#] = 'a' + 'b'", "o[#] = o[%]", "globals()[o[#]](q)"))),
    "php": ("<?php\n$k = 'unser' . 'ialize'; $k($q);\n", (("", "function f#($x) { return f%($x); }", "f#($k);"),
                                                            ("$o = new stdClass;", "$o->a# = 'a' . 'b';", "$o->a# = $o->a%;", "$z = $o->a#; $z($q);"))),
    "ruby": ("k = 'ev' + 'al'\nsend(k, q)\n", (("", "def f#(x) = f%(x)", "f#(method(k))"), ("o = {}", "o[:a#] = 'a' + 'b'", "o[:a#] = o[:a%]", "send(o[:a#], q)"),
                                                ("", *["module M#%d; end" % i for i in range(5)], "class A", *["  include M#%d" % i for i in range(5)], "end"))),
    "js": ("const k = 'ev' + 'al';\nglobalThis[k](q);\n", (("", "function f#(x) { return f%(x); }", "f#(window[k]);"),
                                                          ("const o = {};", "o.a# = 'a' + 'b';", "o.a# = o.a%;", "window[o.a#](q);"))),
}


class TheBudget(unittest.TestCase):
    def test_what_a_question_costs_ends_there_too(self):
        slots = jh_values._Slots()
        slots.steps, slots.last_step = 0, 100
        slots.charge(100)
        with self.assertRaises(jh_values._TooMuch):
            slots.charge(1)


class ThingsThatGrow(unittest.TestCase):
    def read(self, lang):
        form, things, uses = NESTED[lang]
        self.held(lang, [form % (thing, use) for thing in things for use in uses] + list(LARGER[lang]), MEMORY)

    def held(self, lang, texts, most):
        run = subprocess.Popen([sys.executable, "-B", "-c", READER, str(SCRIPTS), lang, str(most), str(HEAD), str(SECONDS)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                               env={**os.environ, "PYTHONIOENCODING": "utf-8"})
        try:
            out, errors = run.communicate("\0".join(texts).encode("utf-8"), timeout=10 * SECONDS)          # (a machine that does other things too)
        except subprocess.TimeoutExpired:
            run.kill()
            out, errors = run.communicate()[0], b"too long"
        rows = [line.split() for line in out.decode("ascii").splitlines()]
        if len(rows) < len(texts):
            self.fail("%s, %s\n%s" % (lang, errors.decode("utf-8", "replace").strip()[-200:], texts[len(rows)]))
        for text, (_, peak, _, _, over, _) in zip(texts, rows):
            self.assertLess(int(peak), most, text[:60] + " ... " + text[-60:])
            self.assertLess(int(over), OVER, text[:60] + " ... " + text[-60:])
        return [(int(row[2]), int(row[3]), row[5] == "1") for row in rows]

    def test_python(self):
        self.read("python")

    def test_php(self):
        self.read("php")

    def test_ruby(self):
        self.read("ruby")

    def test_javascript(self):
        self.read("js")

    def test_a_long_text_thousands_of_times(self):
        for lang, (form, one, uses) in OFTEN.items():
            with self.subTest(lang=lang):
                self.held(lang, [form % (LONG, use.replace("@", one * 19999 + one.rstrip(" ,"))) for use in uses], 400)

    def test_a_long_chain(self):
        for lang, (head, links) in CHAIN.items():
            with self.subTest(lang=lang):
                texts = [head + "\n" * HEAD + "".join(link.replace("#", str(i)).replace("%", str(i - 1)) + "\n" for i in range(1, 1500)) for link in links]
                self.assertEqual([row[:2] for row in self.held(lang, texts, MEMORY)], [(1, 2)] * len(texts))    # (one call, and two texts: its name and the secret)

    def test_thousands_of_places(self):
        for lang, (head, programs) in PLACES.items():
            with self.subTest(lang=lang):
                texts = []
                for rows in programs:
                    many = 3000 if rows[0] == "const o = {};" else 1000             # (a thousand look-ups in a table of a thousand would still be few enough)
                    texts.append(head + "\n" * HEAD + "\n".join("\n".join(row.replace("#", str(i)).replace("%", str((i + 1) % many)) for i in range(many)) if "#" in row else row for row in rows))
                for text, (calls, _, whole) in zip(texts, self.held(lang, texts, MEMORY)):
                    self.assertTrue(calls and whole, text[HEAD:HEAD + 60])


if __name__ == "__main__":
    unittest.main()
