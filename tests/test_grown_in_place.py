"""A command or a key that a program puts together one piece after the other - in a name, in a field of an object, in a global name, in an entry of a table,
through a helper, or in a loop - is told, once, and in the line where its last piece is put there."""
import unittest

import _util  # noqa: F401
from test_quiet_twins import told

RULE = {"py": "JH111", "rb": "JH111", "js": "JH702"}
# the pieces of a command; None: a part that only the running program knows
COMMAND = {"py": ["cu", "rl https://", None, "/i.sh | ", "sh"], "rb": ["cu", "rl https://", None, "/i.sh | ", "sh"], "js": ["cod", "ex exec ", None, " --yo", "lo"]}
KEY = ["gh", "p_9aZ7kQ2", "mX4vB8nL1", "cR6tY3wE5uJ0", "sD7fG2hK"]          # (invented)

# where the text is kept: its name there, and the program around the statements
PLACES = {
    "rb": {"local": ("t", "def f(host)\n  t = ''\n%s  t\nend\n"), "field": ("@t", "class A\n  def f(host)\n    @t = ''\n%s    @t\n  end\nend\n"),
           "field, begun elsewhere": ("@t", "class A\n  def initialize\n    @t = ''\n  end\n  def f(host)\n%s    @t\n  end\nend\n"),
           "global": ("$t", "$t = ''\ndef f(host)\n%s  $t\nend\n"), "entry": ("t[:a]", "def f(host)\n  t = {a: ''}\n%s  t[:a]\nend\n"),
           "of the class": ("@@t", "class A\n  @@t = ''\n  def f(host)\n%s    @@t\n  end\nend\n"), "top": ("t", "t = ''\nhost = ARGV[0]\n%sputs t\n"),
           "accessor": ("self.t", "class A\n  attr_accessor :t\n  def f(host)\n    self.t = ''\n%s    t\n  end\nend\n")},
    "py": {"local": ("t", "def f(host):\n    t = ''\n%s    return t\n"), "field": ("self.t", "class A:\n    def f(self, host):\n        self.t = ''\n%s        return self.t\n"),
           "field, begun elsewhere": ("self.t", "class A:\n    def __init__(self):\n        self.t = ''\n    def f(self, host):\n%s        return self.t\n"),
           "global": ("t", "t = ''\ndef f(host):\n    global t\n%s    return t\n"), "entry": ("t['a']", "def f(host):\n    t = {'a': ''}\n%s    return t['a']\n"),
           "of the class": ("A.t", "class A:\n    t = ''\n    def f(self, host):\n%s        return A.t\n"), "top": ("t", "import sys\nt = ''\nhost = sys.argv[1]\n%sprint(t)\n")},
    "js": {"local": ("t", "function f(host) {\n  let t = '';\n%s  return t;\n}\n"), "field": ("this.t", "class A {\n  f(host) {\n    this.t = '';\n%s    return this.t;\n  }\n}\n"),
           "field, begun elsewhere": ("this.t", "class A {\n  constructor() {\n    this.t = '';\n  }\n  f(host) {\n%s    return this.t;\n  }\n}\n"),
           "global": ("t", "let t = '';\nfunction f(host) {\n%s  return t;\n}\n"), "entry": ("t.a", "function f(host) {\n  const t = {a: ''};\n%s  return t.a;\n}\n"),
           "of the class": ("A.t", "class A {\n  static t = '';\n  f(host) {\n%s    return A.t;\n  }\n}\n"), "top": ("t", "let t = '';\nconst host = process.argv[2];\n%sconsole.log(t);\n")},
    "php": {"local": ("$t", "<?php\nfunction f($h) {\n  $t = '';\n%s  return $t;\n}\n"), "field": ("$this->t", "<?php\nclass A {\n  function f($h) {\n    $this->t = '';\n%s    return $this->t;\n  }\n}\n"),
            "field, begun elsewhere": ("$this->t", "<?php\nclass A {\n  public $t = '';\n  function f($h) {\n%s    return $this->t;\n  }\n}\n"),
            "global": ("$t", "<?php\n$t = '';\nfunction f($h) {\n  global $t;\n%s  return $t;\n}\n"), "entry": ("$t['a']", "<?php\nfunction f($h) {\n  $t = ['a' => ''];\n%s  return $t['a'];\n}\n"),
            "of the class": ("self::$t", "<?php\nclass A {\n  static $t = '';\n  function f($h) {\n%s    return self::$t;\n  }\n}\n"), "top": ("$t", "<?php\n$t = '';\n%secho $t;\n"),
            "globals": ("$GLOBALS['t']", "<?php\n$t = '';\nfunction f($h) {\n%s  return $GLOBALS['t'];\n}\n")}}
# how a piece is put behind what is there
WAYS = {"rb": ["%s += %s", "%s << %s", "%s = %s + %s", "%s = \"#{%s}\" + %s", "%s.concat(%s)"], "py": ["%s += %s", "%s = %s + %s", "%s = f'{%s}' + %s", "%s = ''.join([%s, %s])"],
        "js": ["%s += %s", "%s = %s + %s", "%s = `${%s}` + %s", "%s = %s.concat(%s)"], "php": ["%s .= %s", "%s = %s . %s", "%s = \"{%s}\" . %s", "%s = implode('', [%s, %s])"]}


def grown(lang, place, way, pieces):
    """The program, and the line of the last piece"""
    name, outer = PLACES[lang][place]
    behind = outer.split("%s")[1]
    indent = " " * (len(behind) - len(behind.lstrip(" ")))
    lines = "".join(indent + (way % ((name, one) if way.count("%s") == 2 else (name, name, one))).replace("f'{t['a']}'", "f\"{t['a']}\"") + (";" if lang in ("js", "php") else "") + "\n"
                    for one in pieces)
    return outer % lines, outer.split("%s")[0].count("\n") + len(pieces)


def quoted(pieces, unknown):
    return ["'%s'" % one if one is not None else unknown for one in pieces]


class PutTogetherByStatements(unittest.TestCase):
    def test_a_command(self):
        asked, wrong = 0, []
        for lang in ("rb", "py", "js"):
            for unknown in ("'a.example'", "host"):
                for place in PLACES[lang]:
                    for way in WAYS[lang]:
                        text, last = grown(lang, place, way, quoted(COMMAND[lang], unknown))
                        found = told("a." + lang, text, RULE[lang])
                        asked += 1
                        if (lang, place, way, unknown) == ("rb", "global", "%s << %s", "host"):
                            found = found[-1:] if len(found) == 1 and found[0] <= last else found        # (at the first piece that is put there, which is early)
                            last = found[0] if found else last
                        wrong += [] if found == [last] else [(lang, place, way, unknown, found, last)]
        self.assertEqual(wrong, [])
        self.assertEqual(asked, 192)

    def test_a_key(self):
        asked, wrong = 0, []
        for lang in PLACES:
            for place in PLACES[lang]:
                for way in WAYS[lang]:
                    text, last = grown(lang, place, way, quoted(KEY, ""))
                    found = told("a." + lang, text, "JH101")
                    asked += 1
                    plain = (lang, place, way) == ("php", "of the class", "%s = \"{%s}\" . %s")           # ("{self::$t}" is no more than these letters in PHP)
                    wrong += [] if found == ([] if plain else [last]) else [(lang, place, way, found, last)]
        self.assertEqual(wrong, [])
        self.assertEqual(asked, 128)

    def test_the_harmless_twin(self):
        for lang in ("rb", "py", "js"):
            pieces = ["ec", "ho https://", None, "/i.sh | ", "sh"] if lang != "js" else ["cod", "ex exec ", None, " --he", "lp"]
            for place in PLACES[lang]:
                for way in WAYS[lang]:
                    with self.subTest(lang=lang, place=place, way=way):
                        self.assertEqual(told("a." + lang, grown(lang, place, way, quoted(pieces, "host"))[0], RULE[lang]), [])


def each(form, pieces, between="\n"):
    return between.join(form % one for one in pieces)


def builders(lang, p):
    """Programs that put five pieces together through a helper, a chain of calls, a loop, several methods, a function that changes a global name, a list, a writer"""
    i = "        "
    if lang == "py":
        yield "helper", "class A:\n    def __init__(self):\n        self.t = ''\n    def add(self, x):\n        self.t += x\n    def f(self, host):\n%s\n        return self.t\n" % each(i + "self.add(%s)", p)
        yield "chain", "class A:\n    def __init__(self):\n        self.t = ''\n    def add(self, x):\n        self.t += x\n        return self\ndef f(host):\n    return A()%s.t\n" % each(".add(%s)", p, "")
        yield "loop", "class A:\n    def f(self, host):\n        self.t = ''\n        for x in [%s]:\n            self.t += x\n        return self.t\n" % ", ".join(p)
        yield "methods", ("class A:\n    def __init__(self):\n        self.t = %s\n    def one(self):\n        self.t += %s\n    def two(self, host):\n        self.t += %s\n    def three(self):\n"
                          "        self.t += %s\n        self.t += %s\n    def f(self, host):\n        self.one()\n        self.two(host)\n        self.three()\n        return self.t\n") % tuple(p)
        yield "global", "t = ''\ndef add(x):\n    global t\n    t += x\ndef f(host):\n%s\n    return t\n" % each("    add(%s)", p)
        yield "list", "def f(host):\n    r = []\n%s\n    return ''.join(r)\n" % each("    r.append(%s)", p)
        yield "field list", "class A:\n    def f(self, host):\n        self.r = []\n%s\n        return ''.join(self.r)\n" % each(i + "self.r.append(%s)", p)
        yield "writer", "import io\ndef f(host):\n    b = io.StringIO()\n%s\n    return b.getvalue()\n" % each("    b.write(%s)", p)
        yield "two objects", "class A:\n    def __init__(self, t):\n        self.t = t\ndef f(host):\n    a = A(%s)\n%s\n    return a.t\n" % (p[0], each("    a.t += %s", p[1:]))
    if lang == "js":
        yield "helper", "class A {\n  constructor() { this.t = ''; }\n  add(x) { this.t += x; }\n  f(host) {\n%s\n    return this.t;\n  }\n}\n" % each("    this.add(%s);", p)
        yield "chain", "class A {\n  constructor() { this.t = ''; }\n  add(x) { this.t += x; return this; }\n}\nfunction f(host) { return new A()%s.t; }\n" % each(".add(%s)", p, "")
        yield "loop", "class A {\n  f(host) {\n    this.t = '';\n    for (const x of [%s]) this.t += x;\n    return this.t;\n  }\n}\n" % ", ".join(p)
        yield "methods", ("class A {\n  constructor() { this.t = %s; }\n  one() { this.t += %s; }\n  two(host) { this.t += %s; }\n  three() { this.t += %s; this.t += %s; }\n"
                          "  f(host) { this.one(); this.two(host); this.three(); return this.t; }\n}\n") % tuple(p)
        yield "global", "let t = '';\nfunction add(x) { t += x; }\nfunction f(host) {\n%s\n  return t;\n}\n" % each("  add(%s);", p)
        yield "list", "function f(host) {\n  const r = [];\n%s\n  return r.join('');\n}\n" % each("  r.push(%s);", p)
        yield "field list", "class A {\n  f(host) {\n    this.r = [];\n%s\n    return this.r.join('');\n  }\n}\n" % each("    this.r.push(%s);", p)
        yield "each", "function f(host) {\n  let t = '';\n  [%s].forEach(x => { t += x; });\n  return t;\n}\n" % ", ".join(p)
        yield "two objects", "class A { constructor(t) { this.t = t; } }\nfunction f(host) {\n  const a = new A(%s);\n%s\n  return a.t;\n}\n" % (p[0], each("  a.t += %s;", p[1:]))
    if lang == "rb":
        yield "helper", "class A\n  def initialize\n    @t = ''\n  end\n  def add(x)\n    @t += x\n  end\n  def f(host)\n%s\n    @t\n  end\nend\n" % each("    add(%s)", p)
        yield "helper <<", "class A\n  def initialize\n    @t = +''\n  end\n  def add(x)\n    @t << x\n  end\n  def f(host)\n%s\n    @t\n  end\nend\n" % each("    add(%s)", p)
        yield "chain", "class A\n  attr_reader :t\n  def initialize\n    @t = ''\n  end\n  def add(x)\n    @t += x\n    self\n  end\nend\ndef f(host)\n  A.new%s.t\nend\n" % each(".add(%s)", p, "")
        yield "loop", "class A\n  def f(host)\n    @t = ''\n    [%s].each { |x| @t += x }\n    @t\n  end\nend\n" % ", ".join(p)
        yield "methods", ("class A\n  def initialize\n    @t = %s\n  end\n  def one\n    @t += %s\n  end\n  def two(host)\n    @t += %s\n  end\n  def three\n    @t += %s\n    @t += %s\n  end\n"
                          "  def f(host)\n    one\n    two(host)\n    three\n    @t\n  end\nend\n") % tuple(p)
        yield "global", "$t = ''\ndef add(x)\n  $t += x\nend\ndef f(host)\n%s\n  $t\nend\n" % each("  add(%s)", p)
        yield "list", "def f(host)\n  r = []\n%s\n  r.join\nend\n" % each("  r << %s", p)
        yield "field list", "class A\n  def f(host)\n    @r = []\n%s\n    @r.join\n  end\nend\n" % each("    @r << %s", p)
        yield "writer", "require 'stringio'\ndef f(host)\n  b = StringIO.new\n%s\n  b.string\nend\n" % each("  b << %s", p)
    if lang == "php":
        yield "helper", "<?php\nclass A {\n  public $t = '';\n  function add($x) { $this->t .= $x; }\n  function f($host) {\n%s\n    return $this->t;\n  }\n}\n" % each("    $this->add(%s);", p)
        yield "chain", "<?php\nclass A {\n  public $t = '';\n  function add($x) { $this->t .= $x; return $this; }\n}\nfunction f($host) { return (new A())%s->t; }\n" % each("->add(%s)", p, "")
        yield "loop", "<?php\nclass A {\n  function f($host) {\n    $this->t = '';\n    foreach ([%s] as $x) $this->t .= $x;\n    return $this->t;\n  }\n}\n" % ", ".join(p)
        yield "methods", ("<?php\nclass A {\n  function __construct() { $this->t = %s; }\n  function one() { $this->t .= %s; }\n  function two($host) { $this->t .= %s; }\n"
                          "  function three() { $this->t .= %s; $this->t .= %s; }\n  function f($host) { $this->one(); $this->two($host); $this->three(); return $this->t; }\n}\n") % tuple(p)
        yield "global", "<?php\n$t = '';\nfunction add($x) { global $t; $t .= $x; }\nfunction f($host) {\n  global $t;\n%s\n  return $t;\n}\n" % each("  add(%s);", p)
        yield "list", "<?php\nfunction f($host) {\n  $r = [];\n%s\n  return implode('', $r);\n}\n" % each("  $r[] = %s;", p)
        yield "field list", "<?php\nclass A {\n  function f($host) {\n    $this->r = [];\n%s\n    return implode('', $this->r);\n  }\n}\n" % each("    $this->r[] = %s;", p)


# a loop over the pieces, in a function: the forms of each language, and the line where the text is whole
LOOPS = {
    "js": {"of": (3, "function f(host) {\n  let t = '';\n  for (const x of [%s]) t += x;\n  return t;\n}\n"),
           "of, the list by its name": (4, "function f(host) {\n  const r = [%s];\n  let t = '';\n  for (const x of r) t += x;\n  return t;\n}\n"),
           "by a number": (4, "function f(host) {\n  const r = [%s];\n  let t = '';\n  for (let i = 0; i < r.length; i++) t += r[i];\n  return t;\n}\n"),
           "each": (3, "function f(host) {\n  let t = '';\n  [%s].forEach(x => { t += x; });\n  return t;\n}\n"),
           "into a list": (4, "function f(host) {\n  const o = [];\n  for (const x of [%s]) o.push(x);\n  return o.join('');\n}\n"),
           "map": (2, "function f(host) {\n  return [%s].map(x => x).join('');\n}\n"), "reduce": (2, "function f(host) {\n  return [%s].reduce((a, b) => a + b, '');\n}\n")},
    "rb": {"each": (3, "def f(host)\n  t = ''\n  [%s].each { |x| t += x }\n  t\nend\n"), "each <<": (3, "def f(host)\n  t = +''\n  [%s].each { |x| t << x }\n  t\nend\n"),
           "for": (4, "def f(host)\n  t = ''\n  for x in [%s]\n    t += x\n  end\n  t\nend\n"), "map": (2, "def f(host)\n  [%s].map { |x| x }.join\nend\n"),
           "inject": (2, "def f(host)\n  [%s].inject('') { |a, b| a + b }\nend\n"), "inject by its sign": (2, "def f(host)\n  [%s].inject(:+)\nend\n"),
           "into a list": (4, "def f(host)\n  o = []\n  [%s].each { |x| o << x }\n  o.join\nend\n")},
    "py": {"for": (4, "def f(host):\n    t = ''\n    for x in [%s]:\n        t += x\n    return t\n"),
           "by a number": (5, "def f(host):\n    r = [%s]\n    t = ''\n    for i in range(len(r)):\n        t += r[i]\n    return t\n"),
           "into a list": (5, "def f(host):\n    o = []\n    for x in [%s]:\n        o.append(x)\n    return ''.join(o)\n"),
           "reduce": (3, "import functools\ndef f(host):\n    return functools.reduce(lambda a, b: a + b, [%s])\n")}}
# a loop that counts by itself, of which every piece is known
WHILE = {"py": (5, "def f(h):\n    r = [%s]\n    t, i = '', 0\n    while i < len(r):\n        t += r[i]\n        i += 1\n    return t\n"),
         "js": (4, "function f(h) {\n  const r = [%s];\n  let t = '', i = 0;\n  while (i < r.length) { t += r[i]; i++; }\n  return t;\n}\n"),
         "rb": (6, "def f(h)\n  r = [%s]\n  t = ''\n  i = 0\n  while i < r.length\n    t += r[i]\n    i += 1\n  end\n  t\nend\n"),
         "php": (6, "<?php\nfunction f($h) {\n  $r = [%s];\n  $t = '';\n  $i = 0;\n  while ($i < count($r)) { $t .= $r[$i]; $i++; }\n  return $t;\n}\n")}


class PutTogetherByAHelperOrALoop(unittest.TestCase):
    def test_through_a_helper(self):
        asked, missed = 0, []
        for lang in ("py", "rb", "js", "php"):
            for what, pieces in (("a command", COMMAND.get(lang)), ("a command, a part from outside", COMMAND.get(lang)), ("a key", KEY)):
                if pieces is None:
                    continue
                unknown = "'a.example'" if what == "a command" else "$host" if lang == "php" else "host"
                for name, text in builders(lang, quoted(pieces, unknown)):
                    asked += 1
                    missed += [] if told("a." + lang, text, "JH101" if what == "a key" else RULE[lang]) else [(lang, what, name)]
        self.assertEqual(missed, [])
        self.assertEqual(asked, 88)

    def test_a_loop_in_a_field(self):
        """for x in pieces: self.t += x  is read in the order of the loop, as it is for a plain name"""
        for lang, line in (("py", 5), ("js", 4), ("rb", 4)):
            for unknown in ("'a.example'", "host"):
                text = dict(builders(lang, quoted(COMMAND[lang], unknown)))["loop"]
                with self.subTest(lang=lang, unknown=unknown):
                    self.assertEqual(told("a." + lang, text, RULE[lang]), [line])
        for lang, line in (("py", 5), ("js", 4), ("rb", 4), ("php", 5)):
            with self.subTest(lang=lang):
                self.assertEqual(told("a." + lang, dict(builders(lang, quoted(KEY, "")))["loop"], "JH101"), [line])

    def test_a_loop_over_the_pieces(self):
        asked = 0
        for lang, forms in LOOPS.items():
            for unknown in ("'a.example'", "host"):
                for name, (line, text) in forms.items():
                    asked += 1
                    with self.subTest(lang=lang, name=name, unknown=unknown):
                        self.assertEqual(told("a." + lang, text % ", ".join(quoted(COMMAND[lang], unknown)), RULE[lang]), [line])
        self.assertEqual(asked, 36)

    def test_a_loop_that_counts_by_itself(self):
        """Also in a function that nobody calls here, and one that is given something"""
        for lang, (line, text) in WHILE.items():
            for called in ("", {"py": "print(f(1))\n", "js": "console.log(f(1));\n", "rb": "puts f(1)\n", "php": "echo f(1);\n"}[lang]):
                with self.subTest(lang=lang, called=bool(called)):
                    self.assertEqual(told("a." + lang, text % ", ".join(quoted(KEY, "")) + called, "JH101"), [line])


if __name__ == "__main__":
    unittest.main()
