"""A configuration file written another way is read as the same data.

The rules read a YAML or TOML file line by line, so before the second reading it is written anew in one plain style: an
entry to a line, no quotes where none are needed, references filled in. Each row holds a text, what is made of it, and
the line of the file each line comes from. The rows were compared with another reader when they were written:
the text and what is made of it hold the same data."""
import random
import time
import unittest

import _util  # noqa: F401  (puts scripts/ on the path)
import jh_plaintoml
import jh_plainyaml

try:
    import tomllib
except ImportError:                     # before Python 3.11
    tomllib = None

YAML = (
    ('a: 1\nb: 2\n', 'a: 1\nb: 2', (1, 2)),
    ('"a": 1\n\'b\' : 2\n', 'a: 1\nb: 2', (1, 2)),
    ('a:\n  b\n', 'a: b', (1,)),
    ('a:\n  - 1\n  - 2\nb:\n- x\n- y: 1\n  z: 2\n', 'a:\n  - 1\n  - 2\nb:\n  - x\n  - y: 1\n    z: 2', (1, 2, 3, 4, 5, 6, 7)),
    ('- - a\n  - b\n- - c\n', '- - a\n  - b\n- - c', (1, 2, 3)),
    ('a: &x 1\nb: *x\n', 'a: 1\nb: 1', (1, 2)),
    ('a: &x\n  c: 1\nb:\n  <<: *x\n  d: 2\n', 'a:\n  c: 1\nb:\n  c: 1\n  d: 2', (1, 2, 3, 2, 5)),
    ('a: !!str 1\nb: !foo {x: 1}\n', 'a: 1\nb:\n  x: 1', (1, 2, 2)),
    ('a: |\n  x\n   y\n\n  z\nb: >\n  one\n  two\n\n  three\n   four\n  five\n',
     'a: |\n  x\n   y\n\n  z\nb: |\n  one two\n  three\n   four\n  five', (1, 2, 3, 4, 5, 6, 7, 10, 11, 12)),
    ('a: |2\n   x\n  y\n', 'a: |2\n   x\n  y', (1, 2, 3)),
    ('a: |-\n  x\n\n\nb: |+\n  y\n\n', 'a: |\n  x\nb: |\n  y', (1, 2, 5, 6)),
    ('a: "x\\ty\\u0041"\n', 'a: "x\\x09yA"', (1,)),
    ('a: "one\n  two\n\n  three"\n', 'a: |\n  one two\n  three', (1, 1, 4)),
    ("a: 'it''s\n  so'\n", 'a: "it\'s so"', (1,)),
    ('a: x\n  y\n  z\nb: 1\n', 'a: x y z\nb: 1', (1, 4)),
    ('a: x # c\nb: "#"\nc: a#b\n', 'a: x\nb: "#"\nc: a#b', (1, 2, 3)),
    ('{a: 1, b: [x, y, {c: d}], "e":f}\n', 'a: 1\nb:\n  - x\n  - y\n  - c: d\ne: f', (1, 1, 1, 1, 1, 1)),
    ('a: [x,\n  y, # note\n  z\n]\n', 'a:\n  - x\n  - y\n  - z', (1, 1, 2, 3)),
    ('a: {b: c, d}\n', 'a:\n  b: c\n  d:', (1, 1, 1)),
    ('a: [b: c, d]\n', 'a:\n  - b: c\n  - d', (1, 1, 1)),
    ('? a\n: b\n? c\n', 'a: b\nc:', (1, 3)),
    ('a:\n  ? k\n  : v\n', 'a:\n  k: v', (1, 2)),
    ('---\na: 1\n---\nb: 2\n...\n', '---\na: 1\n---\nb: 2', (1, 2, 3, 4)),
    ('%YAML 1.2\n---\na: 1\n', '---\na: 1', (2, 3)),
    ('# only\n', '', ()),
    ('', '', ()),
    ('a: http://x.example/y:z\n', 'a: http://x.example/y:z', (1,)),
    ('a: x:y\n', 'a: x:y', (1,)),
    ('a::b: c\n', 'a::b: c', (1,)),
    ('- a: 1\n  b: 2\n-\n  c: 3\n- \n- d\n', '- a: 1\n  b: 2\n- c: 3\n-\n- d', (1, 2, 4, 5, 6)),
    ('a:\n  - &i x\n  - *i\n', 'a:\n  - x\n  - x', (1, 2, 2)),
    ('&k a: 1\nb: *k\n', 'a: 1\nb: a', (1, 2)),
    ('key with spaces: v\n', 'key with spaces: v', (1,)),
    ('a:\n    b:\n        c: d\n    e: f\n', 'a:\n  b:\n    c: d\n  e: f', (1, 2, 3, 4)),
    ('- "x": 1\n  \'y\': 2\n', '- x: 1\n  y: 2', (1, 2)),
    ('on: [push, pull_request_target]\n', 'on:\n  - push\n  - pull_request_target', (1, 1, 1)),
    ('a: ""\nb: \'\'\nc:\nd: ~\n', 'a: ""\nb: ""\nc:\nd: ~', (1, 2, 3, 4)),
    ('a: "\\\n  x"\n', 'a: x', (1,)),
    ('a: "x \\\n  y"\n', 'a: "x y"', (1,)),
    ('a: |\n\n\n  x\n', 'a: |\n\n\n  x', (1, 2, 3, 4)),
    ('a: >-\n  curl x\n  | sh\n', 'a: |\n  curl x | sh', (1, 2)),
    ('a: &x !!map\n  b: 1\n', 'a:\n  b: 1', (1, 2)),
    ('a: !!map &x\n  b: 1\nc: *x\n', 'a:\n  b: 1\nc:\n  b: 1', (1, 2, 3, 2)),
    ('a:\n  &x b: 1\n', 'a:\n  b: 1', (1, 2)),
    ('a: &x [1,2]\nb: *x\n', 'a:\n  - 1\n  - 2\nb:\n  - 1\n  - 2', (1, 1, 1, 2, 1, 1)),
    ('x: "a: b"\n', 'x: "a: b"', (1,)),
    ("x: 'a # b'\n", 'x: "a # b"', (1,)),
    ('x: a\\b\n', 'x: a\\b', (1,)),
    ('x: "a\\\\b"\n', 'x: a\\b', (1,)),
    ('x: [a b, c d]\n', 'x:\n  - a b\n  - c d', (1, 1, 1)),
    ('x: {a: "}", b: \']\'}\n', 'x:\n  a: "}"\n  b: "]"', (1, 1, 1)),
    ('x:\n- a\n-  b\n-   c: 1\n    d: 2\n', 'x:\n  - a\n  - b\n  - c: 1\n    d: 2', (1, 2, 3, 4, 5)),
    ('x: a\n\n\n  b\n', 'x: |\n  a\n\n  b', (1, 1, 1, 4)),
    ('x: |\n  a\n # c\ny: 1\n', 'x: |\n  a\ny: 1', (1, 2, 4)),
    ('x: |\n  a\n# c\ny: 1\n', 'x: |\n  a\ny: 1', (1, 2, 4)),
    ('a: 1\n# c\n  # d\nb: 2\n', 'a: 1\nb: 2', (1, 4)),
    ('a:\n  # c\n  b: 1\n', 'a:\n  b: 1', (1, 3)),
    ('a: # c\n  b: 1\n', 'a:\n  b: 1', (1, 2)),
    ('a: "b" # c\n', 'a: b', (1,)),
    ('- # c\n  a: 1\n', '- a: 1', (2,)),
    ('- - - x\n    - y\n', '- - - x\n    - y', (1, 2)),
    ('a: [[1,[2]],3]\n', 'a:\n  - - 1\n    - - 2\n  - 3', (1, 1, 1, 1)),
    ('a: {? b : c}\n', 'a:\n  b: c', (1, 1)),
    ('a: {? b, c: d}\n', 'a:\n  b:\n  c: d', (1, 1, 1)),
    ('"a:b": 1\n', 'a:b: 1', (1,)),
    ('a: "\\x41\\U00000042"\n', 'a: AB', (1,)),
    ('a: >\n  x\n  \ty\n  z\n', 'a: |\n  x\n  \ty\n  z', (1, 2, 3, 4)),
    ('a: >\n\n  x\n\n\n  y\n', 'a: |\n\n  x\n\n  y', (1, 3, 3, 6, 6)),
    ('a: >\n  x\n\n   y\n\n  z\n', 'a: |\n  x\n\n   y\n\n  z', (1, 2, 4, 4, 6, 6)),
    ('a:\n- b\n- c\nd: e\n', 'a:\n  - b\n  - c\nd: e', (1, 2, 3, 4)),
    ('a: {}\nb: []\nc: { }\n', 'a: {}\nb: []\nc: {}', (1, 2, 3)),
    ('a: [ ]\n', 'a: []', (1,)),
    ('{}\n', '{}', (1,)),
    ('[]\n', '[]', (1,)),
    ('x\n', 'x', (1,)),
    ('"x"\n', 'x', (1,)),
    ('- x\n', '- x', (1,)),
    ('|\n x\n y\n', '|\n  x\n  y', (1, 2, 3)),
    ("a: '\n  x'\n", 'a: " x"', (1,)),
    ('a: "\n\n  x"\n', 'a: |\n\n  x', (1, 1, 3)),
    ('a: "x\n\n\n  y "\n', 'a: |\n  x\n\n  y ', (1, 1, 1, 4)),
    ('a: "x  \n  y"\n', 'a: "x y"', (1,)),
    ('a: x, y\n', 'a: x, y', (1,)),
    ('a: [x, y,]\n', 'a:\n  - x\n  - y', (1, 1, 1)),
    ('a: -1\nb: ?x\nc: :y\n', 'a: -1\nb: ?x\nc: :y', (1, 2, 3)),
    ('a: [a:b, "c":d]\n', 'a:\n  - a:b\n  - c: d', (1, 1, 1)),
    ('a: {a:b}\n', 'a:\n  a:b:', (1, 1)),
    ('a: {"a":b}\n', 'a:\n  a: b', (1, 1)),
    ('!x\n', '', ()),
    ('!x a: 1\n', 'a: 1', (1,)),
    ('a: !x\nb: 1\n', 'a:\nb: 1', (1, 2)),
    ('a: &x\nb: *x\n', 'a:\nb:', (1, 2)),
    ('a: 1 \n b\n', 'a: 1 b', (1,)),
    ('--- a\n', '---\na', (1, 1)),
    ('--- |\n x\n', '---\n|\n  x', (1, 1, 2)),
    ('--- {a: 1}\n', '---\na: 1', (1, 1)),
    ('--- # c\na: 1\n', '---\na: 1', (1, 2)),
    ('a: 1\n---\n---\nb: 1\n', 'a: 1\n---\n---\nb: 1', (1, 2, 3, 4)),
    ('a: "\\u00e9"\n', 'a: é', (1,)),
    ('é: ü\n', 'é: ü', (1,)),
    ('a: 1\r\n', 'a: 1', (1,)),
    ('? |\n  k\n: v\n', 'k: v', (1,)),
    ('? "a\n  b"\n: v\n', 'a b: v', (1,)),
    ('a: [x\n y]\n', 'a:\n  - x y', (1, 1)),
    ('a: [x\n\n y]\n', 'a:\n  - |\n    x\n    y', (1, 1, 1, 3)),
    ('a: {b:\n c}\n', 'a:\n  b: c', (1, 1)),
    ('a: >2\n    x\n   y\n', 'a: |2\n    x\n   y', (1, 2, 3)),
    ('a: |1\n  x\n', 'a: |2\n   x', (1, 2)),
    ('- |\n x\n- >\n y\n', '- |\n  x\n- |\n  y', (1, 2, 3, 4)),
    ('- - |\n   x\n', '- - |\n    x', (1, 2)),
    ('a: |\n  x\n  \n  \nb: 1\n', 'a: |\n  x\nb: 1', (1, 2, 5)),
    ('a: |\n  x\n \nb: 1\n', 'a: |\n  x\nb: 1', (1, 2, 4)),
    ('a:   \n\n\n   b\n', 'a: b', (1,)),
)

# no YAML: each line is kept
NOT_YAML = (
    '*x: 1\n', 'a: -\n', 'a: - b\n', 'a: b: c\n', 'a:\n b: 1\n  c: 2\n', 'a: "x" y\n', 'a: [1, 2\n', 'a: |\n\tx\n', 'a: @x\n', 'a: `x`\n',
    'a: %x\n', '%a: x\n', 'a: [,]\n', 'a: {a: 1,, b: 2}\n', '- a\nb: 1\n', 'a: 1\n- b\n', 'x: "\\q"\n', '"a\n b": v\n',
    'a:\n  b: 1\n c: 2\n', 'a: b\n #d\n e\n',
)

TOML = (
    ('a = 1\n', 'a = 1', (1,)),
    ('"a" = "x"\n\'b\' = \'y\'\n', 'a = "x"\nb = "y"', (1, 2)),
    ('a.b.c = 1\na.b.d = "x"\n', '[a.b]\nc = 1\nd = "x"', (1, 1, 2)),
    ('[a]\nb = 1\n[a.c]\nd = 2\n[ a . "e f" ]\ng = 3\n', '[a]\nb = 1\n[a.c]\nd = 2\n[a."e f"]\ng = 3', (1, 2, 3, 4, 5, 6)),
    ('a = { b = 1, c = { d = "x" }, e.f = 2 }\n', '[a]\nb = 1\n[a.c]\nd = "x"\n[a.e]\nf = 2', (1, 1, 1, 1, 1, 1)),
    ('a = """x"""\n', 'a = "x"', (1,)),
    ('a = """\nx\ny"""\n', "a = '''\nx\ny'''", (1, 1, 1)),
    ("a = '''x\\y'''\n", "a = 'x\\y'", (1,)),
    ('a = "\\u0061\\n\\t\\"q\\""\n', 'a = \'\'\'\na\n\t"q"\'\'\'', (1, 1, 1)),
    ('a = [1, 2, # note\n 3,\n]\n', 'a = [1, 2, 3]', (1,)),
    ('a = [ { b = 1 }, { b = 2 } ]\n', 'a = [{ b = 1 }, { b = 2 }]', (1,)),
    ('[[p]]\nn = 1\n[p.q]\nr = 1\n[[p]]\nn = 2\n[p.q]\nr = 2\n', '[[p]]\nn = 1\n[p.q]\nr = 1\n[[p]]\nn = 2\n[p.q]\nr = 2', (1, 2, 3, 4, 5, 6, 7, 8)),
    ('a = 1979-05-27 07:32:00Z\nb = 07:32:00\nc = 1e6\nd = 0xff\ne = inf\nf = 1_000\n',
     'a = 1979-05-27 07:32:00Z\nb = 07:32:00\nc = 1e6\nd = 0xff\ne = inf\nf = 1_000', (1, 2, 3, 4, 5, 6)),
    ('a = """\\\n   x \\\n   y"""\n', 'a = "x y"', (1,)),
    ('a = """a"""""\n', 'a = \'a""\'', (1,)),
    ('a = {}\nb = []\n', 'a = {}\nb = []', (1, 2)),
    ('a = ""\nb = \'\'\n', 'a = ""\nb = ""', (1, 2)),
    ('# only\n', '', ()),
    ('', '', ()),
    ('[a]\n[b]\n', '[a]\n[b]', (1, 2)),
    ('a = "x" # note\n', 'a = "x"', (1,)),
    ('"" = 1\n', '"" = 1', (1,)),
    ('a = "it\'s \\"x\\""\n', 'a = "it\'s \\"x\\""', (1,)),
    ('a = [["x"], [1, [2]]]\n', 'a = [["x"], [1, [2]]]', (1,)),
    ('a."b.c".d = 1\n', '[a."b.c"]\nd = 1', (1, 1)),
    ('[a."b.c"]\nx = 1\n', '[a."b.c"]\nx = 1', (1, 2)),
    ('3.4 = 2\n', '[3]\n4 = 2', (1, 1)),
    ('a = true\nb = false\n', 'a = true\nb = false', (1, 2)),
    ('a = "C:\\\\x"\n', "a = 'C:\\x'", (1,)),
    ('x = {{ y }}\na = 1\n', 'x = {{ y }}\na = 1', (1, 2)),
    ('a = 1 b = 2\nc = 3\n', 'a = 1 b = 2\nc = 3', (1, 2)),
    ('a = "\\x41"\n', 'a = "A"', (1,)),
    ('a.b = 1\n[a.c]\nd = 1\n', '[a]\nb = 1\n[a.c]\nd = 1', (1, 1, 2, 3)),
)


def made(read, text):
    """What is made of a text, and the line of the file each line of it begins on."""
    lines = read(text)
    for _line, begin, end in lines:
        assert 0 <= begin <= end <= len(text), (text, lines)
    return "\n".join(line for line, _begin, _end in lines), tuple(text.count("\n", 0, begin) + 1 for _line, begin, _end in lines)


class TheSameData(unittest.TestCase):
    def test_yaml(self):
        for text, plain, places in YAML:
            with self.subTest(text=text):
                self.assertEqual(made(jh_plainyaml.plain_yaml, text), (plain, places))

    def test_yaml_with_windows_line_ends(self):
        for text, plain, places in YAML:
            if "\r" not in text:
                with self.subTest(text=text):
                    self.assertEqual(made(jh_plainyaml.plain_yaml, text.replace("\n", "\r\n")), (plain, places))

    def test_what_is_no_yaml_is_kept(self):
        for text in NOT_YAML:
            with self.subTest(text=text):
                self.assertEqual(made(jh_plainyaml.plain_yaml, text)[0], text)

    def test_a_template_is_put_right_line_by_line(self):
        text = "a: {{ .b }}\n{{- if .c }}\n\"d\" : 'e' # f\n- !x \"g\"\n{{ end }}\n"
        self.assertEqual(made(jh_plainyaml.plain_yaml, text)[0], "a: {{ .b }}\n{{- if .c }}\nd: e\n- g\n{{ end }}\n")

    def test_toml(self):
        for text, plain, places in TOML:
            with self.subTest(text=text):
                self.assertEqual(made(jh_plaintoml.plain_toml, text), (plain, places))

    @unittest.skipUnless(tomllib, "needs Python 3.11")
    def test_random_toml_against_the_standard_library(self):
        rnd = random.Random(4)
        values = ("1", "true", '"x"', "'y z'", '"""\nb\nc"""', "''' d'''", '"\\u0065\\t"', "[1, [2], # n\n 3]", "{ e = 1, f.g = { h = 'i' } }", "[]", "{}",
                  "1979-05-27", '[{ j = 1 }, { j = "k" }]')
        keys = ("a", '"b c"', "'d.e'", "f", "g . h", '"\\u0069"', "j-k")
        same = 0
        for _ in range(3000):
            lines = []
            for _ in range(rnd.randint(1, 6)):
                if rnd.random() < .3:
                    lines.append(rnd.choice(("[%s]", "[ %s ] # n", "[[%s]]")) % ".".join(rnd.choice(keys) for _ in range(rnd.randint(1, 2))))
                else:
                    lines.append("%s = %s" % (rnd.choice(keys), rnd.choice(values)))
            text = "\n".join(lines) + "\n"
            try:
                data = tomllib.loads(text)
            except tomllib.TOMLDecodeError:
                continue
            same += 1
            self.assertEqual(tomllib.loads(made(jh_plaintoml.plain_toml, text)[0] + "\n"), data, text)
        self.assertGreater(same, 1000)


class HostileFiles(unittest.TestCase):
    """No file may take the readers long, or stop them."""

    def quick(self, read, text, limit=5.0):
        start = time.perf_counter()
        lines = read(text)
        self.assertLess(time.perf_counter() - start, limit, text[:60])
        return lines

    def test_deep_and_wide_files(self):
        for piece, more in (("[", ""), ("{a: ", ""), ("- ", "x"), ("a: [", ""), ("? ", "x"), ("&a [", ""), ("- - ", ""), ("'", ""), ('"\\', ""), ("a: |\n", ""),
                            ("a: b\n", ""), ("- a: b\n", ""), ("#", ""), (" ", "x"), ("\t", "x"), ("a: 'b", ""), ("!a ", "x"), ("*a ", ""), (": ", "")):
            with self.subTest(piece=piece):
                self.quick(jh_plainyaml.plain_yaml, piece * (60000 // len(piece)) + more)
        for piece in ("[", "a = [", "a.", "a = {b = ", "a = 1\n", "[a]\n", '"', "a = '''", 'a = """\n', "#", " ", "[[a]]\n", "a = [[", "x\n"):
            with self.subTest(piece=piece):
                self.quick(jh_plaintoml.plain_toml, piece * (60000 // len(piece)))

    def test_references_to_references(self):
        """Nine names, each ten times the one before it: written out they would be a thousand million entries."""
        text = "a0: &a0 [x, x]\n" + "".join("a%d: &a%d [%s]\n" % (i, i, ", ".join(["*a%d" % (i - 1)] * 10)) for i in range(1, 10))
        self.assertLess(len(self.quick(jh_plainyaml.plain_yaml, text, 20.0)), 500000)

    def test_a_reference_to_what_holds_it(self):
        self.quick(jh_plainyaml.plain_yaml, "a: &a\n  b: *a\n")
        self.quick(jh_plainyaml.plain_yaml, "a: &a\n  <<: *a\n  b: 1\n")


if __name__ == "__main__":
    unittest.main()
