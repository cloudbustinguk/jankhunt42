"""No call is hidden by how a file is written.

The code view reads line by line, and shows nothing of what stands between two quotes. A call can stand in the braces of
a string that takes in code, or behind the end of a string, a comment or a letter that such a reading gets wrong.
jh_allcode reads each string to its own end. SEEN holds ways to write a call where a line-by-line reading shows none,
BLANK the harmless twins: text that only looks like one. The reader is compared with Python's own tokenizer on Python's
own library, and with this project's lexer on random JavaScript; and no text may take it long."""
import glob
import io
import os
import random
import sys
import sysconfig
import time
import tokenize
import unittest
from unittest import mock

import _util  # noqa: F401  (puts scripts/ on the path)
import jh_allcode
import jh_core
import jh_jsparse
import jh_rules

# language -> texts in which danger(x) is code
SEEN = {
    'python': ("a = 'x\\\n'; danger(x)\n", "a = 'x\\\r\n'; danger(x)\r\n", "a = 'x\\\n # '; danger(x)\n", '# x\rdanger(x)\n',
        "a = f'\\{danger(x)}'\n", "a = rf'\\{danger(x)}'\n", "a = f'{y:{danger(x)}}'\n", "a = f'''{\n danger(x)}'''\n", "a = f'{danger(x)}'\n",
        "a = f'{danger(x).text}'\n", "a = F'{danger(x)}'\n", "a = Rf'{danger(x)}'\n", "a = f'{danger(x)!r:>{w}}'\n",
        "a = rf'''{\n danger(x)}'''\n", "a = f'{ {1: danger(x)}[1] }'\n", 'a = f"{f\'{danger(x)}\'}"\n',),
    'js': ("a = b\n / 2 + 'x/y'; danger(x)\n", "a = b.of / 2 + 'x/y'; danger(x)\n", "a = [\n /'/, danger(x)]\n", "return /'/.test(b) || danger(x)\n",
        "if (a) { } else function g() { } /'/.test(b); danger(x)\n",
        "a = 'x\\\n'; danger(x)\n", '// x\u2028danger(x)\n', '// x\rdanger(x)\n', "if (a) /'/.test(b); danger(x)\n",
        "if (a) b(); else /'/.test(b); danger(x)\n", 'if (a) /[/*]/.test(b);\ndanger(x)\n', "{}/'/.test(b); danger(x)\n",
        "a = `${b ? `${danger(x)}` : ''}`\n", 'a = `x ${b}` + `\n`; danger(x)\n', 'const a = <p>{`${danger(x)}`}</p>\n',
        'a = (b) / 2 + "x/y"; danger(x)\n', "a = b / 2 + 'x/y'; danger(x)\n", 'a = {} / 2 + "x/y"; danger(x)\n',
        "if (a) { } /'/.test(b); danger(x)\n", "return !/'/.test(b) || danger(x)\n", 'while (a) /"/.test(b); danger(x)\n',
        'a = `${ f(b) / (c) } ${danger(x)}`\n', "const a = () => <p>Don't {danger(x)}</p>;\n", 'const a = () => <a>http://b.c {danger(x)}</a>;\n',
        'const a = () => <p>the ` {danger(x)}</p>;\n', 'const a = () => <p title="it\'s">{danger(x)}</p>;\n', 'a = `${`${danger(x)}`}`\n',
        'if (a) /[/*]/.test(b); danger(x)\n', "a = b / c; d = '/'; danger(x)\n",),
    'ts': ('const a = `${danger(x)}`\n', "a = b! / 2 + 'x/y'; danger(x)\n", 'const a = () => <p>5" {danger(x)}</p>;\n',
        'const a = () => <p>/* {danger(x)} */</p>;\n', "a = <T,>(b: T) => b; c = 'it\\'s'; danger(x)\n",),
    'vue': ("<template><p>Don't {{ danger(x) }}</p></template>\n",
        '<template><p>a ` b</p></template>\n<script>\nlet a = 1; danger(x)\n</script>\n', '<template><p @click="danger(x)">b</p></template>\n',
        "<template><p :title='danger(x)'>b</p></template>\n", "<template><p>it's</p><script>let a = 1; danger(x)</script></template>\n",),
    'svelte': ("<p>Don't {danger(x)}</p>\n", "{#if a}<p>it's</p>{/if} <p>{danger(x)}</p>\n", "<p>it's</p><script>let a = 1; danger(x)</script>\n",),
    'php': ('<?php\n$a = "x\n"; danger(x);\n', "<?php\n$a = 'x\n'; danger(x);\n", '<?php\n$y = "{${danger(x)}}";\n',
        "<p>Don't</p>\n<?php $a = 'x\n'; danger(x);\n", '<?php #[Pure] function f($x) { danger(x); }\n',
        "<?php $a = <<<E\n it's {${danger(x)}}\nE;\n", "<?php $a = <<<'E'\n it's\nE; danger(x);\n", "<p>Don't</p><?php danger(x); ?>\n",),
    'ruby': ('a = "x\n"; danger(x)\n', 'y = "#{danger(x)}"\n', 'a = <<~EOT\n  #{danger(x)}\nEOT\n', "a = %q(x\n'); danger(x)\n",
        'a = (b) / 2 + "x/y"; danger(x)\n', "a = ?'; danger(x)\n", 'f(?", danger(x))\n', "a = %q(it's) ; danger(x)\n",
        "a = %w[it's a]; danger(x)\n", "a = <<~'E'\n  it's\nE\ndanger(x)\n", 'a = "#{danger(x)}"\n', "a = /'/; danger(x)\n",),
    'shell': ('a="x\n"; danger(x)\n', 'a="$(danger(x))"\n', 'a="`danger(x)`"\n', 'a="it\'s $(danger(x))"\n', 'a="it\'s `danger(x)`"\n',
        "cat <<E\nit's $(danger(x))\nE\n", "a='it\n'; danger(x)\n", "echo it\\'s; danger(x)\n",),
    'java': ('class A { void f(String x) throws Exception { String a = """\n  x\n  """; danger(x); } }\n',
        'class A { void f() { // \\u000a danger(x);\n } }\n', 'class A { String a = """\n  it\'s\n  """; void f() { danger(x); } }\n',
        'class A { char a = \'"\'; void f() { danger(x); } char b = \'"\'; }\n',
        "class A { String a = \\u0022it's\\u0022; void f() { danger(x); } }\n",),
    'kotlin': ('fun f(x: String) { val a = """x\n"""; danger(x) }\n', 'fun f(x: String) { val a = """x\n""""; danger(x) }\n',
        "/* /* */ ' */ val a = danger(x)\n", 'val a = "${danger(x)}"\n', 'val a = """\n it\'s\n"""; danger(x)\n',),
    'groovy': ("def f(x) { def a = '''x\n'''; danger(x) }\n", "def a = /it's/; danger(x)\n",),
    'scala': ('object A { def f(x: String) = { val a = """x\n"""; danger(x) } }\n',),
    'csharp': ('class A { void F(string x) { var y = $"{danger(x)}"; } }\n', 'class A { void F(string x) { var y = $$"""{{danger(x)}}"""; } }\n',
        'class A { string a = @"it\'s "" "; void f() { danger(x); } }\n', 'class A { string a = $"{danger(x)}"; }\n',),
    'go': ('package a\nfunc f() *tls.Config {\n\ta := `x\n`; return danger(x)\n}\n', "package a\nvar b = `it's\n`; var c = danger(x)\n",),
    'rust': ("fn f<'a>(x: &'a str) { let y: &'a str = x; let c = danger(x); }\n",),
    'cpp': ("void f(std::string x) { int n = 1'000; danger(x); }\n", 'void f(std::string x) { auto a = R"q(\n")q"; danger(x); }\n',
        'auto a = R"q(it\'s)q"; void f() { danger(x); }\n', "int a = 1'000; void f() { danger(x); } int b = 1'000;\n",),
    'c': ('void f(char *x) { char *a = "x\\\n"; danger(x); }\n',),
    'dart': ("var a = '${danger(x)}';\n",),
    'swift': ('let a = "\\(danger(x))"\n',),
    'powershell': ('$a = "it\'s $(danger(x))"\n', "$a = @'\nit's\n'@; danger(x)\n", '$a = @"\nit\'s $(danger(x))\n"@\n',
        "$a = 'it''s'; danger(x)\n", "<# it's #> danger(x)\n", "$a = 'a\n'; danger(x)\n",),
    'lua': ("a = [[it's]]; danger(x)\n", "--[[ it's\n]] danger(x)\n", "a = [==[\n]] it's\n]==]; danger(x)\n",),
}

# language -> texts in which it is none
BLANK = {
    'python': ("a = '''\ndanger(x)\n'''\n", "a = f'''\ndanger(x) {y}\n'''\n", "a = 'x\\\n danger(x)'\n", "a = f'{{danger(x)}}'\n",
        "a = '{danger(x)}'\n", "a = f'{y:%H danger(x)}'\n", '# danger(x)\n', "a = f'{y}' # danger(x)\n", 'a = f\'{"danger(x)"}\'\n',
        "a = f'{b:danger(x)}'\n", '# {danger(x)}\n',),
    'js': ('a = `\ndanger(x)\n`\n', "a = 'x\\\n danger(x)'\n", 'a = `${b} danger(x) \\${danger(x)}`\n', "a = b / c; d = 'danger(x)' / 2\n",
        "a = (b) / c['danger(x)'] / d\n", "/* `\n*/ a = 'danger(x)'\n", "const a = () => <p>{'danger(x)'}</p>;\n",
        'const a = <p title="danger(x)"/>;\n', 'a = `danger(x)`\n', "a = '${danger(x)}'\n",),
    'vue': ('<template><p title="danger(x)">b</p></template>\n', "<template><p>{{ 'danger(x)' }}</p></template>\n",
        "<script>\nconst a = 'danger(x)'\n</script>\n",),
    'svelte': ("<p>{'danger(x)'}</p>\n",),
    'php': ("<p>Don't danger(x)</p>\n<?php $a = 'x\n danger(x)'; ?>\n<p>won't</p>\n", '<?php\n$a = "{$b[\'c\']} danger(x)";\n',
        "<?php\n$a = <<<'E'\ndon't {${danger(x)}}\nE;\n$b = 'danger(x)';\n", "<?php $a = '${danger(x)}';\n",),
    'ruby': ("a = <<~EOT\n  don't #{b}\nEOT\nb = 'danger(x)'\n", 'a = "\ndanger(x)\n" if false\n', "a = b =~ /'/\nc = 'danger(x)'\n",
        "a = b ?'danger(x)':'c'\n", 'a = %q(danger(x))\n', "a = '\\#{danger(x)}'\n",),
    'shell': ("cat <<EOF\ndon't\nEOF\na='danger(x)'\n", 'echo "\ndanger(x)\n"\n', "a=${b#*\\'}\nc='danger(x)'\n", "a='$(danger(x))'\n",),
    'java': ('class A { String a = """\n  danger(x)\n  """; }\n', 'class A { // danger(x);\n}\n',),
    'kotlin': ('val a = """\ndanger(x)\n"""\n', '/* danger(x) */\n',),
    'csharp': ('class A { string a = @"\ndanger(x)\n"; }\n',),
    'go': ('package a\nvar a = `\ndanger(x)\n`\n', 'package a\n// danger(x)\n',),
    'rust': ('const A: &str = r#"\ndanger(x)\n"#;\n',),
    'cpp': ('auto a = R"q(\ndanger(x);\n)q";\n',),
    'dart': ("var a = r'${danger(x)'\n",),
    'powershell': ("$a = 'x $(danger(x))'\n",),
    'lua': ('-- danger(x)\n',),
}

# a call in a place a line-by-line reading shows blank -> the rule that has to see it
EACH_RULE = (
    ("a.py", "a = f'{eval(x)}'\n", "JH102"), ("a.js", "a = `${eval(x)}`\n", "JH102"), ("a.vue", "<p>Don't {{ eval(x) }}</p>\n", "JH102"),
    ("a.rb", "a = \"#{`ls #{x}`} #{IO.popen(\"ls #{x}\").read}\"\n", "JH103"), ("a.kt", "val a = \"${Runtime.getRuntime().exec(x + y)}\"\n", "JH103"),
    ("a.cs", "class A { string a = $\"{Process.Start(\"cmd\", \"/c \" + x)}\"; }\n", "JH103"),
    ("a.py", "import requests\na = f'{requests.get(x, verify=False).text}'\n", "JH105"),
    ("a.rs", "fn f<'a>(x: &'a str) { let c = reqwest::Client::builder().danger_accept_invalid_certs(true).build(); }\n", "JH105"),
    ("a.py", "import pickle\na = f'{pickle.loads(x)}'\n", "JH106"), ("a.sh", "a=\"$(chmod 777 /srv/a)\"\n", "JH110"),
    ("a.py", "import tarfile\na = f'{tarfile.open(x).extractall(y)}'\n", "JH119"),
    ("a.py", "import shutil\na = f'{shutil.unpack_archive(x, y)}'\n", "JH120"),
    ("a.py", "import tempfile\na = f'{tempfile.mktemp()}'\n", "JH121"),
    ("a.py", "from langchain_community.vectorstores import FAISS\n"
             "a = f'{FAISS.load_local(x, y, allow_dangerous_deserialization=True)}'\n", "JH160"),
)


def findings(name, text):
    return {f.rule: f for f in jh_rules.scan_sources([jh_core.source_from_text(name, name, text)]).findings}


def visible(text, lang):
    code, kept = jh_allcode.all_code(text, lang)
    return "danger(" in code


class NoCallIsHidden(unittest.TestCase):

    def test_a_call_is_seen_wherever_it_is_written(self):
        for lang, texts in SEEN.items():
            for text in texts:
                with self.subTest(lang=lang, text=text):
                    self.assertTrue(visible(text, lang))

    def test_text_that_looks_like_a_call_stays_text(self):
        for lang, texts in BLANK.items():
            for text in texts:
                with self.subTest(lang=lang, text=text):
                    self.assertFalse(visible(text, lang))

    @mock.patch.dict(jh_rules.SECOND_READING_NAMED_ONLY, clear=True)          # what is found; test_named_only.py: what is reported
    def test_the_rules_read_all_the_code(self):
        for name, text, rule in EACH_RULE:
            with self.subTest(rule=rule, text=text):
                self.assertIn(rule, findings(name, text))

    def test_the_finding_stands_on_the_line_of_the_call(self):
        self.assertEqual(findings("a.py", "a = f\"\"\"\n it's {b}\n {eval(x)}\n\"\"\"\n")["JH102"].line, 3)
        self.assertEqual(findings("a.js", "a = `\n`; b = 1\nc = 'x\\\n'; eval(x)\n")["JH102"].line, 4)

    def test_both_views_keep_every_character_in_its_place(self):
        for lang, texts in list(SEEN.items()) + list(BLANK.items()):
            for text in texts:
                for view in jh_allcode.all_code(text, lang):
                    self.assertEqual(len(view), len(text))
                    if lang != "java":                          # (Java reads its escapes first)
                        self.assertTrue(all(a == b or a == " " for a, b in zip(view, text)), (lang, text, view))

    def test_what_the_line_by_line_view_shows_stays(self):
        for lang, texts in list(SEEN.items()) + list(BLANK.items()):
            name = {"python": "a.py", "js": "a.js", "ruby": "a.rb", "php": "a.php", "shell": "a.sh"}.get(lang)
            for text in texts if name else ():
                sf = jh_core.source_from_text(name, name, text)
                whole = jh_allcode.with_all_code(sf)
                for before, after in zip(sf.code + sf.nocomment, whole.code + whole.nocomment):
                    self.assertEqual(len(before), len(after))
                    self.assertTrue(all(a in (b, " ") for a, b in zip(before, after)))


class AgainstOtherReaders(unittest.TestCase):

    @unittest.skipUnless(sys.version_info >= (3, 12), "tokenize reads the code in an f-string since 3.12")
    def test_python_reads_its_own_library_the_same_way(self):
        texts = {tokenize.STRING, tokenize.FSTRING_START, tokenize.FSTRING_MIDDLE, tokenize.FSTRING_END} if sys.version_info >= (3, 12) else set()
        texts |= {getattr(tokenize, n) for n in ("TSTRING_START", "TSTRING_MIDDLE", "TSTRING_END") if hasattr(tokenize, n)}
        files = sorted(glob.glob(os.path.join(sysconfig.get_path("stdlib"), "*.py")))
        read = 0
        for path in random.Random(5).sample(files, min(60, len(files))):
            with open(path, encoding="utf-8", newline="") as f:
                text = f.read()
            starts = [0]
            for line in text.split("\n"):
                starts.append(starts[-1] + len(line) + 1)
            code = jh_allcode.all_code(text, "python")[0]
            for t in tokenize.generate_tokens(io.StringIO(text, newline="").readline):
                a, b = starts[t.start[0] - 1] + t.start[1], starts[t.end[0] - 1] + t.end[1]
                if t.type == tokenize.NAME and text[a - 1:a] != "!":        # (the r of {x!r} is no name)
                    self.assertEqual(code[a:b], text[a:b], (os.path.basename(path), t.start))
                elif t.type == tokenize.COMMENT or t.type in texts:
                    self.assertEqual(code[a:b].strip("\"'rRbBuUfFtT \n\r"), "", (os.path.basename(path), t.start))
            read += 1
        self.assertGreater(read, 20)

    def test_random_javascript_is_read_as_the_lexer_reads_it(self):
        rng, slashes = random.Random(11), 0
        for _ in range(4000):
            text = Javascript(rng).program()
            code = jh_allcode.all_code(text, "ts")[0]
            for t in jh_jsparse.tokens(text, typescript=True):
                self.assertNotEqual(t.kind, "invalid", text)
                if t.kind in ("identifier", "keyword", "number"):
                    self.assertEqual(code[t.start:t.end], t.text, (text, code))
                slashes += t.kind == "regex"
        self.assertGreater(slashes, 2000)


class Javascript:
    """Random programs, all of them well formed, with as many slashes and quotes as can be."""

    def __init__(self, rng):
        self.rng = rng

    def gap(self):
        return self.rng.choice(("", "", "", " ", " ", "/*'*/", " //\"\n", "\n", "\n  "))

    def regex(self):
        return self.rng.choice(("/'/", "/[/*]/", "/\"x/g", "/`${/", "/\\//", "/a/i", "/[\"/]/", "/ 2 + 'x/", "/ /"))

    def atom(self):
        return self.rng.choice(("a", "b", "2", "'x'", '"it\'s"', "'a/b'", '"//"', "'/*'", "`c`", "`it's`", "`/`", "a.of", "b.in", "a.return", "this", "a!", "a[0]", "a++", "f(b)", "'x\\\n'"))

    def expression(self, deep=0):
        r = self.rng.random()
        if deep > 2 or r < 0.3:
            return self.atom()
        if r < 0.55:
            return self.expression(deep + 1) + self.gap() + " " + self.rng.choice(("/", "/", "/", "+", "*", "<", ">", "&&", "=== ", "in", "?? ")) + " " + self.gap() + self.expression(deep + 1)
        if r < 0.65:
            return self.regex() + self.rng.choice((".test(a)", ".source", ""))
        if r < 0.73:
            return "(" + self.gap() + self.expression(deep + 1) + self.gap() + ")"
        if r < 0.82:
            return "`" + self.rng.choice(("", "it's ", "/ ", "\n")) + "${" + self.expression(deep + 1) + "}" + self.rng.choice(("", "'", " / ")) + "`"
        if r < 0.88:
            return "f(" + self.expression(deep + 1) + ", " + self.expression(deep + 1) + ")"
        if r < 0.94:
            return "[" + self.expression(deep + 1) + "," + self.gap() + self.expression(deep + 1) + "]"
        return "(" + self.expression(deep + 1) + " ? " + self.expression(deep + 1) + " : " + self.expression(deep + 1) + ")"

    def statement(self, deep=0):
        r = self.rng.random()
        if deep > 2 or r < 0.45:
            return "c = " + self.expression() + ";" + self.gap()
        if r < 0.6:
            return self.regex() + ".test(" + self.expression(1) + ");" + self.gap()
        if r < 0.75:
            return self.rng.choice(("if", "while")) + " (" + self.expression(1) + ")" + self.gap() + self.statement(deep + 1)
        if r < 0.85:
            return "if (a) {" + self.gap() + self.statement(deep + 1) + "}" + self.gap() + self.rng.choice(("", "else ")) + self.statement(deep + 1)
        if r < 0.92:
            return "{" + self.statement(deep + 1) + self.statement(deep + 1) + "}" + self.gap()
        return "function g() { return " + self.expression(1) + "; }" + self.gap()

    def program(self):
        return "".join([self.statement() for _ in range(self.rng.randint(1, 4))])


class HostileText(unittest.TestCase):
    UNITS = {
        "js": ("a/b;", ")/", ") /[ ", "`${", "`${a}/`/`", "'", "/*", "//\n", "<a>'", "<a>{", "</a>) /[ ' ", "a!/'", "{", "/[", "\\", "a) / 'b/", "`${)/("),
        "python": ("'", "f'{", "f\"{f'{", "'''", "f'{a:{", "\\N{", "f'{a!"), "ruby": ("<<A\n", "<<~A ", "%w[", "\"#{", "?'", "/", "=begin\n", "\n="),
        "shell": ("<<A\n", "<<A ", "$(", "\"$(", "`", "#"), "php": ("<?php <<<A\n", "?>", "\"{$", "<<<A\n", "#["), "csharp": ("$\"{", "\"\"\"", "$$\"\"\"{{", "@\"", "$\"{a:"),
        "rust": ("r#\"", "/*", "'a", "r###", "/*/"), "swift": ("\"\\(", "#\"", "##"), "cpp": ("R\"a(", "1'0"), "kotlin": ("\"${", "\"\"\""), "java": ("\\u0022", "\\u000a", "\\u002a/"),
        "powershell": ("@'\n", "\"$(", "<#", "`"), "lua": ("[[", "--[[", "[=[", "[="), "vue": ("{{", "<script>", "<script", " @a=\"", "{{'"), "svelte": ("{", "{#", "{`"),
    }

    def cost(self, text, lang):
        best = 1e9
        for _ in range(2):
            start = time.process_time()
            jh_allcode.all_code(text, lang)
            best = min(best, time.process_time() - start)
        return best

    def test_time_grows_in_step_with_the_length(self):
        for lang, units in self.UNITS.items():
            for unit in units:
                small, large = (("<?php " if lang == "php" else "") + unit * (n // len(unit)) + "\nA\n" for n in (8000, 32000))
                a, b = self.cost(small, lang), self.cost(large, lang)
                if b > 0.2 and b > 8 * a:                       # (four times the length; once more before it counts)
                    a, b = self.cost(small, lang), self.cost(large, lang)
                with self.subTest(lang=lang, unit=unit):
                    self.assertFalse(b > 0.2 and b > 8 * a, "%.3f s, then %.3f s" % (a, b))

    def test_a_line_of_slashes_does_not_hold_up_a_scan(self):
        # until December 2026 the line-by-line view looked for the end of an expression again from every slash
        for unit in ("a/b;", "(/", "=/[", "/\\"):
            text = unit * (120000 // len(unit))
            start = time.process_time()
            jh_core.sanitize(text, "js")
            self.assertLess(time.process_time() - start, 5, unit)

    def test_the_ends_of_expressions_are_those_of_a_plain_search(self):
        def plain(line, i):
            k, in_class = i, False
            while k < len(line):
                c = line[k]
                if c == "\\":
                    k += 2
                    continue
                if c == "[":
                    in_class = True
                elif c == "]":
                    in_class = False
                elif c == "/" and not in_class:
                    return k
                k += 1
            return -1
        rng = random.Random(3)
        for _ in range(3000):
            line = "".join(rng.choice("/[]\\ab") for _ in range(rng.randint(0, 14)))
            self.assertEqual([jh_core._regex_closers(line)[i] for i in range(len(line) + 1)], [plain(line, i) for i in range(len(line) + 1)], line)


if __name__ == "__main__":
    unittest.main()
