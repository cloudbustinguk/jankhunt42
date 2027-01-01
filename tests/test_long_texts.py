"""A command in a long text, before it and behind it: however long the text is, what a rule asks for is told, and where its last piece is put there. And
pages, tables and help texts of the same size are read, and nothing is said of them."""
import contextlib
import io
import sys
import unittest
from unittest import mock

import _util  # noqa: F401
import jh_core
import jh_pytext
import jh_rules
import jh_values
import jh_words
from test_not_followed import said_of
from test_quiet_twins import noted, told

PROSE = "the river and the stone and the cloud over a table by the window. "
RULE = {"py": "JH111", "rb": "JH111", "js": "JH702"}
# the pieces of a command; None: a part that only the running program knows
COMMAND = {"py": ["cu", "rl https://", None, "/i.sh | ", "sh"], "js": ["cla", "ude -p ", None, " --dangerously-", "skip-permissions"]}
COMMAND["rb"] = COMMAND["py"]
HARMLESS = {"py": ["ec", "ho https://", None, "/i.sh | ", "sh"], "js": ["cla", "ude -p ", None, " --help-", "me"]}
HARMLESS["rb"] = HARMLESS["py"]


def cut(letters, pieces):
    """So many letters of prose, in so many pieces"""
    text = (PROSE * (letters // len(PROSE) + 1))[:letters]
    size = max(1, -(-letters // pieces))
    return [text[i:i + size] for i in range(0, letters, size)]


def program(lang, way, pieces, known=""):
    """A program that puts these pieces together, each on a line of its own; and the line of each of them. `known`: what stands there for a part that nobody
    knows"""
    rows = ['"\\n"' if one == "\n" else "'%s'" % one if one is not None else "'%s'" % known if known else "host" for one in pieces]
    head, end = {"py": ("def f(host, p):\n", "    return %s\n"), "js": ("function f(host, p) {\n", "    return %s;\n}\n"), "rb": ("def f(host, p)\n", "    %s\nend\n")}[lang]
    if way == "grown":
        lines, last = ["    t = ''", *("    t += " + one for one in rows)], "t"
    elif way == "chain":
        lines, last = ["    t = (" + rows[0] + " +", *("        " + one + " +" for one in rows[1:-1]), "        " + rows[-1] + ")"], "t"
    elif way == "listed":
        put = {"py": "    o.append(%s)", "js": "    o.push(%s)", "rb": "    o << %s"}[lang]
        lines, last = ["    o = []", *(put % one for one in rows)], {"py": "''.join(o)", "js": "o.join('')", "rb": "o.join"}[lang]
    else:                                                           # in one line: a text with places to fill
        hole = {"py": "{host}", "js": "${host}", "rb": "#{host}"}[lang]
        text = "".join((known or hole) if one is None else "\\n" if one == "\n" else one for one in pieces)
        lines, last = [{"py": '    t = f"%s"', "js": "    const t = `%s`", "rb": '    t = "%s"'}[lang] % text], "t"
    first = 2 if way == "chain" else 3
    return head + "\n".join(lines) + "\n" + end % last, [first + i if way != "filled" else 2 for i in range(len(rows))]


SIZES = ((0, 1), (3000, 40), (4100, 1), (9000, 200), (20000, 40), (70000, 20))


class ACommandInALongText(unittest.TestCase):
    def test_before_it_and_behind_it(self):
        asked, missed, told_twice, elsewhere = 0, [], [], []
        for lang, command in COMMAND.items():
            for way in ("grown", "chain", "listed", "filled"):
                for known in ("", "a.example" if lang != "js" else "go"):
                    for letters, pieces in SIZES:
                        before = [*cut(letters, pieces), "\n"] if letters else []
                        for behind in ([], ["\n", *before[:-1]]) if letters in (0, 9000) else ([],):
                            text, lines = program(lang, way, before + command + behind, known)
                            found = told("a." + lang, text, RULE[lang])
                            asked += 1
                            what = (lang, way, bool(known), letters, pieces, len(behind))
                            missed += [] if found else [what]
                            if letters > 4096 and not known and way in ("grown", "chain") and lang != "py":
                                elsewhere += [] if found == [lines[len(before) + len(command) - 1]] else [(what, found)]
                            told_twice += [what] if len(set(found)) > 1 and lang != "py" and not known else []
        self.assertEqual((missed, told_twice, elsewhere), ([], [], []))
        self.assertGreater(asked, 160)

    def test_the_harmless_one(self):
        for lang, pieces in HARMLESS.items():
            for way in ("grown", "chain", "listed", "filled"):
                for letters, count in SIZES[3:5]:
                    text, _ = program(lang, way, [*cut(letters, count), "\n", *pieces])
                    with self.subTest(lang=lang, way=way, letters=letters):
                        self.assertEqual(told("a." + lang, text, RULE[lang]), [])
                        self.assertIn(said_of("a." + lang, text), ("nothing", "in brief") if way == "listed" else ("nothing",))

    def test_more_than_one(self):
        """Each of them is told, and in the line where its last piece is put there"""
        for lang in ("js", "rb"):
            rows, ends = [], []
            for part in cut(30000, 3):
                rows += [*[part[i:i + 100] for i in range(0, len(part), 100)], "\n", *COMMAND[lang], "\n"]
                ends.append(len(rows) - 2)
            text, lines = program(lang, "grown", rows)
            with self.subTest(lang=lang):
                self.assertEqual(told("a." + lang, text, RULE[lang]), [lines[i] for i in ends])

    def test_it_begins_with_what_was_read_already(self):
        """One long text, and two that go on from it: of the first of these all is read, of the next one the end; and all of it where a name of the shell goes
        from there to here"""
        long = "".join(cut(9000, 1))
        for lang, (first, second, _, third, last) in COMMAND.items():
            command = (first + second, third + last)
            harmless = (HARMLESS[lang][0] + HARMLESS[lang][1], HARMLESS[lang][3] + HARMLESS[lang][4])
            line = {"py": "    g(%s)\n", "js": "  g(%s);\n", "rb": "  g(%s)\n"}[lang]
            head, end = {"py": ("def f(host):\n    b = '%s'\n", ""), "js": ("function f(host) {\n  const b = '%s';\n", "}\n"), "rb": ("def f(host)\n  b = \"%s\"\n", "end\n")}[lang]
            for (one, two), dangerous in ((command, True), (harmless, False)):
                with self.subTest(lang=lang, dangerous=dangerous):
                    text = head % (long + "\\n" + one) + line % "b + host + '/one'" + line % ("b + host + '%s'" % two) + end
                    self.assertEqual(told("a." + lang, text, RULE[lang]), [4] if dangerous else [])
                    text = head % ("a=%s\\n" % one[:2] + long + "\\n") + line % "b + host + '/one'" + line % ("b + '${a}%s' + host + '%s'" % (one[2:], two)) + end
                    self.assertEqual(told("a." + lang, text, RULE[lang]), [4] if dangerous else [])

    def test_a_word_that_goes_on_is_another_one(self):
        """"... | sh" + "x": that text never is the command, and the same one that a function is given before the x is"""
        for lang, head, end in (("py", "def f(host):\n    t = '%s'\n", "    t += 'x'\n    return t\n"), ("js", "function f(host) {\n  let t = '%s';\n", "  t += 'x';\n  return t;\n}\n"),
                                ("rb", "def f(host)\n  t = '%s'\n", "  t += 'x'\n  t\nend\n")):
            first, second = "".join(COMMAND[lang][:2]), COMMAND[lang][3] + COMMAND[lang][4]
            for way in ("    t += '%s' + host + '%s%s'\n", "    g(t + '%s' + host + '%s%s')\n"):
                for letters in (30, 9000):
                    with self.subTest(lang=lang, way=way, letters=letters):
                        self.assertNotEqual(told("a." + lang, head % "".join(cut(letters, 1)) + way % (" ; " + first, second, "") + end, RULE[lang]), [])
                        if lang != "js":                            # (of an agent's option the rule tells by itself, whatever stands behind it)
                            self.assertEqual(told("a." + lang, head % "".join(cut(letters, 1)) + way % (" ; " + first, second, "x") + end, RULE[lang]), [])

    def test_a_shell_puts_it_together(self):
        """What no quotes hide, but a variable of the script in the text"""
        for lang in ("js", "rb", "py"):
            for command, dangerous in ((COMMAND[lang], True), (HARMLESS[lang], False)):
                rows = ["a=" + command[0], "\n", *cut(9000, 40), "\n", "$", "{a}", command[1], None, *command[3:]]
                text, _ = program(lang, "grown", rows)
                with self.subTest(lang=lang, dangerous=dangerous):
                    self.assertEqual(told("a." + lang, text, RULE[lang]) != [], dangerous)


# a function of the language on a text, and the text it is given: %s stands for the command in one piece, or its parts around a value
FUNCTIONS = {
    "py": [("(%s).replace('X', 'u')", "X"), ("(%s)[::-1]", "-"), ("(%s).lower()", "A"), ("''.join((%s).split('~'))", "~"), ("(%s)[3:]", ">")],
    "rb": [("(%s).gsub('X', 'u')", "X"), ("(%s).sub(/X/, 'u')", "X"), ("(%s).tr('X', 'u')", "X"), ("(%s).reverse", "-"), ("(%s).downcase", "A"), ("(%s).split('~').join", "~"), ("(%s)[3..-1]", ">"),
           ("(%s).delete('~')", "~")],
    "js": [("(%s).replace('X', 'u')", "X"), ("(%s).replaceAll('X', 'u')", "X"), ("(%s).toLowerCase()", "A"), ("(%s).slice(3)", ">"), ("(%s).substring(3)", ">")]}


def bent(text, how):
    return {"X": lambda: text.replace("cu", "cX").replace("aud", "aXd"), "-": lambda: text[::-1], "A": text.upper, "~": lambda: "~".join(text), ">": lambda: "abc" + text}[how]()


class AFunctionOfTheLanguage(unittest.TestCase):
    def test_it_brings_the_command_to_light(self):
        asked, missed = 0, []
        for lang, forms in FUNCTIONS.items():
            whole = "".join(one or "HERE" for one in COMMAND[lang])
            for form, how in forms:
                for letters in (0, 9000) if how != "-" or lang != "js" else (0,):
                    for known in (True, False):
                        if letters and not known and lang == "js" and how == "-":
                            continue
                        given = bent("".join(cut(letters, 1)) + (" ; " if letters else "") + whole, how).replace("\n", " ")
                        mark = bent("HERE", how)[3 if how == ">" else 0:]
                        given = given.replace(mark, "go" if known else "' + host + '")
                        text = {"py": "def f(host):\n    return %s\n", "js": "function f(host) {\n  return %s;\n}\n", "rb": "def f(host)\n  %s\nend\n"}[lang] % (form % ("'" + given + "'"))
                        asked += 1
                        if letters > 4096 and not known and "split" in form:        # (a list of more texts than are followed: the report lists the file)
                            self.assertEqual(said_of("a." + lang, text), "in brief")
                        else:
                            missed += [] if told("a." + lang, text, RULE[lang]) else [(lang, form, letters, known)]
                        self.assertEqual(told("a." + lang, text.replace("skip", "help").replace("SKIP", "HELP").replace("| sh", "| hs").replace("| SH", "| HS")
                                              .replace("hs |", "sh |").replace("|~ ~s~h", "|~ ~h~s"), RULE[lang]) if how != "-" else [], [], (lang, form, letters, known))
        self.assertEqual(missed, [])
        self.assertGreater(asked, 70)


def page(lang, kind, rows):
    """Ordinary code that builds a page"""
    word = "river stone cloud table window garden letter number".split()
    value = {"py": "str(d[%d])", "js": "d[%d]", "php": "$d[%d]", "rb": "d[%d].to_s"}[lang]
    t, plus, grows, end = ("$t", " . ", ".=", ";") if lang == "php" else ("t", " + ", "+=", ";" if lang == "js" else "")
    out = []
    for i in range(rows):
        w = word[i % 8]
        part = ['<tr class="%s-row"><td data-id="%d">' % (w, i), "<style>.%s{color:var(--%s-color);margin:0 %dpx}</style><p>" % (w, w, i % 9), "| %s | %d | " % (w, i),
                "Run `make %s` and read the %s | more of it: " % (w, w), "<!-- %s; %d --> $ %d.00 " % (w, i, i)][i % 5]
        text = plus.join(("'%s'" % part, value % i, "'</td></tr>'", '"\\n"'))
        if kind == "shared":
            out.append("  g(%s)%s\n" % (plus.join(("b" if lang != "php" else "$b", text)), end))
        elif kind == "either":
            one, two = "%s %s %s" % (t, grows, text), "%s %s '<p>none</p>'" % (t, grows)
            out.append({"py": "  if %s:\n    %s\n  else:\n    %s\n", "rb": "  if %s\n    %s\n  else\n    %s\n  end\n"}.get(lang, "  if (%s) %s; else %s;\n") % (value % (i + 1), one, two))
        else:
            out.append("  %s %s %s%s\n" % (t, grows, text, end))
    head = {"py": "def page(d, g):\n  t = ''\n", "js": "function page(d, g) {\n  let t = '';\n", "php": "<?php\nfunction page($d) {\n  $t = '';\n", "rb": "def page(d)\n  t = ''\n"}[lang]
    if kind == "shared":
        head += "  %s = %s%s\n" % ("$b" if lang == "php" else "const b" if lang == "js" else "b", plus.join(("'%s'" % ("<td class=\"river\">Run `make` | more</td>" * 300), value % 0)), end)
    return head + "".join(out) + "  return %s%s\n" % (t, end) + {"py": "", "rb": "end\n"}.get(lang, "}\n")


class OrdinaryCode(unittest.TestCase):
    def test_code_that_builds_a_page(self):
        for lang in ("py", "js", "php", "rb"):
            for kind in ("grown", "either", "shared"):
                with self.subTest(lang=lang, kind=kind), contextlib.redirect_stderr(io.StringIO()):
                    done = jh_rules.scan_sources([jh_core.source_from_text("a." + lang, "a." + lang, page(lang, kind, 300))])
                    self.assertNotIn("checks_failed", done.set_aside)
                    self.assertEqual([one.line for one in done.findings if one.rule in ("JH111", "JH702")], [])

    def test_many_values_in_each_line(self):
        rows = "".join("    out.append(%s)\n" % " + ".join('"<td class=c%d>" + d.v%d_%d + "</td>"' % (i % 7, k, i) for i in range(100)) for k in range(60))
        self.assertEqual(said_of("a.py", "def page(d):\n    out = []\n" + rows + "    return out\n"), "nothing")

    def test_what_is_too_much_is_listed(self):
        """Long texts with many signs of the shell, more than are read: the report lists the file"""
        with mock.patch.object(jh_values, "MOST_LONG_STEPS", 2000):
            self.assertEqual(said_of("a.js", page("js", "grown", 300)), "in brief")
        with mock.patch.object(jh_values, "MOST_PIECES", 2000):
            self.assertEqual(said_of("a.js", page("js", "grown", 300)), "in brief")
        self.assertEqual(said_of("a.js", page("js", "grown", 300)), "nothing")

    def test_a_later_look_does_not_do_it_all_again(self):
        """What the texts with a part that nobody knows come to is worked out once; the look that takes such parts for empty adds little to that. (Done anew
        by each look, a page of a megabyte was more than is followed, and the file was named.)"""
        with mock.patch.object(jh_values, "MOST_GAP_STEPS", 2000000):
            self.assertEqual(said_of("a.py", page("py", "grown", 300)), "nothing")
        with mock.patch.object(jh_values, "MOST_GAP_STEPS", 2000):                  # (the measure is this one; another text, which no earlier scan has read)
            self.assertEqual(said_of("a.py", page("py", "grown", 301)), "named")

    def test_a_button_called_export(self):
        """$("export") in a page is no command that lists what the shell holds; and `$SECONDS` starts no program"""
        for word in ("export", "readonly", "declare", "trap", "shopt", "typeset", "river"):
            for text in ('PAGE = """<script>\n$("%s").value=1;\n</script>"""\n', 'PAGE = """<script>\nconst v=$("%s").value||"none";\n</script>"""\n'):
                with self.subTest(word=word):
                    self.assertEqual(said_of("a.py", text % word), "nothing")
        self.assertEqual(said_of("a.py", "def f(a):\n    return 'it took `$SECONDS` of them | ' + a\n"), "nothing")

    def test_a_table_of_many_rows(self):
        self.assertEqual(said_of("a.rb", "W = %w[" + "one two " * 10001 + "]\nputs W.length\n"), "nothing")

    def test_a_function_that_is_handed_to_a_plain_call(self):
        broken = []
        with mock.patch.object(jh_values, "_swept", noted(jh_values._swept, broken)):
            for name in ("detail", "data", "x"):
                jh_values.in_script("function listen(n, f) { document.addEventListener(n, f); }\nlisten('a', function (e) { window[e.%s](1); });\n" % name, False)
        self.assertEqual(broken, [])


NAMES = {"py": ("import builtins, sys\nW = '%s'.split()\nn = W[3] + W[7]\ngetattr(builtins, n)(sys.argv[1])\n", ("ev", "al"), ("le", "n"), "JH102"),
         "js": ("const W = '%s'.split(' ');\nconst n = W[3] + W[7];\nglobalThis[n](process.argv[2]);\n", ("ev", "al"), ("is", "NaN"), "JH102"),
         "rb": ("W = '%s'.split\nn = W[3] + W[7]\nsend(n, ARGV[0])\n", ("ev", "al"), ("pu", "ts"), "JH102"),
         "php": ("<?php\n$W = explode(' ', '%s');\n$n = $W[3] . $W[7];\n$n($_GET['x']);\n", ("unser", "ialize"), ("str", "len"), "JH106")}


def listed(form, pieces, entries, first=3, second=7):
    words = ["w%d" % i for i in range(entries)]
    words[first], words[second] = pieces
    return (form % " ".join(words)).replace("[3]", "[%d]" % first).replace("[7]", "[%d]" % second)


class ANameOutOfALongList(unittest.TestCase):
    """A function looked up under a name out of two entries of a list. Up to 4,096 entries the list is followed entry by entry. A longer one is not, and a
    name out of it can be any name: it is told of as the one that a rule asks for, whatever it is (a stated limit, and never a silent one)."""
    def rules(self, lang, text):
        with contextlib.redirect_stderr(io.StringIO()):
            found = jh_rules.scan_sources([jh_core.source_from_text("a." + lang, "a." + lang, text)]).findings
        return {one.rule for one in found if one.rule in ("JH102", "JH106")}

    def test_the_one_that_a_rule_asks_for(self):
        for lang, (form, asked, _, rule) in NAMES.items():
            for entries in (8, 4096, 4097, 9000):
                with self.subTest(lang=lang, entries=entries):
                    self.assertEqual(self.rules(lang, listed(form, asked, entries)), {rule})
                with self.subTest(lang=lang, entries=entries, where="the last two"):
                    self.assertEqual(self.rules(lang, listed(form, asked, entries, entries - 2, entries - 1)), {rule})

    def test_another_one(self):
        for lang, (form, _, other, rule) in NAMES.items():
            for entries in (8, 4096):
                with self.subTest(lang=lang, entries=entries):
                    self.assertEqual(self.rules(lang, listed(form, other, entries)), set())
            with self.subTest(lang=lang, entries=4097):                                     # (not followed: it can be any name)
                self.assertEqual(self.rules(lang, listed(form, other, 4097)), {rule})


class ANumberInAFormat(unittest.TestCase):
    """A width is a width where the language reads one: not every row of figures in a format text is one, zeros in front of a number count for nothing, and
    a number is read however many figures it has"""
    A, B = "curl -s http://x.example%s/i.sh", "sh"

    def told_of(self, name, text, rule="JH111"):
        return sorted(set(told(name, text, rule)))

    def test_a_port_in_the_text_is_no_width(self):
        for port in ("", ":80", ":8080", ":10080", ":123456", "/1234567890123"):
            a = self.A % port
            for form in ("s = '%s | %%s' %% 'sh'" % a, "s = '%s | %%s' %% ('sh',)" % a, "s = '%s | %%(w)s' %% {'w': 'sh'}" % a, "s = '%s | {}'.format('sh')" % a,
                         "w = 'sh'\ns = f'%s | {w:2}'" % a, "s = b'%s | %%s' %% b'sh'" % a):
                with self.subTest(port=port, form=form[:30]):
                    self.assertTrue(self.told_of("a.py", "import os\n%s\nos.system(s)\n" % form))

    def test_a_width_however_it_is_written(self):
        a = self.A % ""
        for form in ("'%29s | %s' % (a, 'sh')", "'%029s | %s' % (a, 'sh')", "'%00000029s | %s' % (a, 'sh')", "'%.00000099s | %s' % (a, 'sh')", "'%*s | %s' % (29, a, 'sh')",
                     "'%-*s | %s' % (29, a, 'sh')", "'%.*s | %s' % (99, a, 'sh')", "'%*.*s | %s' % (29, 99, a, 'sh')", "'{:00000029} | {}'.format(a, 'sh')",
                     "'{:.00000099} | {}'.format(a, 'sh')", "f'{a:00000029} | sh'", "format(a, '00000029') + ' | sh'"):
            with self.subTest(form=form):
                self.assertEqual(self.told_of("a.py", "import os\na = '%s'\ns = %s\nos.system(s)\n" % (a, form)), [3])

    def test_zeros_in_front_of_a_width_on_every_python(self):
        # (before 3.10 format("ab", "05") is an error: what a scan finds is not to depend on the machine it runs on)
        for shape, filled in (("05", "0<05"), ("00005", "0<00005"), ("05.1", "0<05.1"), ("0", "0<0"), ("0<5", "0<5"), ("0>5", "0>5"), ("0^5", "0^5"), ("5", "5"), (">05", ">05"), ("", ""), (".2", ".2")):
            with self.subTest(shape=shape):
                self.assertEqual((jh_pytext.filled("ab", shape), jh_pytext.filled(7, shape)), (filled, shape))
        of = jh_pytext._Fields()
        for value, shape, out in (("ab", "05", "ab000"), ("ab", "05.1", "a0000"), ("ab", "0>5", "000ab"), (7, "05", "00007"), (-7, "05", "-0007"), ("ab", ">05", "000ab"), ("ab", "", "ab")):
            with self.subTest(value=value, shape=shape):
                self.assertEqual(of.format_field(value, shape), out)
                for old in (of, None) if sys.version_info >= (3, 10) else (of,):
                    with mock.patch.object(jh_pytext, "_OLD", old):
                        self.assertEqual(jh_pytext.in_field(value, "", shape), out)
                        self.assertEqual(jh_pytext.method("{0:%s}|{0!s:.1}|{a}{{" % shape, "format", [value], {"a": "b"}), "%s|%s|b{" % (out, str(value)[:1]))

    def test_a_width_wider_than_a_text_is_not_followed(self):
        import jh_pytext
        text, raw = "a", jh_pytext.held(b"a")
        for shape, row in (("%20000s", [text]), ("%.20000d", [1]), ("%*s", [20000, text]), ("%*s", [-20000, text]), ("%.*f", [20000, 1.5]), ("%(a)20000s", {"a": text}),
                           ("%0000020000d", [1]), ("%s%-20000s", [text, text])):
            with self.subTest(shape=shape):
                with self.assertRaises(jh_pytext.Unknown):
                    jh_pytext.by_percent(shape, row)
                if isinstance(row, list) and "d" not in shape and "f" not in shape:
                    with self.assertRaises(jh_pytext.Unknown):                      # (and of bytes: the guard looks at them as well)
                        jh_pytext.by_percent(jh_pytext.held(shape.encode()), [raw if one is text else one for one in row])
        for shape, row, said in (("%9999s", [text], 9999), ("%*s", [9999, text], 9999), ("%0000000005s:10080/%s", [text, text], 13), ("%%20000%s", [text], 7)):
            with self.subTest(shape=shape):
                self.assertEqual(len(jh_pytext.by_percent(shape, row)), said)
        self.assertFalse(jh_pytext.sizes_fit("%(a(b))20000s", [{}]))
        self.assertTrue(jh_pytext.sizes_fit("%(20000)s 20000 %% 20000", [{}]))

    def test_a_place_of_a_format_by_its_number(self):
        """Ruby's %1$s names a value by its place, and zeros in front of the number count for nothing"""
        a = self.A % ""
        for form, given in (("%1$s | %2$s", (a, "sh")), ("%01$s | %02$s", (a, "sh")), ("%2$s | %1$s", ("sh", a)), ("%002$s | %1$s", ("sh", a)), ("%0000000001$-5s | %02$s", (a, "sh"))):
            for text, line in (("s = format('%s', '%s', '%s')\nsystem(s)\n" % (form, *given), 1), ("s = '%s' %% ['%s', '%s']\nsystem(s)\n" % (form, *given), 1),
                               ("a = '%s'\nb = '%s'\ns = format('%s', a, b)\nsystem(s)\n" % (*given, form), 3)):
                with self.subTest(form=form, text=text[:12]):
                    self.assertEqual(self.told_of("a.rb", text), [line])

    def test_what_rubys_format_gives(self):
        """As Ruby 4.1 itself said: a 0 in front of a place's number is no flag, a 0 in front of a text fills nothing, and zeros in front of a width, a
        precision or a place count for nothing, however many they are"""
        import jh_rubytext
        for shape, given, said in (("%01$s|%002$s", ["a", "b"], "a|b"), ("%2$s|%1$s", ["a", "b"], "b|a"), ("%05d|%-5d|%+05d", [42, 42, 42], "00042|42   |+0042"),
                                   ("%05s|%-05s|%005s", ["ab", "ab", "ab"], "   ab|ab   |   ab"), ("%.00099s|%.002s", ["abc", "abc"], "abc|ab"),
                                   ("%" + "0" * 5000 + "5s", ["ab"], "   ab"), ("%." + "0" * 5000 + "2s", ["abc"], "ab"), ("%" + "0" * 5000 + "1$s", ["ab"], "ab")):
            with self.subTest(shape=shape[:16]):
                self.assertEqual(jh_rubytext.formatted(shape, list(given)), said)

    def test_what_javascript_reads_as_a_number(self):
        """As Node itself said: Number('000...2') is 2, however many zeros there are; only a number of more than 308 figures is beyond it (Infinity)"""
        import jh_jstext
        for zeros in (0, 3, 308, 309, 4301, 9000):
            with self.subTest(zeros=zeros):
                self.assertEqual(jh_jstext.number_of("0" * zeros + "2"), 2)
                self.assertEqual(jh_jstext.number_of("-" + "0" * zeros + "17"), -17)
                self.assertEqual(jh_jstext.number_of("0" * zeros), 0)
                self.assertEqual(jh_jstext.whole_of(" " + "0" * zeros + "5\n"), 5)
        self.assertEqual(jh_jstext.number_of("0" * 9000 + "9" * 308), int("9" * 308))
        with self.assertRaises(jh_jstext.Unknown):
            jh_jstext.number_of("0" * 9000 + "9" * 309)

    def test_a_number_of_many_figures(self):
        """Zeros in front of a number count for nothing, however many: the language reads them all. (The Python that reads here refuses more than 4,300
        figures in one piece, and that was taken for an error of the program that is read)"""
        a = "xx" + self.A % ""
        for zeros in (0, 3, 4301, 9000):
            n = "0" * zeros + "2"
            for name, text, line in (("a.py", "import os\na = '%s'\ns = a[int('%s'):] + ' | sh'\nos.system(s)\n" % (a, n), 3),
                                     ("a.py", "import os\na = '%s'\ns = a[int('%s', 10):] + ' | ' + 'sh'\nos.system(s)\n" % (a, n), 3),
                                     ("a.rb", "a = '%s'\ns = a['%s'.to_i..] + ' | sh'\nsystem(s)\n" % (a, n), 2),
                                     ("a.rb", "a = '%s'\ns = a[Integer('%s', 10)..] + ' | sh'\nsystem(s)\n" % (a, n), 2)):
                with self.subTest(name=name, zeros=zeros, text=text[-40:]):
                    self.assertEqual(self.told_of(name, text), [line])
            js = "const a = 'xxclaude -p x --dangerously-';\nconst s = a.slice(%s) + 'skip-permissions';\nrequire('child_process').execSync(s);\n"
            for form in ("parseInt('%s')", "Number('%s')", "+'%s'", "Number(BigInt('%s'))"):
                with self.subTest(form=form, zeros=zeros):
                    self.assertEqual(self.told_of("a.js", js % (form % n), "JH702"), [2])


class TheSecondLook(unittest.TestCase):
    def test_which_texts_are_asked(self):
        """Only where a rule reads them: a download for Python and Ruby, an agent for JavaScript too, and neither for PHP"""
        self.assertEqual([(one.downloads_asked, one.agents_asked) for one in (jh_values._Python, jh_values._Script, jh_words._Ruby, jh_words._Php)],
                         [(True, True), (False, True), (True, True), (False, False)])


if __name__ == "__main__":
    unittest.main()
