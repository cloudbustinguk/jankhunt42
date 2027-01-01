"""However the name of a dangerous function travels through a program, the call at the end of the way is reported; and a
harmless name on the same way is not. The ways are written down in tests/ways, one file for each language:

    --- title of the way
    a program, with NAME where the name is written down and USE(...) where what came through is called

(hidden) behind a title: the way goes through something that is not worked out. What was put together out of constants and is called is
reported there, whatever it is. (not followed): a known gap."""
import re
import unittest
from pathlib import Path
from unittest import mock

import _util  # noqa: F401  (puts the scripts on the path)
import jh_core
import jh_rules
import jh_values
import jh_words

WAYS = Path(__file__).resolve().parent / "ways"
# the ways, name of the scanned file, what is written before it, how the function of a name is called, the rule, a dangerous and a harmless name
LANGUAGES = (
    ("python.txt", "a.py", "", "globals()[%s](x)", "JH102", "('ev'+'al')", "('ab'+'s')"),
    ("javascript.txt", "a.js", "", "globalThis[%s](x)", "JH102", "('ev'+'al')", "('al'+'ert')"),
    ("ruby.txt", "a.rb", "", "send(%s, x)", "JH102", "('ev'+'al')", "('pu'+'ts')"),
    ("php.txt", "a.php", "<?php\n", "(%s)($x)", "JH106", "('unserial'.'ize')", "('tr'.'im')"),
)


def ways(name):
    for part in ("\n" + (WAYS / name).read_text(encoding="utf-8")).split("\n--- ")[1:]:
        title, _, text = part.partition("\n")
        yield title, text.rstrip("\n") + "\n"


def with_calls(text, call):
    """USE(a + f(b)) becomes the call: up to the bracket that closes it"""
    out, at = "", 0
    for m in re.finditer(r"USE\(", text):
        if m.start() < at:
            continue
        depth, end = 1, m.end()
        while depth:
            depth += {"(": 1, ")": -1}.get(text[end], 0)
            end += 1
        out, at = out + text[at:m.start()] + call % text[m.end():end - 1], end
    return out + text[at:]


# what only the run through the program knows, step by step; and what only it can tell from a dangerous name
BY_THE_RUN_ALONE = {
    "python.txt": {"class name", "type name", "keyword name", "module doc", "class doc", "doc of its class"},
    "javascript.txt": {"constructor name", "own name"},
    "ruby.txt": {"method_missing", "class name", "caller"},
    "php.txt": {"reference item", "__get key", "enum name", "get_class"},
}
HARMLESS_BY_THE_RUN = {"python.txt": {"asyncio.run", "class getitem", "decorated wraps", "defaultdict", "ChainMap", "OrderedDict", "deque", "dict get", "dict or", "ellipsis"}}


class EveryWay(unittest.TestCase):
    def test_without_the_run(self):
        """The two readings find the same by different means, so a fault in one of them would not be seen behind the other"""
        with mock.patch.object(jh_values, "_is_run", lambda run: False), mock.patch.object(jh_words, "_is_run", lambda run: False):
            for file, name, before, call, rule, bad, good in LANGUAGES:
                lost, told = set(), set()
                for title, text in ways(file):
                    if title.endswith("(not followed)"):
                        continue
                    text = before + with_calls(text, call)
                    for said in (bad, good) if re.search(r"\bNAME\b", text) else (bad,):
                        if said == good and title.endswith("(hidden)"):
                            continue
                        program = re.sub(r"\bNAME\b", lambda _: said, text)
                        found = rule in {f.rule for f in jh_rules.scan_sources([jh_core.source_from_text(name, name, program)]).findings}
                        if found is not (said == bad):
                            (told if found else lost).add(title)
                with self.subTest(language=file):
                    self.assertEqual((lost, told), (BY_THE_RUN_ALONE[file], HARMLESS_BY_THE_RUN.get(file, set())))

    def test_a_dangerous_name_is_found_and_a_harmless_one_is_not_reported(self):
        for file, name, before, call, rule, bad, good in LANGUAGES:
            found, exact, wrong = 0, 0, []
            for title, text in ways(file):
                text = before + with_calls(text, call)
                for said in (bad, good) if re.search(r"\bNAME\b", text) else (bad,):
                    if title.endswith("(not followed)") or said == good and title.endswith("(hidden)"):
                        continue
                    program = re.sub(r"\bNAME\b", lambda _: said, text)
                    result = jh_rules.scan_sources([jh_core.source_from_text(name, name, program)])
                    if (rule in {f.rule for f in result.findings}) is not (said == bad) or "checks_failed" in result.set_aside:
                        wrong.append("%s, %s: %s\n%s" % (title, said, [f.rule for f in result.findings], program))
                    found += said == bad
                    exact += said == good
            with self.subTest(language=file):
                self.assertEqual(wrong, [], "%d:\n%s" % (len(wrong), "\n".join(wrong[:12])))
                self.assertGreater(found, 190)
                self.assertGreater(exact, 120)

    # how a function is fetched by its name, how it is called at the end of the way, and one that is fetched and called right away
    FETCHED = {
        "python.txt": ("getattr(__import__('builtins'), %s)", "(%s)(x)", "first = getattr(__import__('builtins'), ('ev'+'al'))\nfirst('1')\n"),
        "javascript.txt": ("globalThis[%s]", "(%s)(x)", "const first = globalThis[('ev'+'al')];\nfirst('1');\n"),
        "ruby.txt": ("method((%s).to_sym)", "(%s).call(x)", "first = method(('ev'+'al').to_sym)\nfirst.call('1')\n"),
    }

    # and the same for a module that has such a function. The ways that only a text can go: what they do to a module stops the program
    MODULES = {
        "python.txt": ("__import__(%s)", "(%s).system(x)", "import os as first\nfirst.system('1')\n", "('o'+'s')", "('js'+'on')", {"environ get", "fileinput"}),
        "javascript.txt": ("require(%s)", "(%s).exec(x)", "const first = require(('child_'+'process'));\nfirst.exec('1' + y);\n", "('child_'+'process')", "('pa'+'th')", {"location.hash", "Intl"}),
        "ruby.txt": ("Object.const_get(%s)", "(%s).eval(x)", "first = Kernel\nfirst.eval('1')\n", "('Ker'+'nel')", "('Compar'+'able')", {"to_sym", "Comparable (hidden)", "StringIO read"}),
    }

    def test_the_function_itself_goes_that_way(self):
        """Where a way is not followed, the function is told of where it is fetched: and that another one is called for all to see changes nothing"""
        self.on_the_way({file: (*self.FETCHED[file], bad, good, set()) for file, _, _, _, _, bad, good in LANGUAGES if file in self.FETCHED})        # (in PHP the name is the function)

    def test_a_module_goes_that_way(self):
        self.on_the_way(self.MODULES)

    def test_one_that_is_written_plainly_does_not_hide_another(self):
        """A function is fetched by a hidden name and seen to go nowhere, and the same one, written as it is, goes each of the ways: whoever accepts what
        is told of the second one has not been told of the first"""
        plain = {"python.txt": "eval", "javascript.txt": "globalThis.eval", "ruby.txt": "method(:eval)"}
        for file, name, _, _, rule, bad, _ in LANGUAGES[:3]:
            fetched, call, _ = self.FETCHED[file]
            silent, asked = [], 0
            for title, text in ways(file):
                if re.search(r"\bNAME\b", text):
                    program = "hidden = %s\n" % (fetched % bad) + re.sub(r"\bNAME\b", lambda _: plain[file], with_calls(text, call))
                    found = jh_rules.scan_sources([jh_core.source_from_text(name, name, program)]).findings
                    silent += [title] * ((rule, 1) not in {(f.rule, f.line) for f in found})
                    asked += 1
            with self.subTest(language=file):
                self.assertEqual(silent, [])
                self.assertGreater(asked, 150)

    def on_the_way(self, these):
        for file, name in ((one[0], one[1]) for one in LANGUAGES if one[0] in these):
            fetched, call, seen, bad, good, stops = these[file]
            asked, wrong = 0, []
            for title, text in ways(file):
                text = with_calls(text, call)
                if not re.search(r"\bNAME\b", text) or title in stops:
                    continue
                for before, said in (("", bad), (seen, bad), ("", good)):
                    program = before + re.sub(r"\bNAME\b", lambda _: fetched % said, text)
                    result = jh_rules.scan_sources([jh_core.source_from_text(name, name, program)])
                    if any(f.rule in ("JH102", "JH103") and f.line > before.count("\n") for f in result.findings) is not (said == bad):
                        wrong.append("%s, %s, %s: %s\n%s" % (title, said, bool(before), [f.rule for f in result.findings], program))
                    asked += 1
            with self.subTest(language=file):
                self.assertEqual(wrong, [], "%d:\n%s" % (len(wrong), "\n".join(wrong[:12])))
                self.assertGreater(asked, 500)


if __name__ == "__main__":
    unittest.main()
