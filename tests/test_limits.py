"""Every limit of our own readers, made very low: what is hidden is told of all the same, or the file is named as not read in full. A limit that only cuts
something off would be a place to hide in. And what a shell script comes to is never something else because of a limit: only less is known of it."""
import collections
import re
import unittest

import _util  # noqa: F401  (puts the scripts on the path)
import jh_core
import jh_filters
import jh_layout
import jh_refs
import jh_rules
import jh_runsh
import jh_sed
import jh_shell
import jh_tree
import test_hidden_files
import test_shell_answers
import test_shell_scripts
import test_ways
from _judges import OnAMachine, fits, known

MODULES = (jh_shell, jh_runsh, jh_filters, jh_refs, jh_sed, jh_tree, jh_layout)
# the module, the name of the limit, what it is here, and how many of the forms may be told of only by naming the file
LIMITS = ((jh_shell, "_MOST_WORDS", 2, 10), (jh_shell, "_DEEP", 1, 60), (jh_shell, "_FAR", 1, 12), (jh_shell, "_MOST_STEPS", 1000, 12), (jh_shell, "RUN_STEPS", 100, 40),
          (jh_shell, "_PART_STEPS", 20, 0), (jh_shell, "MOST_GIVEN", 1, 2), (jh_shell, "LONGEST", 60, 12), (jh_runsh, "_DEEPEST", 2, 75), (jh_runsh, "_TURNS", 1, 16),
          (jh_runsh, "_TURNS", 3, 16), (jh_runsh, "_FEW_TURNS", 1, 0), (jh_runsh, "_LOOP_STEPS", 5, 18), (jh_runsh, "_FILES", 0, 4), (jh_refs, "MOST_TEXTS", 1, 2),
          (jh_refs, "MOST_DEEP", 1, 20), (jh_refs, "MOST_STEPS", 1, 35), (jh_sed, "MOST_STEPS", 2, 0), (jh_sed, "MOST_LINES", 0, 0), (jh_sed, "MOST_COST", 10, 0),
          (jh_shell, "_MOST", 1, 0), (jh_shell, "_MOST_WAYS", 1, 0), (jh_runsh, "_CALLS", 1, 16), (jh_runsh, "_ASKED_AGAIN", 1, 0), (jh_runsh, "_KEPT_FILES", 0, 0),
          (jh_runsh, "_CHOICES", 1, 0), (jh_tree, "_DEEPEST", 1, 40), (jh_tree, "_MOST_LINKS", 0, 0), (jh_layout, "MOST_SAID", 200, 10))


class Limits(OnAMachine, unittest.TestCase):
    def low(self, module, name, value):
        was = getattr(module, name)
        for one in MODULES:                                         # (some of them have it from another)
            if vars(one).get(name) == was:
                setattr(one, name, value)
                self.addCleanup(setattr, one, name, was)

    def test_what_is_hidden_is_told_of_or_the_file_is_named(self):
        rows = [(line, what) for part, what, line in test_hidden_files.forms() if part == "hidden" and "JH" in what]
        files = [(name, text, what) for name, what, text in test_hidden_files.files() if "JH" in what]
        for module, name, value, most in LIMITS:
            with self.subTest(limit=name, value=value):
                self.doCleanups()
                self.low(module, name, value)
                named, lost = 0, []
                some = [(*test_hidden_files.script(line.replace("\\n", "\n")), what) for line, what in rows[::2]]
                for file, text, what in some + files[::3]:
                    rules, is_named = test_hidden_files.told(file, text)
                    missing = set(re.findall(r"JH\d+", what.split("/")[0])) - {rule for rule, _ in rules}
                    named += bool(missing) and is_named
                    if missing and not is_named:
                        lost.append((file, text))
                self.assertEqual(lost, [], "%d, such as %r" % (len(lost), lost[:3]))
                self.assertLessEqual(named, most)

    def test_a_limit_makes_nothing_up(self):
        for name, value, most in (("_TURNS", 1, 5), ("_TURNS", 2, 1), ("_LOOP_STEPS", 5, 7), ("_FEW_TURNS", 1, 0), ("_CALLS", 1, 0), ("_DEEPEST", 1, 0)):
            with self.subTest(limit=name, value=value):
                self.doCleanups()
                self.setUp()
                self.on("bash")
                self.low(jh_runsh, name, value)
                count, wrong = collections.Counter(), []
                for number, script, answers in test_shell_answers.scripts():
                    if not answers["bash"] or number % 2 and "for " not in script and "while " not in script:
                        continue
                    reader = self.runs("bash", script + "\n")
                    held = known(reader)
                    for n, said in answers["bash"].items():
                        have = held.get(n.lstrip("~"), set())
                        right = have and all(fits(one, have) for one in said)
                        count["right" if right else "named" if reader.count[1] else "wrong"] += 1
                        if not right and not reader.count[1]:
                            wrong.append((script, n, said, sorted(have)))
                self.assertLessEqual(len(wrong), most, wrong[:5])   # (where the limit comes with the last turn: it takes one more turn for possible)
                self.assertGreater(count["right"], 2000)

    def test_what_lies_behind_a_limit_is_unknown_and_not_missing(self):
        """Files, folders and what is found in them: one file more than is followed is not one that is not there"""
        some = [(script, answers["bash"]) for number, script, answers in test_shell_scripts.scripts()
                if answers["bash"] and (number % 40 == 0 or re.search(r"mkdir|find |install|ln |rm|\bmv ", script) is not None)]
        for module, name, value in ((jh_runsh, "_FILES", 1), (jh_runsh, "_FILES", 2), (jh_tree, "_DEEPEST", 1), (jh_runsh, "_FEW_TURNS", 1), (jh_runsh, "_CALLS", 1)):
            with self.subTest(limit=name, value=value):
                self.doCleanups()
                self.setUp()
                self.on("bash")
                self.low(module, name, value)
                right, wrong = 0, []
                for script, answers in some:
                    reader = self.runs("bash", script + "\n")
                    held = known(reader)
                    if all(fits(one, held.get(n.lstrip("~"), set())) for n, said in answers.items() for one in said):
                        right += 1
                    elif not reader.count[1]:
                        wrong.append((script, answers, sorted(held.items())))
                self.assertEqual(wrong, [], "%d, such as %r" % (len(wrong), wrong[:2]))
                self.assertGreater(right, 500)

    def test_a_statement_that_takes_a_run_long_hides_nothing_behind_it(self):
        """Ways that only a run through the program knows (tests/ways), behind something else that takes more steps than there are"""
        heavy = {
            "python.txt": ("for i_ in range(1000000):\n    pass\n", "l_ = [k_ for k_ in range(1000000)]\n", "l_ = sum(k_ for k_ in range(1000000))\n",
                           "def h_(n):\n    return n if n < 2 else h_(n - 1) + h_(n - 2)\nl_ = h_(27)\n", "l_ = sorted(range(1000000), key=lambda k_: -k_)\n",
                           "def h_():\n    l_ = [k_ for k_ in range(1000000)]\n    return len(l_)\nl_ = h_()\n", "l_ = [0] * 15000\nl_ += [1] * 15000\n",
                           "a_ = [k_ for k_ in range(1000000)]\nb_ = [k_ for k_ in range(1000000)]\nc_ = [k_ for k_ in range(1000000)]\n"),
            "javascript.txt": ("for (let i_ = 0; i_ < 1000000; i_++) {}\n", "const l_ = Array.from({length: 1000000}, (_, k) => k);\n",
                               "function h_(n) { return n < 2 ? n : h_(n - 1) + h_(n - 2); }\nconst l_ = h_(27);\n"),
            "ruby.txt": ("1000000.times { |i_| i_ }\n", "l_ = (0..1000000).to_a\n", "def h_(n)\n  n < 2 ? n : h_(n - 1) + h_(n - 2)\nend\nl_ = h_(27)\n",
                         "l_ = (1..Float::INFINITY).lazy.map { |k_| k_ * 2 }.select { |k_| k_ > 100000 }.first(2)\n"),
            "php.txt": ("for ($i_ = 0; $i_ < 1000000; $i_++) {}\n", "$l_ = range(0, 1000000);\n", "function h_($n) { return $n < 2 ? $n : h_($n - 1) + h_($n - 2); }\n$l_ = h_(27);\n")}
        only = {"python.txt": ("type name", "keyword name", "class name", "class doc", "doc of its class"), "ruby.txt": ("method_missing",), "php.txt": ("reference item", "__get key")}
        asked = 0
        for file, name, before, call, rule, bad, _ in test_ways.LANGUAGES:
            ways = [(title, text) for title, text in test_ways.ways(file) if title in only.get(file, ()) or file not in only]
            for title, text in ways if file in only else ways[::40]:
                for first in heavy[file]:
                    program = before + first + re.sub(r"\bNAME\b", lambda _: bad, test_ways.with_calls(text, call))
                    result = jh_rules.scan_sources([jh_core.source_from_text(name, name, program)])
                    asked += 1
                    with self.subTest(way=title, first=first):
                        self.assertIn(rule, {f.rule for f in result.findings})
        self.assertGreater(asked, 60)


if __name__ == "__main__":
    unittest.main()
