"""The time to read a line grows in step with its length.

A repository can hold a line of any length, written to be slow to read. Two kinds of cost are held to here:

- masking: redact_secrets and the readers behind it. A line is masked at rising lengths, each four times the last,
  in processor time: a step should cost at most seven times the one before (four times is linear, sixteen
  quadratic), two steps in a row may not cost more, and no step takes more than ten seconds;
- finding: every pattern of every rule is searched on long lines of one repeated word. Until 4.23.2 two patterns of
  JH101 and the mask's copy of them read a line of parts joined by '-' or '_' (a-b-c-...) again from every part, so
  a file with one such line of 150,000 characters took minutes to scan. STILL_SLOW lists what is not fixed, as
  references/connectivity.md does."""
import gc
import os
import re
import shutil
import tempfile
import time
import unittest

import _util
from _util import run_cli
import jh_core
import jh_graph as G
import jh_rules

# names as long as a reader takes them (jh_core.MAX_NAME_CHARS), and one character longer: each reader gives up on
# such a name once, where the name starts, and never again from inside it
_N = jh_core.MAX_NAME_CHARS
LONG_NAMES = (
    ("a" * (_N - 1) + " ", 3000), ("a" * (_N + 1) + " ", 3000), ("A" * _N + "=", 3000), ("a" * (_N + 1) + "=", 3000),
    ("x" * (_N - 5) + "_pass ", 3000), ("x" * _N + "_pass=", 3000), ("a." * (_N // 2) + " ", 3000),
    ('"' + "a" * _N, 3000), ("<" + "a" * _N, 3000), ("--" + "a" * _N + " ", 3000), ("name: " + "a" * _N, 3000),
    ("a" * _N + "(", 3000), ("a" * _N + " ?: ", 3000), ("ENV " + "a" * _N, 3000), ("a_pass" * 43 + " x ", 3000),
)
# what a name holds: brackets, references and templates that open and never close, or close late
HELD = (
    ("a_pass = [", 60000), ("a_pass = ['x', ", 40000), ("tokens = [", 60000), ("a_pass: ${x:", 50000),
    ("a_pass: ${x:${y:", 30000), ("a_pass: {{ ", 50000), ("a_pass: {{ default ", 30000), ("a_pass = {'a': ", 40000),
    ("a_pass = [" + "x" * 390, 1500), ("a_pass = ((((", 40000), ("a_pass: ${" + "x" * 250 + ":", 2500),
    ("a_pass = ['" + "x" * 30 + "', ", 20000), ("tokens: [" + "x1" * 8 + ", ", 30000),
)
# a unit, and how many times it is repeated for the whole line
LINES = (
    ("password: a = ", 60000), ("curl -u a:b -p x ", 50000), ("DB_PASS=" + "x" * 30 + " ", 20000),
    ('setPassword("', 60000), ('"db_pass", "', 70000), ("--api-key ", 80000), ("a_pass", 130000), ("a1", 400000),
    ("y", 800000), ("'db_pass' => '", 60000), ("pwd = '", 30000), ('password="', 30000), ("key = '", 100000),
    ('login("a", ', 70000), ('password "', 80000), ("<password>", 80000), ("name: DB_PASS value: ", 40000),
    ("a_pass x ", 90000), ("DB_PASS ?: '", 60000), ("jwt.sign(a, '", 60000), ('curl -u "', 80000), ("login(", 130000),
    ("${a_pass:-", 80000), ("${a_pw:-" * 8 + "}" * 8 + " ", 10000), ("x://a:${b c", 70000),
    ("postgres://a:${b c}@d ", 30000), ("AKIA", 200000), ("ghp_", 200000), ("xoxb-", 150000), ("sk-", 250000),
    ("a-", 300000), ("A_", 300000), ("a_b-", 150000), ("name: DB_PASS ", 60000), ("\n  password x", 60000),
    ("x" + " " * 500, 1500), (" ", 700000), ("auth=", 40000), ("key:", 50000), ("?token=", 100000),
    ("POSTGRES_PASSWORD", 50000), ("txtPasswordPwd", 50000), ("Set(aPassword", 50000),
) + LONG_NAMES + HELD
# long lines of one repeated word, for the rule patterns
WORDS = ("xoxb-", "sk-", "a-", "a_", "a.", "a ", "a1", "ab-cd_", "A-", "a/", "a:", "a=", "a,", "x-y ", "-", "_",
         '"a" ', "a.b ", "(", "a(", " ", "\t", " \t", "- ", " - ", "  a", "a  ", ": ", "= ", "a = ", '"', "'", "`",
         '" ', "\\", "<", "<a ", "{", "}", "[", "$", "${", "$(", "#", "# ", "//", "@", "a@", "%", "&", "|", ";", ", ",
         ".", "./", "0", "0x", "9 ", "A", "aA", "Aa1_", "import a, ", "a b ", "a: b, ", "a=b&", 'a b="c" ',
         "http://a/", "https://a.b/c ", "curl ", "| bash ", "sudo ", "rm -rf ", "eval(", "exec(", "SELECT a FROM b ",
         "password", "token ", "key ")
# Not fixed in 4.23.2 (references/connectivity.md, "Not covered"): a rule whose pattern starts at a word and then
# reads the rest of the line is read again from every repeat of that word.
STILL_SLOW = (("JH104", "exec("), ("JH104", "SELECT a FROM b "), ("JH105", "curl "), ("JH111", "curl "))


def processor_time(call, *args):
    started = time.process_time()
    call(*args)
    return time.process_time() - started


class TimeGrowsWithLength(unittest.TestCase):
    def setUp(self):
        self.gc_was_on = gc.isenabled()
        gc.disable()

    def tearDown(self):
        if self.gc_was_on:
            gc.enable()

    def in_step(self, call, unit, count):
        """Reads unit repeated count/64, count/16, count/4 and count times. A step is out of step when it costs
        more than seven times the step before it; the reading fails at the second such step in a row, or when
        any step takes over ten seconds. One step out of step is allowed: a reader that looks a bounded distance
        ahead from every name (4,096 characters for an unquoted value) costs more per character on a short line
        than on a long one, and then grows in step. A slow reading is found on a short line, in seconds. A step
        is read twice before it counts, because a single reading can be out of step on a busy machine."""
        before, out_before = None, False
        for part in (64, 16, 4, 1):
            took = processor_time(call, unit * max(1, count // part))
            self.assertLess(took, 10.0, "%r x %d took %.1fs" % (unit[:14], count // part, took))
            if before is not None and took >= 7 * max(before, 0.02):
                took = min(took, processor_time(call, unit * max(1, count // part)))
            out_of_step = before is not None and took >= 7 * max(before, 0.02)
            self.assertFalse(out_of_step and out_before, "%r x %d took %.2fs, a quarter of it %.2fs, and the step "
                             "before was out of step too" % (unit[:14], count // part, took, before or 0.0))
            before, out_before = took, out_of_step

    def test_masking_a_long_hostile_line(self):
        for unit, count in LINES:
            self.in_step(lambda text: jh_core.redact_secrets(text), unit, count)
            self.in_step(lambda text: jh_core.redact_secrets(text, True), unit, count)

    def test_a_map_snippet_of_a_long_hostile_line(self):
        for unit, count in (("a-", 300000), ("postgres://a:${b c}@d ", 30000), ("a_pass x ", 90000), ("x://a:", 100000),
                            ("a.", 300000), ("x.y.z-", 100000), ("a.b@c.", 100000), ("a@", 300000)):
            self.in_step(lambda text: G.sanitize_text(text, 160, True, True), unit, count)

    def test_a_value_line_read_with_the_name_line_above_it(self):
        self.in_step(lambda text: jh_core.mask_value_under_name(text + "value: x", text + "- name: DB_PASSWORD"), " ", 400000)
        self.in_step(lambda text: jh_core.mask_value_under_name(text, text), "\t", 400000)
        self.in_step(lambda text: jh_core.mask_value_under_name("value: " + text, "- name: DB_PASSWORD"),
                     "x" + " " * 2000, 500)

    def test_every_rule_pattern_on_long_lines_of_one_word(self):
        """A pattern is slow when a line of 24,000 characters takes over half a second and more than seven times a
        line of 6,000. Half a second is far above what any pattern that reads a line once needs on a slow
        machine, and far below the seconds a pattern takes that reads it again from every word."""
        patterns = {}
        for rule in jh_rules.RULES:
            for pattern in rule.patterns or ():
                patterns.setdefault(pattern, rule.id)
        self.assertGreater(len(patterns), 100)
        for pattern, rule_id in patterns.items():
            compiled = re.compile(pattern)
            for word in WORDS:
                if (rule_id, word) in STILL_SLOW:
                    continue
                short, long_ = word * (6000 // len(word)), word * (24000 // len(word))
                for attempt in (1, 2):
                    a, b = processor_time(compiled.search, short), processor_time(compiled.search, long_)
                    if not (b > 0.5 and b > 7 * max(a, 0.002)):
                        break
                self.assertFalse(b > 0.5 and b > 7 * max(a, 0.002),
                                 "%s: %r x %d took %.2fs (a quarter of it %.3fs): %s"
                                 % (rule_id, word, 24000 // len(word), b, a, pattern[:60]))

    def test_a_name_has_at_most_sixteen_parts_before_the_word_that_marks_it(self):
        """The limit that keeps those patterns linear changes nothing for a name anyone writes."""
        self.assertEqual(jh_core.MAX_NAME_PARTS, 16)
        value = "Zq7x" + "K2mPw9" + "Lr4TnB"
        for parts in (0, 1, 5, 16):
            name = "p_" * parts + "api_key"
            self.assertEqual(jh_core.redact_secrets('%s = "%s"' % (name, value)), '%s = "***REDACTED***"' % name)
            self.assertTrue(jh_core.holds_credential('%s = "%s"' % (name, value)), name)


class AScanOfALongHostileLine(unittest.TestCase):
    """End to end: a line of 150,000 characters of parts joined by '-' or '_', beside a finding."""

    def test_it_takes_seconds(self):
        tmp = tempfile.mkdtemp(prefix="jh-long-line-")
        try:
            root = os.path.join(tmp, "repo")
            os.makedirs(root)
            with open(os.path.join(root, "app.js"), "w", encoding="utf-8") as fh:
                fh.write("const x = 1;\neval(userInput); // " + "ab-" * 50000 + "\nconst y = 2;\n")
            with open(os.path.join(root, "notes.py"), "w", encoding="utf-8") as fh:
                fh.write("import os\nos.system(cmd)  # " + "A_" * 75000 + "\n")
            with open(os.path.join(root, "compose.yml"), "w", encoding="utf-8") as fh:
                fh.write("services:\n  app:\n" + "\t" * 150000 + "\n    image: example/app:latest\n")
            started = sum(os.times()[:4])       # (processor time, that of the scan too)
            r = run_cli("scan", root, "--json")
            took = sum(os.times()[:4]) - started
            self.assertIn(r.returncode, (0, 1), r.stderr[-300:])
            self.assertIn('"JH102"', r.stdout)
            self.assertLess(took, 60.0, "the scan took %.0fs" % took)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
