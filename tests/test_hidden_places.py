"""Whatever is reported where it is written plainly is reported where the program puts it together out of parts, at every kind of place
(tests/hidden_places.py). And what is written once and used below is told of once."""
import unittest

import _util  # noqa: F401  (puts the scripts on the path)
import hidden_places
import jh_core
import jh_rules


def lines_of(name, text, rule):
    """The lines at which the rule reports something, and whether the file is named as one that was not read in full"""
    result = jh_rules.scan_sources([jh_core.source_from_text(name, name, text)])
    return [f.line for f in result.findings if f.rule == rule], "checks_failed" in result.set_aside


class HiddenPlaces(unittest.TestCase):
    def reported(self, cases, at_least):
        missed, asked = [], 0
        for what, name, text, rule, expected in cases:
            lines, named = lines_of(name, text, rule)
            asked += 1
            if named:
                missed.append("%s: not read in full" % what)
            elif expected is True or expected is False:
                if bool(lines) is not expected:
                    missed.append("%s: %s" % (what, lines))
            elif expected not in lines:
                missed.append("%s: %s, not %d" % (what, lines, expected))
        self.assertEqual(missed, [], "%d of %d:\n%s" % (len(missed), asked, "\n".join(missed[:25])))
        self.assertGreaterEqual(asked, at_least)

    def test_in_the_words_of_a_shell_command(self):
        self.reported(hidden_places.in_shell(), 432)

    def test_in_the_files_of_other_tools(self):
        self.reported(hidden_places.of_tools(), 430)

    def test_in_a_makefile(self):
        self.reported(hidden_places.of_make(), 280)

    def test_a_piece_of_the_script_in_a_value_of_the_format(self):
        self.reported(hidden_places.in_references(), 270)

    def test_keys_and_passwords(self):
        self.reported(hidden_places.keys(), 84)

    def test_in_a_long_list_of_a_workflow(self):
        self.reported(hidden_places.of_lists(), 63)

    def test_a_longer_list_is_read_or_the_file_is_named(self):
        for n in (65, 120, 400):
            values = ["tool%d" % i for i in range(n)]
            values[-1] = "cu"
            name, text = ".github/workflows/a.yml", next(
                text.replace("tool0, cu, tool2", ", ".join(values)) for what, _, text, _, _ in hidden_places.of_lists() if what == "list 1 of 3")
            with self.subTest(values=n):
                lines, named = lines_of(name, text, "JH111")
                self.assertTrue(lines or named)

    def test_where_the_same_stands_elsewhere_in_the_file(self):
        self.reported(hidden_places.with_the_same_elsewhere(), 144)
        self.reported(hidden_places.with_the_same_elsewhere_in_a_program(), 185)

    def test_a_piece_at_a_place_that_nobody_knows(self):
        self.reported(hidden_places.at_unknown_places(), 360)

    def test_a_script_inside_of_a_script(self):
        self.reported(hidden_places.scripts_in_scripts(), 672)

    def test_what_is_used_below_is_told_of_once(self):
        odd = []
        for what, name, text, rule, (line, once) in hidden_places.used_below():
            lines, _ = lines_of(name, text, rule)
            if lines != [line] if once else not set(lines) - {line}:
                odd.append("%s: %s, written at %d" % (what, lines, line))
        self.assertEqual(odd, [])

    def as_plainly(self, some, least):
        """Where the rule tells of the command as it is written plainly, it does when it is put together; and only there"""
        odd, asked = [], 0
        for what, name, plain, others, rule in some:
            wanted = bool(lines_of(name, plain, rule)[0])
            for text in others:
                asked += 1
                lines, named = lines_of(name, text, rule)
                if bool(lines) is not wanted or named:
                    odd.append("%s: %s, plainly %s" % (what, lines, wanted))
        self.assertEqual(odd, [], "%d of %d:\n%s" % (len(odd), asked, "\n".join(odd[:25])))
        self.assertGreater(asked, least)

    def test_what_is_printed_and_what_is_run_are_told_apart_as_in_a_plain_script(self):
        self.as_plainly(hidden_places.printed_or_run(), 1650)

    def test_in_each_place_of_a_substitution(self):
        self.as_plainly(hidden_places.substituted(), 1180)

    def test_an_echo_of_it_elsewhere_takes_nothing_away(self):
        self.reported(hidden_places.run_here_and_printed_there(), 560)

    def test_in_every_branch_of_a_script(self):
        self.reported(hidden_places.in_branches(), 575)

    def test_in_every_kind_of_text_of_toml(self):
        self.reported(hidden_places.in_toml(), 88)

    def test_none_and_true_as_a_name_or_a_place(self):
        for some, expected in ((hidden_places.HARMLESS, False), (hidden_places.CALLED, True)):
            for what, text in some.items():
                with self.subTest(what=what, program=text):
                    result = jh_rules.scan_sources([jh_core.source_from_text("a.py", "a.py", text)])
                    self.assertEqual(bool(result.findings), expected, [f.rule for f in result.findings])


if __name__ == "__main__":
    unittest.main()
