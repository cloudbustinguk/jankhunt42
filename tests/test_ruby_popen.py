"""JH103 in Ruby: IO.popen given an argument array runs the program itself, with no shell, and is not reported; a
command string, or a name that may hold one, still is."""
import unittest

import _util  # noqa: F401  (puts scripts/ on the path)
from jh_core import source_from_text
from jh_rules import ScanOptions, scan_sources


def found(text, name="lib/runner.rb"):
    sf = source_from_text(name, "/fixture/" + name, text)
    return [(f.line, f.severity) for f in scan_sources([sf], ScanOptions(rule_ids={"JH103"})).findings
            if f.rule == "JH103"]


class ArgumentArray(unittest.TestCase):
    def test_an_array_literal_is_not_reported(self):
        self.assertEqual(found("def lines(path)\n  IO.popen([\"wc\", \"-l\", path]) { |out| out.read.to_i }\nend\n"), [])

    def test_a_word_array_is_not_reported(self):
        self.assertEqual(found("def status\n  IO.popen(%w[git status], &:read)\nend\n"), [])

    def test_an_array_after_the_environment_is_not_reported(self):
        self.assertEqual(found("def run(env, *args)\n"
                               "  IO.popen(env, [RbConfig.ruby, SCRIPT, *args], err: [:child, :out], &:read)\nend\n"), [])

    def test_an_array_after_a_built_environment_over_two_lines_is_not_reported(self):
        self.assertEqual(found("def run(env, *args)\n  out = IO.popen(base.merge(env), [RbConfig.ruby, SCRIPT, *args],\n"
                               "                 err: [:child, :out], &:read)\nend\n"), [])

    def test_a_name_assigned_only_arrays_is_not_reported(self):
        self.assertEqual(found("def log(ref)\n  cmd = [\"git\", \"log\", ref]\n  cmd += [\"--oneline\"]\n"
                               "  IO.popen(cmd, &:read)\nend\n"), [])

    def test_a_name_assigned_only_arrays_after_the_environment_is_not_reported(self):
        self.assertEqual(found("def run(env, *args)\n  full = [RbConfig.ruby, SCRIPT, *args]\n"
                               "  IO.popen(env, full, err: [:child, :out], &:read)\nend\n"), [])


class CommandString(unittest.TestCase):
    def test_a_string_with_a_value_in_it_is_major(self):
        self.assertEqual(found("def list(dir)\n  IO.popen(\"ls #{dir}\")\nend\n"), [(2, "major")])

    def test_a_fixed_string_is_minor(self):
        self.assertEqual(found("def list\n  IO.popen(\"ls\")\nend\n"), [(2, "minor")])

    def test_a_name_assigned_a_string_is_reported(self):
        self.assertEqual(found("def list(dir)\n  cmd = \"ls #{dir}\"\n  IO.popen(cmd, err: [:child, :out])\nend\n"),
                         [(3, "major")])

    def test_a_parameter_is_reported(self):
        self.assertEqual(found("def run(cmd)\n  IO.popen(cmd)\nend\n"), [(2, "major")])

    def test_an_array_assigned_in_another_method_is_not_read(self):
        self.assertEqual(found("def build\n  cmd = [\"ls\"]\nend\n\ndef run\n  IO.popen(cmd)\nend\n"), [(6, "major")])

    def test_a_string_assigned_later_in_a_loop_is_reported(self):
        self.assertEqual(found("def run(dir)\n  cmd = [\"ls\", dir]\n  3.times do\n    IO.popen(cmd)\n"
                               "    cmd = \"ls #{dir}\"\n  end\nend\n"), [(4, "major")])

    def test_a_block_parameter_of_the_same_name_is_reported(self):
        self.assertEqual(found("def run(items)\n  cmd = [\"ls\"]\n  items.each do |cmd|\n    IO.popen(cmd)\n  end\nend\n"),
                         [(4, "major")])

    def test_a_multiple_assignment_of_the_name_is_reported(self):
        self.assertEqual(found("def run(x)\n  cmd = [\"ls\"]\n  cmd, mode = build(x)\n  IO.popen(cmd, mode)\nend\n"),
                         [(4, "major")])


if __name__ == "__main__":
    unittest.main()
