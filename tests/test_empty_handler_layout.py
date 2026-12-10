"""JH201 reads an empty catch block however its braces are laid out: on the catch line (`catch (X) {` then `}`), or
on lines of their own, as C# and much Java, PHP and C++ write it. A C# exception filter that passes the caught
exception into a call has handed the error on, in either layout. Invented text only."""
import unittest

import _util  # noqa: F401  (puts scripts/ on the path)
from jh_checks import AUTHOR_SAYS_NOTE
from jh_core import source_from_text
from jh_rules import ScanOptions, scan_sources


def found(name, text):
    """(line, severity) of each JH201 finding on one invented file."""
    sf = source_from_text(name, "/fixture/" + name, text)
    return sorted((f.line, f.severity) for f in scan_sources([sf], ScanOptions(rule_ids={"JH201"})).findings)


def messages(name, text):
    sf = source_from_text(name, "/fixture/" + name, text)
    return [f.message for f in scan_sources([sf], ScanOptions(rule_ids={"JH201"})).findings]


def cs(handler, body="            Refresh();\n"):
    """A C# method whose try block holds `body` and is followed by `handler`."""
    return ("public class Sync\n{\n    public void Run()\n    {\n        try\n        {\n" + body +
            "        }\n" + handler + "    }\n}\n")


class BracesOnTheirOwnLines(unittest.TestCase):

    def test_typed_catch(self):
        self.assertEqual(found("src/Sync.cs", cs("        catch (Exception)\n        {\n        }\n")), [(9, "minor")])

    def test_bare_catch(self):
        self.assertEqual(found("src/Sync.cs", cs("        catch\n        {\n        }\n")), [(9, "minor")])

    def test_named_exception_unused(self):
        self.assertEqual(found("src/Sync.cs", cs("        catch (Exception ex)\n        {\n        }\n")),
                         [(9, "minor")])

    def test_both_braces_on_the_next_line(self):
        self.assertEqual(found("src/Sync.cs", cs("        catch (IOException)\n        { }\n")), [(9, "minor")])

    def test_blank_lines_between(self):
        self.assertEqual(found("src/Sync.cs", cs("        catch (Exception)\n\n        {\n\n        }\n")),
                         [(9, "minor")])

    def test_a_comment_alone_is_kept_and_labelled(self):
        text = cs("        catch (Exception)\n        {\n            // the next tick retries\n        }\n")
        self.assertEqual(found("src/Sync.cs", text), [(9, "minor")])
        self.assertIn(AUTHOR_SAYS_NOTE, messages("src/Sync.cs", text)[0])

    def test_what_failed_decides_the_level(self):
        text = cs("        catch (Exception)\n        {\n        }\n", body="            _db.SaveChanges();\n")
        self.assertEqual(found("src/Sync.cs", text), [(9, "major")])

    def test_a_handler_that_does_something_is_not_reported(self):
        self.assertEqual(found("src/Sync.cs", cs("        catch (Exception ex)\n        {\n"
                                                 "            _log.LogError(ex, \"sync\");\n        }\n")), [])

    def test_a_block_left_open_is_not_reported(self):
        self.assertEqual(found("src/Sync.cs", cs("        catch (Exception)\n        {\n            Retry();\n"
                                                 "        }\n")), [])

    def test_no_block_after_the_clause_is_not_reported(self):
        self.assertEqual(found("src/Sync.cs", cs("        catch (Exception)\n            Retry();\n")), [])

    def test_java_and_php(self):
        java = ("class Loader {\n    void load() {\n        try {\n            read();\n        }\n"
                "        catch (IOException e)\n        {\n        }\n    }\n}\n")
        self.assertEqual(found("src/main/java/a/Loader.java", java), [(6, "minor")])
        php = ("<?php\nfunction load() {\n    try {\n        read_all();\n    }\n    catch (Exception $e)\n    {\n"
               "    }\n}\n")
        self.assertEqual(found("src/load.php", php), [(6, "minor")])

    def test_closing_brace_on_the_catch_line(self):
        java = ("class Loader {\n    void load() {\n        try {\n            read();\n        } catch (IOException e)\n"
                "        {\n        }\n    }\n}\n")
        self.assertEqual(found("src/main/java/a/Loader.java", java), [(5, "minor")])


class ExceptionFilters(unittest.TestCase):

    def test_a_filter_that_only_tests_the_type_is_still_empty(self):
        self.assertEqual(found("src/Sync.cs", cs("        catch (Exception ex) when (ex is IOException)\n"
                                                 "        {\n        }\n")), [(9, "minor")])

    def test_a_filter_that_passes_the_exception_on(self):
        self.assertEqual(found("src/Sync.cs", cs("        catch (Exception ex) when (LogAndContinue(ex))\n"
                                                 "        {\n        }\n")), [])
        self.assertEqual(found("src/Sync.cs", cs("        catch (Exception ex) when (_log.Record(\"sync\", ex))"
                                                 " { }\n")), [])

    def test_a_call_that_does_not_take_the_exception_hands_nothing_on(self):
        self.assertEqual(found("src/Sync.cs", cs("        catch (Exception ex) when (IsRetryable(attempt))\n"
                                                 "        {\n        }\n")), [(9, "minor")])

    def test_a_filter_naming_another_variable(self):
        self.assertEqual(found("src/Sync.cs", cs("        catch (Exception ex) when (Check(exit))\n"
                                                 "        {\n        }\n")), [(9, "minor")])


if __name__ == "__main__":
    unittest.main()
