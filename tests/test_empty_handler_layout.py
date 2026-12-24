"""JH201 reads an empty catch block however its braces are laid out: on the catch line (`catch (X) {` then `}`), or
on lines of their own, as C# and much Java, PHP and C++ write it. A C# exception filter that passes the caught
exception into a call has handed the error on, in either layout. Go, which has no catch, is read for an error
checked and then dropped, and a recovered panic dropped. Invented text only."""
import unittest

import _util
from jh_checks import AUTHOR_SAYS_NOTE, GO_ERR_DROPPED, GO_PANIC_DROPPED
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


class CsharpCatchAloneOn(unittest.TestCase):
    """C#'s brace-below empty catch is withdrawn (CSHARP_CATCH_ALONE_JH201): switched on here, so the code stays tested."""

    def setUp(self):
        import jh_checks
        was, jh_checks.CSHARP_CATCH_ALONE_JH201 = jh_checks.CSHARP_CATCH_ALONE_JH201, True
        self.addCleanup(setattr, jh_checks, "CSHARP_CATCH_ALONE_JH201", was)
        # these tests use narrow catches too, withdrawn on 11 December (CSHARP_NARROW_JH201)
        narrow, jh_checks.CSHARP_NARROW_JH201 = jh_checks.CSHARP_NARROW_JH201, True
        self.addCleanup(setattr, jh_checks, "CSHARP_NARROW_JH201", narrow)


class BracesOnTheirOwnLines(CsharpCatchAloneOn):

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


class ExceptionFilters(CsharpCatchAloneOn):

    def test_a_filter_that_only_tests_the_type_is_still_empty(self):
        self.assertEqual(found("src/Sync.cs", cs("        catch (Exception ex) when (ex is IOException)\n"
                                                 "        {\n        }\n")), [(9, "minor")])

    def test_a_filter_that_passes_the_exception_to_a_call_is_still_empty(self):
        """A call in a filter decides whether to catch (`when (IsTransient(ex))` is the common form). Nothing shows it
        handled the error, and a name is no evidence that it did, so the empty block is still reported."""
        self.assertEqual(found("src/Sync.cs", cs("        catch (Exception ex) when (LogAndContinue(ex))\n"
                                                 "        {\n        }\n")), [(9, "minor")])
        self.assertEqual(found("src/Sync.cs", cs("        catch (Exception ex) when (_log.Record(\"sync\", ex))"
                                                 " { }\n")), [(9, "minor")])
        self.assertEqual(found("src/Sync.cs", cs("        catch (COMException ex) when (Com.IsUnavailable(ex)) { }\n")),
                         [(9, "minor")])

    def test_a_call_that_does_not_take_the_exception_hands_nothing_on(self):
        self.assertEqual(found("src/Sync.cs", cs("        catch (Exception ex) when (IsRetryable(attempt))\n"
                                                 "        {\n        }\n")), [(9, "minor")])

    def test_a_filter_naming_another_variable(self):
        self.assertEqual(found("src/Sync.cs", cs("        catch (Exception ex) when (Check(exit))\n"
                                                 "        {\n        }\n")), [(9, "minor")])


def go(body):
    return "package store\n\nfunc run() error {\n" + body + "\treturn nil\n}\n"


class GoErrorsDropped(unittest.TestCase):

    def test_checked_then_dropped_over_two_lines(self):
        text = go("\t_, err := db.Exec(q)\n\tif err != nil {\n\t}\n")
        self.assertEqual(found("store/run.go", text), [(5, "minor")])
        self.assertEqual(messages("store/run.go", text), [GO_ERR_DROPPED])

    def test_init_statement_and_braces_on_one_line(self):
        self.assertEqual(found("store/run.go", go("\tif err := json.Unmarshal(b, &v); err != nil {}\n")), [(4, "minor")])

    def test_what_failed_decides_the_level(self):
        self.assertEqual(found("store/run.go", go("\tif err := store.Save(order); err != nil {\n\t}\n")),
                         [(4, "major")])
        self.assertEqual(found("store/run.go", go("\terr = svc.Charge(card)\n\tlog.Print(\"x\")\n"
                                                  "\tif err != nil {\n\t}\n")), [(6, "major")])

    def test_a_comment_alone_is_kept_and_labelled(self):
        text = go("\tif err := cache.Warm(); err != nil {\n\t\t// warmed again on the next request\n\t}\n")
        self.assertEqual(found("store/run.go", text), [(4, "minor")])
        self.assertIn(AUTHOR_SAYS_NOTE, messages("store/run.go", text)[0])

    def test_other_error_names(self):
        self.assertEqual(found("store/run.go", go("\tif writeErr != nil {\n\t}\n")), [(4, "minor")])
        self.assertEqual(found("store/run.go", go("\tif saveError != nil {}\n")), [(4, "minor")])

    def test_a_block_that_handles_it_is_not_reported(self):
        self.assertEqual(found("store/run.go", go("\tif err != nil {\n\t\treturn err\n\t}\n")), [])

    def test_a_value_that_is_not_an_error_is_not_read(self):
        self.assertEqual(found("store/run.go", go("\tif cfg != nil {\n\t}\n")), [])


class GoPanicsDropped(unittest.TestCase):
    """Withdrawn on 11 December (GO_RECOVER_JH201 is False as shipped): switched on here so the code stays tested."""

    def setUp(self):
        import jh_checks
        self._was, jh_checks.GO_RECOVER_JH201 = jh_checks.GO_RECOVER_JH201, True

    def tearDown(self):
        import jh_checks
        jh_checks.GO_RECOVER_JH201 = self._was

    def test_deferred_recover_on_one_line(self):
        text = go("\tdefer func() { recover() }()\n")
        self.assertEqual(found("store/run.go", text), [(4, "minor")])
        self.assertEqual(messages("store/run.go", text), [GO_PANIC_DROPPED])
        self.assertEqual(found("store/run.go", go("\tdefer func() { _ = recover() }()\n")), [(4, "minor")])

    def test_deferred_recover_over_three_lines(self):
        self.assertEqual(found("store/run.go", go("\tdefer func() {\n\t\trecover()\n\t}()\n")), [(4, "minor")])

    def test_recover_checked_and_dropped(self):
        text = go("\tdefer func() {\n\t\tif r := recover(); r != nil {\n\t\t}\n\t}()\n")
        self.assertEqual(found("store/run.go", text), [(5, "minor")])
        self.assertEqual(messages("store/run.go", text), [GO_PANIC_DROPPED])

    def test_a_recover_that_is_used_is_not_reported(self):
        self.assertEqual(found("store/run.go", go("\tdefer func() {\n\t\tif r := recover(); r != nil {\n"
                                                  "\t\t\tlog.Print(r)\n\t\t}\n\t}()\n")), [])
        self.assertEqual(found("store/run.go", go("\tdefer func() { recover(); unlock() }()\n")), [])

    def test_a_deferred_func_doing_something_else_is_not_reported(self):
        self.assertEqual(found("store/run.go", go("\tdefer func() {\n\t\tunlock()\n\t}()\n")), [])
        self.assertEqual(found("store/run.go", go("\tdefer f.Close()\n")), [])


class GoPanicsWithdrawn(unittest.TestCase):

    def test_a_dropped_recover_is_not_read_as_shipped(self):
        for body in ("\tdefer func() { recover() }()\n", "\tdefer func() { _ = recover() }()\n",
                     "\tdefer func() {\n\t\tif r := recover(); r != nil {\n\t\t}\n\t}()\n"):
            self.assertEqual(found("store/run.go", go(body)), [], body)

    def test_an_error_checked_and_dropped_is_still_read(self):
        self.assertEqual(found("store/run.go", go("\tif err != nil {\n\t}\n")), [(4, "minor")])


class DartOn(unittest.TestCase):
    """Withdrawn on 10 December (DART_ON_JH201): switched on here, so the code stays tested."""

    def setUp(self):
        import jh_checks
        self.was, jh_checks.DART_ON_JH201 = jh_checks.DART_ON_JH201, True
        self.addCleanup(setattr, jh_checks, "DART_ON_JH201", self.was)

    def dart(self, handler):
        return ("Future<void> sync() async {\n  try {\n    await api.pull();\n  }" + handler + "\n}\n")

    def test_typed_handler_without_catch(self):
        self.assertEqual(found("lib/sync.dart", self.dart(" on SocketException {}")), [(4, "minor")])
        self.assertEqual(found("lib/sync.dart", self.dart(" on SocketException {\n  }")), [(4, "minor")])

    def test_a_handler_that_does_something_is_not_reported(self):
        self.assertEqual(found("lib/sync.dart", self.dart(" on SocketException {\n    retry();\n  }")), [])

    def test_extensions_and_mixins_are_not_handlers(self):
        self.assertEqual(found("lib/x.dart", "extension Trim on String {\n}\nmixin Loud on Animal {}\n"), [])


class DartOnWithdrawn(unittest.TestCase):

    def test_not_read_as_shipped(self):
        dart = "Future<void> sync() async {\n  try {\n    await api.pull();\n  } on SocketException {}\n}\n"
        self.assertEqual(found("lib/sync.dart", dart), [])

    def test_an_empty_catch_is_still_read(self):
        dart = "Future<void> sync() async {\n  try {\n    await api.pull();\n  } catch (e) {}\n}\n"
        self.assertEqual(len(found("lib/sync.dart", dart)), 1)


class CancellationAskedFor(CsharpCatchAloneOn):
    """C#: a cancellation caught only when the token asked for it is the work stopping as told, not a failure."""

    def test_caught_only_when_cancellation_was_requested(self):
        for clause in ("catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)",
                       "catch (TaskCanceledException ex) when (_cts.Token.IsCancellationRequested)",
                       "catch (System.OperationCanceledException) when (ct.IsCancellationRequested)"):
            self.assertEqual(found("src/Worker.cs", cs("        " + clause + "\n        {\n        }\n")), [], clause)

    def test_any_other_cancellation_is_still_reported(self):
        # an HttpClient timeout is a TaskCanceledException too: without the token's word it may be a failure
        for clause in ("catch (OperationCanceledException)",
                       "catch (TaskCanceledException) when (ex.CancellationToken == ct)",
                       "catch (OperationCanceledException) when (!ct.IsCancellationRequested)",
                       "catch (OperationCanceledException) when (ct.IsCancellationRequested || retrying)",
                       "catch (Exception) when (ct.IsCancellationRequested)"):
            self.assertEqual(found("src/Worker.cs", cs("        " + clause + "\n        {\n        }\n")), [(9, "minor")],
                             clause)


class FailureReturnedAfter(CsharpCatchAloneOn):
    """`try { ...; return true; } catch { } return null;` is still reported: in a blind check of the corpus, three of
    three such handlers judged were hiding a failure, the caller taking the empty result for a real one."""

    def test_reported_however_the_failure_value_is_returned(self):
        for after in ("        return false;\n", "        return null;\n", "        return string.Empty;\n"):
            text = ("public class Probe\n{\n    public string Path()\n    {\n        try\n        {\n"
                    "            return Create();\n        }\n        catch\n        {\n        }\n" + after + "    }\n}\n")
            self.assertEqual(found("src/Probe.cs", text), [(9, "minor")], after)


class ChainedCatches(CsharpCatchAloneOn):
    """A catch after another catch belongs to the same try: its message and severity come from that try's code, never
    from what lies above the try."""

    def text(self, second):
        return ("public class Launcher\n{\n    public void Start()\n    {\n        VerifySdkVersion();\n"
                "        SaveSettings();\n        try\n        {\n            Attach();\n        }\n"
                "        catch (JdwpException ex)\n        {\n            Report(ex);\n        }\n" + second + "    }\n}\n")

    def test_the_try_above_the_first_catch(self):
        second = "        catch (OperationCanceledException)\n        {\n        }\n"
        self.assertEqual(found("src/Launcher.cs", self.text(second)), [(15, "minor")])
        second = "        catch (OperationCanceledException) when (Retrying(ex, 3))\n        {\n        }\n"
        self.assertEqual(found("src/Launcher.cs", self.text(second)), [(15, "minor")])
        # the earlier catch has a filter of its own, with a call in it
        filtered = self.text("        catch (OperationCanceledException)\n        {\n        }\n").replace(
            "        catch (JdwpException ex)\n", "        catch (JdwpException ex) when (IsFatal(ex.Code))\n")
        self.assertEqual(found("src/Launcher.cs", filtered), [(15, "minor")])
        java = ("class Launcher {\n  void start() {\n    verifySdk();\n    try {\n      attach();\n    } catch (IOException e) {\n"
                "      report(e);\n    } catch (InterruptedException e) {\n    }\n  }\n}\n")
        self.assertEqual(found("src/main/java/a/Launcher.java", java), [(8, "minor")])

    def test_the_try_itself_still_decides(self):
        text = self.text("        catch (OperationCanceledException)\n        {\n        }\n").replace(
            "            Attach();\n", "            Attach();\n            db.SaveChanges();\n")
        self.assertEqual(found("src/Launcher.cs", text), [(16, "major")])
        (message,) = messages("src/Launcher.cs", text)
        self.assertIn("SaveChanges", message)
        self.assertNotIn("SaveSettings", message)


class JsCatchAloneWithdrawn(unittest.TestCase):
    allman = "function load() {\n  try {\n    read();\n  }\n  catch (e)\n  {\n  }\n}\n"

    def test_not_read_as_shipped(self):
        self.assertEqual(found("src/load.js", self.allman), [])
        self.assertEqual(found("src/load.ts", self.allman), [])

    def test_read_when_switched_on(self):
        import jh_checks
        was, jh_checks.JS_CATCH_ALONE_JH201 = jh_checks.JS_CATCH_ALONE_JH201, True
        self.addCleanup(setattr, jh_checks, "JS_CATCH_ALONE_JH201", was)
        self.assertEqual(found("src/load.js", self.allman), [(5, "minor")])

    def test_the_brace_on_the_catch_line_is_read_as_before(self):
        self.assertEqual(found("src/load.js", "function load() {\n  try {\n    read();\n  } catch (e) {\n  }\n}\n"),
                         [(4, "minor")])
        self.assertEqual(found("src/Load.cs", cs("        catch (Exception) {\n        }\n")), [(9, "minor")])


class CsharpNarrowOn(unittest.TestCase):
    """C#'s narrow empty catch is withdrawn (CSHARP_NARROW_JH201): switched on here, so the code stays tested."""

    def setUp(self):
        import jh_checks
        was, jh_checks.CSHARP_NARROW_JH201 = jh_checks.CSHARP_NARROW_JH201, True
        self.addCleanup(setattr, jh_checks, "CSHARP_NARROW_JH201", was)


class CsharpCatchAloneWithdrawn(CsharpNarrowOn):
    """As shipped: C#'s brace-below empty catch is not read; the layouts read before still are, with the same care."""

    def test_not_read_as_shipped(self):
        self.assertEqual(found("src/Sync.cs", cs("        catch (Exception)\n        {\n        }\n")), [])
        self.assertEqual(found("src/Sync.cs", cs("        catch\n        {\n            // ignored\n        }\n")), [])

    def test_the_layouts_read_before(self):
        self.assertEqual(found("src/Sync.cs", cs("        catch (Exception) {\n        }\n")), [(9, "minor")])
        same_line = "public class Sync\n{\n    public void Run()\n    {\n        try { Refresh(); } catch { }\n    }\n}\n"
        self.assertEqual(found("src/Sync.cs", same_line), [(5, "minor")])

    def test_a_cancellation_asked_for_in_a_layout_read_before(self):
        text = ("public class Worker\n{\n    public async Task Run(CancellationToken ct)\n    {\n"
                "        try { await Task.Delay(-1, ct); } catch (OperationCanceledException) when (ct.IsCancellationRequested) { }\n"
                "        try { await Task.Delay(-1, ct); } catch (OperationCanceledException) { }\n    }\n}\n")
        self.assertEqual(found("src/Worker.cs", text), [(6, "minor")])

    def test_a_chained_catch_in_a_layout_read_before(self):
        text = ("public class Launcher\n{\n    public void Start()\n    {\n        SaveSettings();\n        try {\n"
                "            Attach();\n        } catch (JdwpException ex) {\n            Report(ex);\n"
                "        } catch (OperationCanceledException) {\n        }\n    }\n}\n")
        self.assertEqual(found("src/Launcher.cs", text), [(10, "minor")])



def cs_try(clause):
    return "public class Sync\n{\n    public void Run()\n    {\n        try { Refresh(); } %s { }\n    }\n}\n" % clause


class CsharpNarrowWithdrawn(unittest.TestCase):
    """As shipped (11 December): a C# empty catch that names one exception type other than Exception, or has a `when`
    filter, is not read; a bare catch and catch (Exception) are."""

    def test_a_named_type_is_not_read(self):
        for clause in ("catch (OperationCanceledException)", "catch (IOException ex)", "catch (System.IO.IOException)",
                       "catch (JsonException)", "catch (Exception ex) when (ex is IOException)",
                       "catch when (retrying)"):
            self.assertEqual(found("src/Sync.cs", cs_try(clause)), [], clause)

    def test_a_bare_catch_and_exception_are_read(self):
        for clause in ("catch", "catch (Exception)", "catch (Exception ex)", "catch (System.Exception)",
                       "catch (global::System.Exception e)"):
            self.assertEqual(found("src/Sync.cs", cs_try(clause)), [(5, "minor")], clause)

    def test_the_catch_that_is_empty_decides(self):
        text = ("public class Sync\n{\n    public void Run()\n    {\n"
                "        try { Refresh(); } catch (IOException e) { Log(e); } catch { }\n    }\n}\n")
        self.assertEqual(found("src/Sync.cs", text), [(5, "minor")])
        text = ("public class Sync\n{\n    public void Run()\n    {\n"
                "        try { Refresh(); } catch (Exception e) { Log(e); } catch (IOException) { }\n    }\n}\n")
        self.assertEqual(found("src/Sync.cs", text), [])

    def test_the_brace_on_the_catch_line(self):
        self.assertEqual(found("src/Sync.cs", cs("        catch (TimeoutException) {\n        }\n")), [])
        self.assertEqual(found("src/Sync.cs", cs("        catch (Exception) {\n        }\n")), [(9, "minor")])

    def test_other_languages_keep_narrow_catches(self):
        java = "class A {\n  void run() {\n    try { refresh(); } catch (IOException e) { }\n  }\n}\n"
        self.assertEqual(found("src/A.java", java), [(3, "minor")])


class CsharpFileDeleteIsCleanup(unittest.TestCase):
    """Deleting a file or folder is cleanup: on its own it does not make a C# empty catch major."""

    def test_a_delete_alone_is_minor(self):
        for call in ("File.Delete(path);", "Directory.Delete(dir, true);", "System.IO.File.Delete(tmp);"):
            text = "public class T\n{\n    public void Dispose()\n    {\n        try { %s } catch { }\n    }\n}\n" % call
            self.assertEqual(found("src/T.cs", text), [(5, "minor")], call)

    def test_a_consequential_call_beside_it_still_makes_it_major(self):
        text = ("public class T\n{\n    public void Run()\n    {\n"
                "        try { File.Delete(tmp); db.SaveChanges(); } catch { }\n    }\n}\n")
        self.assertEqual(found("src/T.cs", text), [(5, "major")])

    def test_other_deletes_and_languages_are_unchanged(self):
        text = "public class T\n{\n    public void Run()\n    {\n        try { repo.Delete(order); } catch { }\n    }\n}\n"
        self.assertEqual(found("src/T.cs", text), [(5, "major")])
        java = "class A {\n  void run() {\n    try { File.Delete(p); } catch (Exception e) { }\n  }\n}\n"
        self.assertEqual(found("src/A.java", java), [(3, "major")])


class GoPanicsDroppedLineByLine(GoPanicsDropped):
    """The same with the first reading alone, which the second one would otherwise cover for."""

    def setUp(self):
        super().setUp()
        _util.first_reading_only(self)


if __name__ == "__main__":
    unittest.main()
