"""--import FILE: other tools' findings read from SARIF 2.1.0, as findings like any other.

Every SARIF document here is invented. Those named after a tool are written from that tool's documented format;
they were not produced by the tool."""
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from unittest import mock

import _util  # noqa: F401  (puts scripts/ on the path)
from _util import run_cli
import jh_import
from jh_core import source_from_text

SECRET = "Kq7Lm2" + "Xv9Pz4Ab"


def sarif(results, tool="ruff", version="0.8.4", rules=None, **run):
    driver = {"name": tool, "version": version}
    if rules is not None:
        driver["rules"] = rules
    return {"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "runs": [dict({"tool": {"driver": driver}, "results": results}, **run)]}


def result(rule="F401", uri="src/app.py", line=1, level="error", text="`os` imported but unused", **extra):
    out = {"ruleId": rule, "message": {"text": text},
           "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}, "region": {"startLine": line}}}]}
    if level is not None:
        out["level"] = level
    out.update(extra)
    return out


class Project(unittest.TestCase):
    """A scanned folder, and import files written outside it."""

    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="jh-imp-root-")
        self.out = tempfile.mkdtemp(prefix="jh-imp-out-")
        self.addCleanup(shutil.rmtree, self.root, True)
        self.addCleanup(shutil.rmtree, self.out, True)
        self.write("src/app.py", "import os\n\n\ndef f(x):\n    password = \"%s\"\n    return x\n" % SECRET)
        self.write("src/util.py", "def g():\n    return 1\n")
        self.n = 0

    def write(self, rel, text):
        path = os.path.join(self.root, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as fh:
            fh.write(text)
        return path

    def imp(self, doc, where=None):
        self.n += 1
        path = os.path.join(where or self.out, "import%d.sarif" % self.n)
        if isinstance(doc, bytes):
            with open(path, "wb") as fh:
                fh.write(doc)
            return path
        with open(path, "w") as fh:
            fh.write(doc if isinstance(doc, str) else json.dumps(doc))
        return path

    def scan(self, *extra, imports=()):
        args = ["scan", self.root, "--json", "--min-severity", "info", "--no-progress"]
        for path in imports:
            args += ["--import", path]
        r = run_cli(*args, *extra)
        self.assertIn(r.returncode, (0, 1), r.stderr)
        return json.loads(r.stdout)

    def imported(self, doc, *extra):
        d = self.scan(*extra, imports=[self.imp(doc)])
        return [f for f in d["findings"] if "/" in f["rule"]], d


class Mapping(Project):
    def test_a_result_becomes_a_finding(self):
        rules = [{"id": "F401", "name": "unused-import", "shortDescription": {"text": "Unused import"}}]
        found, d = self.imported(sarif([result()], rules=rules))
        self.assertEqual(len(found), 1)
        f = found[0]
        self.assertEqual((f["rule"], f["title"], f["category"], f["severity"], f["path"], f["line"]),
                         ("ruff/F401", "unused-import", "imported", "major", "src/app.py", 1))
        self.assertIn("ruff", f["tags"])
        self.assertEqual(f["evidence"], "import os")
        self.assertEqual(f["message"], "`os` imported but unused")
        self.assertEqual(f["extra"]["import"]["tool"], "ruff")
        self.assertEqual(f["extra"]["import"]["version"], "0.8.4")
        self.assertEqual(len(f["extra"]["import"]["sha256"]), 64)

    def test_title_falls_back_to_the_short_description_then_the_id(self):
        found, _ = self.imported(sarif([result()], rules=[{"id": "F401", "shortDescription": {"text": "Unused"}}]))
        self.assertEqual(found[0]["title"], "Unused")
        found, _ = self.imported(sarif([result()]))
        self.assertEqual(found[0]["title"], "F401")

    def test_tool_and_rule_names_are_made_safe(self):
        # two tools whose own name reads badly as the first part of a rule id get a short one
        self.assertEqual(jh_import.tool_id("Microsoft (R) Visual C# Compiler"), "dotnet")
        self.assertEqual(jh_import.tool_id("Microsoft (R) Visual Basic Compiler"), "dotnet")
        self.assertEqual(jh_import.tool_id("Semgrep OSS"), "semgrep")
        self.assertEqual(jh_import.tool_id("Semgrep PRO"), "semgrep")
        self.assertEqual(jh_import.tool_id("Some Other (R) Compiler"), "some-other-r-compiler")
        self.assertEqual(jh_import.tool_id(""), "unnamed-tool")
        self.assertEqual(jh_import.tool_id("\x1b[31m" + "x" * 100), "31mxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx")
        found, _ = self.imported(sarif([result(rule="clippy::needless return\x1b[0m")], tool="Clippy"))
        self.assertEqual(found[0]["rule"], "clippy/clippy::needless_return_0m")

    def test_rule_found_by_index(self):
        r = result()
        del r["ruleId"]
        r["ruleIndex"] = 0
        found, _ = self.imported(sarif([r], rules=[{"id": "E501", "name": "line-too-long"}]))
        self.assertEqual((found[0]["rule"], found[0]["title"]), ("ruff/E501", "line-too-long"))


class Severity(unittest.TestCase):
    def test_a_tool_that_states_no_level_is_minor_unless_it_is_a_secret_scanner(self):
        sev = jh_import.severity
        self.assertEqual(sev("warning", None, "gitleaks"), "critical")      # asked only when no level was stated
        self.assertEqual(sev("warning", None, "othertool"), "minor")
        self.assertEqual(sev("warning", None, ""), "minor")
        self.assertEqual(sev("warning", 5.0, "gitleaks"), "minor")          # a security-severity still decides

    def test_security_severity_then_level(self):
        sev = jh_import.severity
        self.assertEqual([sev(None, s) for s in (10, 9, 8.9, 7, 6.9, 4, 3.9, 0.1)],
                         ["critical", "critical", "major", "major", "minor", "minor", "info", "info"])
        self.assertEqual([sev(level, None) for level in ("error", "warning", "note", "none", None)],
                         ["major", "minor", "info", "info", "minor"])
        self.assertNotIn("blocker", [sev(level, s) for level in ("error", None) for s in (10, None)])

    def test_security_severity_is_read_as_given_or_not_at_all(self):
        read = jh_import._security_severity
        self.assertEqual([read({"security-severity": v}) for v in ("7.5", 9, "0", "0.0", "11", "high", True, None)],
                         [7.5, 9.0, None, None, None, None, None, None])
        self.assertIsNone(read("7"))


class SeverityInFiles(Project):
    def test_a_secret_scanner_that_states_no_level_is_critical(self):
        # Gitleaks writes no level; a credential in a file is what jankhunt42 itself rates critical (JH101)
        r = result(rule="github-pat", line=5, level=None, text="github-pat has detected secret")
        found, _ = self.imported(sarif([r], tool="gitleaks"))
        self.assertEqual([(f["rule"], f["severity"]) for f in found], [("gitleaks/github-pat", "critical")])
        # a level the tool or its rule does state is kept, and so is a security-severity
        for given, rules, want in (({"level": "warning"}, None, "minor"), ({"level": "note"}, None, "info"),
                                   ({"level": None}, [{"id": "github-pat", "defaultConfiguration": {"level": "error"}}], "major"),
                                   ({"level": None, "properties": {"security-severity": "5.0"}}, None, "minor")):
            with self.subTest(given=given, rules=bool(rules)):
                r = result(rule="github-pat", line=5, text="github-pat has detected secret", **given)
                found, _ = self.imported(sarif([r], tool="gitleaks", rules=rules))
                self.assertEqual([f["severity"] for f in found], [want])
        # another tool with no level is minor, as before
        r = result(rule="some-rule", line=5, level=None, text="something")
        found, _ = self.imported(sarif([r], tool="othertool"))
        self.assertEqual([f["severity"] for f in found], ["minor"])

    def test_the_result_outranks_the_rule(self):
        rules = [{"id": "X1", "defaultConfiguration": {"level": "note"}, "properties": {"security-severity": "9.1"}},
                 {"id": "X2", "defaultConfiguration": {"level": "error"}}]
        results = [result(rule="X1", line=1, level=None), result(rule="X2", line=2, level=None),
                   result(rule="X2", line=4, level="note"),
                   result(rule="X1", line=5, level=None, properties={"security-severity": "4.0"}),
                   result(rule="X3", line=6, level=None)]
        found, _ = self.imported(sarif(results, tool="t", rules=rules))
        self.assertEqual({f["line"]: f["severity"] for f in found},
                         {1: "critical", 2: "major", 4: "info", 5: "minor", 6: "minor"})


class Paths(Project):
    def place(self, uri, **run):
        found, d = self.imported(sarif([result(uri=uri, line=1)], **run))
        return [f["path"] for f in found], d["imports"][0]["not_imported"]

    def test_inside_the_folder(self):
        root_uri = "file://" + self.root
        for uri in ("src/app.py", "./src/app.py", "src%2Fapp.py", "src\\app.py", root_uri + "/src/app.py",
                    "file://localhost" + self.root + "/src/app.py", self.root + "/src/app.py",
                    root_uri + "/src/%61pp.py"):
            with self.subTest(uri=uri):
                self.assertEqual(self.place(uri), (["src/app.py"], {}))

    def test_outside_the_folder_or_not_a_local_file(self):
        for uri in ("../outside.py", "src/../../outside.py", "file:///etc/passwd", "/etc/passwd",
                    "file://other-host" + self.root + "/src/app.py", "https://example.invalid/src/app.py",
                    "file:///C:/repo/src/app.py", "C:\\repo\\src\\app.py", "%2e%2e/outside.py"):
            with self.subTest(uri=uri):
                self.assertEqual(self.place(uri), ([], {"outside_folder": 1}))

    def test_uri_base_ids(self):
        r = result(uri="app.py")
        r["locations"][0]["physicalLocation"]["artifactLocation"]["uriBaseId"] = "SRC"
        chained = {"ROOT": {"uri": "file://" + self.root + "/"}, "SRC": {"uri": "src/", "uriBaseId": "ROOT"}}
        found, _ = self.imported(sarif([r], originalUriBaseIds=chained))
        self.assertEqual([f["path"] for f in found], ["src/app.py"])
        r["locations"][0]["physicalLocation"]["artifactLocation"]["uriBaseId"] = "%SRCROOT%"
        r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] = "src/app.py"
        found, _ = self.imported(sarif([r]))
        self.assertEqual([f["path"] for f in found], ["src/app.py"])    # a base the file does not give: the folder
        looped = {"A": {"uri": "a/", "uriBaseId": "B"}, "B": {"uri": "b/", "uriBaseId": "A"}}
        self.assertEqual(jh_import._base_uris({"originalUriBaseIds": looped}), {})
        elsewhere = {"SRC": {"uri": "file:///elsewhere/"}}
        r["locations"][0]["physicalLocation"]["artifactLocation"]["uriBaseId"] = "SRC"
        r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] = "app.py"
        found, d = self.imported(sarif([r], originalUriBaseIds=elsewhere))
        self.assertEqual((found, d["imports"][0]["not_imported"]), ([], {"outside_folder": 1}))

    def test_a_file_named_by_index(self):
        r = result()
        r["locations"][0]["physicalLocation"]["artifactLocation"] = {"index": 0}
        found, _ = self.imported(sarif([r], artifacts=[{"location": {"uri": "file://" + self.root + "/src/util.py"}}]))
        self.assertEqual([f["path"] for f in found], ["src/util.py"])

    def test_no_location(self):
        for r in ({"ruleId": "X", "message": {"text": "m"}}, {"ruleId": "X", "locations": []},
                  {"ruleId": "X", "locations": [{"logicalLocations": [{"name": "f"}]}]},
                  {"ruleId": "X", "locations": [{"physicalLocation": {"artifactLocation": {"uri": ""}}}]}):
            with self.subTest(r=r):
                found, d = self.imported(sarif([r]))
                self.assertEqual((found, d["imports"][0]["not_imported"]), ([], {"no_location": 1}))

    def test_a_missing_line_is_line_one_and_a_missing_file_has_no_evidence(self):
        r = result(uri="Cargo.lock")
        del r["locations"][0]["physicalLocation"]["region"]
        found, _ = self.imported(sarif([r], tool="osv-scanner"))
        self.assertEqual([(f["path"], f["line"], f["evidence"]) for f in found], [("Cargo.lock", 1, "")])


class Evidence(Project):
    """Evidence comes from the scanned file, masked; nothing is copied from the SARIF file's snippets."""

    def test_snippets_and_context_are_never_copied(self):
        r = result(rule="generic-api-key", line=5, level=None, text="detected a generic API key")
        region = r["locations"][0]["physicalLocation"]["region"]
        region["snippet"] = {"text": "token = %s" % SECRET}
        r["locations"][0]["physicalLocation"]["contextRegion"] = {"snippet": {"text": "ctx %s" % SECRET}}
        doc = sarif([r], tool="gitleaks")
        found, d = self.imported(doc)
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["evidence"], 'password = "***REDACTED***"')
        for fmt in ("--json", "--md", "--sarif", "--html", "--summary", "--prompt"):
            with self.subTest(fmt=fmt):
                out = run_cli("scan", self.root, fmt, "--min-severity", "info", "--import", self.imp(doc)).stdout
                self.assertNotIn(SECRET, out)

    def test_a_secret_in_the_message_is_masked_and_the_message_bounded(self):
        found, _ = self.imported(sarif([result(text="token=%s and \x1b[31mmore " % SECRET + "y" * 900)]))
        message = found[0]["message"]
        self.assertNotIn(SECRET, message)
        self.assertNotIn("\x1b", message)
        self.assertLessEqual(len(message), jh_import.MAX_MESSAGE)

    def test_a_secret_in_a_rule_name_is_masked(self):
        found, d = self.imported(sarif([result()], rules=[{"id": "F401", "name": "api_key=%s" % SECRET}]))
        self.assertNotIn(SECRET, json.dumps(d))
        self.assertIn("api_key=", found[0]["title"])

    def test_a_line_past_the_end_has_no_evidence(self):
        found, _ = self.imported(sarif([result(line=400)]))
        self.assertEqual((found[0]["line"], found[0]["evidence"]), (400, ""))

    def test_a_linked_file_leaving_the_folder_is_not_read_for_evidence(self):
        outside = os.path.join(self.out, "secret.py")
        with open(outside, "w") as fh:
            fh.write("leaked = 1\n")
        os.symlink(outside, os.path.join(self.root, "src", "link.py"))
        found, _ = self.imported(sarif([result(uri="src/link.py")]))
        self.assertEqual([f["evidence"] for f in found if f["path"] == "src/link.py"], [""])


class Suppressions(Project):
    def test_what_the_tool_set_aside(self):
        cases = ((None, 1), ([], 1), ([{"kind": "inSource"}], 0), ([{"kind": "external", "status": "accepted"}], 0),
                 ([{"kind": "inSource", "status": "underReview"}], 1), ([{"kind": "inSource", "status": "rejected"}], 1))
        for suppressions, imported in cases:
            with self.subTest(suppressions=suppressions):
                r = result()
                if suppressions is not None:
                    r["suppressions"] = suppressions
                found, d = self.imported(sarif([r]))
                self.assertEqual(len(found), imported)
                self.assertEqual(d["imports"][0]["not_imported"], {} if imported else {"suppressed_by_tool": 1})

    def test_an_import_file_is_named_without_the_folders_around_it(self):
        # outside the working folder (a CI runner's temporary folder, a home folder): by its name alone, in every
        # format; inside it: relative to it. The SHA-256 still says which file it was.
        outside = self.imp(sarif([result()]))
        d = self.scan(imports=[outside])
        self.assertEqual(d["imports"][0]["file"], os.path.basename(outside))
        for fmt in (("--sarif",), ("--html",), ()):
            with self.subTest(fmt=fmt):
                r = run_cli("scan", self.root, *fmt, "--no-progress", "--import", outside)
                self.assertIn(r.returncode, (0, 1), r.stderr)
                self.assertIn(os.path.basename(outside), r.stdout)
                self.assertNotIn(self.out, r.stdout)
        inside = self.write("reports/tool.sarif", json.dumps(sarif([result()])))
        r = run_cli("scan", self.root, "--json", "--no-progress", "--import", inside, cwd=self.root)
        self.assertEqual(json.loads(r.stdout)["imports"][0]["file"], "reports/tool.sarif")

    def test_a_result_that_is_not_a_failure(self):
        found, d = self.imported(sarif([result(kind="pass"), result(line=2, kind="review")]))
        self.assertEqual([f["line"] for f in found], [2])
        self.assertEqual(d["imports"][0]["not_imported"], {"not_a_failure": 1})


class Refused(Project):
    """A file that is not SARIF 2.1.0 stops the run with a reason, as a bad --ruleset does."""

    def refused(self, doc_or_path, needle, given=False):
        path = doc_or_path if given else self.imp(doc_or_path)
        r = run_cli("scan", self.root, "--json", "--import", path)
        self.assertEqual(r.returncode, 2, r.stdout)
        self.assertIn("import:", r.stderr)
        self.assertIn(needle, r.stderr)

    def test_not_sarif(self):
        self.refused("not json {", "is not JSON")
        self.refused(json.dumps([1, 2]), "is not SARIF 2.1.0")
        self.refused({"version": "2.0.0", "runs": []}, "is not SARIF 2.1.0")
        self.refused({"version": "2.1.0", "runs": {}}, "is not SARIF 2.1.0")
        self.refused(b'{"version": "2.1.0", "runs": [], "x": "\xff\xfe"}', "is not UTF-8 text")
        self.refused(os.path.join(self.out, "missing.sarif"), "cannot read", given=True)
        self.refused(self.out, "is not a regular file", given=True)

    def test_too_deep_or_too_many(self):
        deep = {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "t"}}, "results": [], "properties": {}}]}
        node = deep["runs"][0]["properties"]
        for _ in range(jh_import.MAX_DEPTH + 5):
            node["x"] = {}
            node = node["x"]
        self.refused(deep, "nested deeper than")
        self.refused('{"version": "2.1.0", "runs": [' + "[" * 100000 + "]" * 100000 + "]}", "nested deeper than")
        self.refused({"version": "2.1.0", "runs": [{} for _ in range(jh_import.MAX_RUNS + 1)]}, "more than")
        paths = [self.imp(sarif([])) for _ in range(jh_import.MAX_FILES + 1)]
        r = run_cli("scan", self.root, "--json", *[a for p in paths for a in ("--import", p)])
        self.assertEqual(r.returncode, 2)
        self.assertIn("at most %d --import files" % jh_import.MAX_FILES, r.stderr)

    def test_too_large(self):
        with mock.patch.object(jh_import, "MAX_BYTES", 100):
            with self.assertRaises(jh_import.ImportRefused) as caught:
                jh_import.load_all([self.imp(sarif([result()] * 5))])
        self.assertIn("over 100 bytes", str(caught.exception))


class Bounds(Project):
    def test_results_over_the_bound_are_counted(self):
        with mock.patch.object(jh_import, "MAX_RESULTS", 3):
            imports = jh_import.load_all([self.imp(sarif([result(line=n) for n in range(1, 6)])),
                                          self.imp(sarif([result(line=1)]))])
        self.assertEqual([(i.counts["read"], i.counts["over_bound"]) for i in imports], [(3, 2), (0, 1)])

    def test_long_strings_are_cut(self):
        doc = sarif([result(rule="R" * 5000, text="m" * 5000)], tool="t" * 5000, version="v" * 5000,
                    rules=[{"id": "R" * 5000, "name": "n" * 5000}])
        found, d = self.imported(doc)
        f = found[0]
        self.assertLessEqual(len(f["rule"]), jh_import.MAX_TOOL + 1 + jh_import.MAX_RULE)
        self.assertLessEqual(len(f["title"]), jh_import.MAX_TITLE)
        self.assertLessEqual(len(f["message"]), jh_import.MAX_MESSAGE)
        self.assertLessEqual(len(d["imports"][0]["tools"][0]["version"]), jh_import.MAX_VERSION)
        found, d = self.imported(sarif([result(uri="a" * (jh_import.MAX_URI + 1))]))
        self.assertEqual(d["imports"][0]["not_imported"], {"over_bound": 1})

    def test_wrong_types_anywhere_are_counted_never_raised(self):
        bad_results = [None, 1, "x", [], {"ruleId": 5}, {"ruleId": "X", "locations": "here"},
                       {"ruleId": "X", "suppressions": "yes"}, {"ruleId": "X", "level": 3, "locations": [
                           {"physicalLocation": {"artifactLocation": {"uri": "src/app.py", "uriBaseId": 7},
                                                 "region": {"startLine": "1"}}}]},
                       {"ruleId": "X", "message": 7, "properties": [1], "locations": [
                           {"physicalLocation": {"artifactLocation": {"uri": "src/app.py"}, "region": [1]}}]},
                       {"ruleId": "X", "ruleIndex": True, "locations": [
                           {"physicalLocation": {"artifactLocation": {"uri": "src/app.py"},
                                                 "region": {"startLine": True, "endLine": -4}}}]}]
        runs = [None, 5, {"tool": None, "results": bad_results}, {"tool": {"driver": "x"}, "results": "nope"},
                {"tool": {"driver": {"name": ["x"], "rules": "r"}}, "results": [result()],
                 "originalUriBaseIds": [1], "artifacts": "a"}]
        found, d = self.imported({"version": "2.1.0", "runs": runs})
        counts = d["imports"][0]
        self.assertEqual(counts["results_read"], len(bad_results) + 1)
        self.assertEqual(sorted(f["rule"] for f in found), ["unnamed-tool/F401", "unnamed-tool/X"])
        self.assertEqual(counts["not_imported"]["duplicate"], 1)          # the two X results on line 1
        self.assertGreaterEqual(counts["not_imported"]["malformed"], 5)


class Duplicates(Project):
    def test_exact_duplicates_once_and_two_tools_both(self):
        r = result()
        found, d = self.imported(sarif([r, dict(r)]))
        self.assertEqual(len(found), 1)
        self.assertEqual(d["imports"][0]["not_imported"], {"duplicate": 1})
        d = self.scan(imports=[self.imp(sarif([r], tool="ruff")), self.imp(sarif([r], tool="pylint"))])
        self.assertEqual(sorted(f["rule"] for f in d["findings"] if "/" in f["rule"]), ["pylint/F401", "ruff/F401"])


class SameGate(Project):
    DOC = sarif([result(rule="F401", line=1), result(rule="E501", line=2, level="warning"),
                 result(rule="S105", line=5, level=None, properties={"security-severity": "9.5"})])

    def rules(self, *extra):
        return sorted(f["rule"] for f in self.scan(*extra, imports=[self.imp(self.DOC)])["findings"] if "/" in f["rule"])

    def test_filters_and_caps(self):
        self.assertEqual(self.rules(), ["ruff/E501", "ruff/F401", "ruff/S105"])
        self.assertEqual(self.rules("--rule", "ruff/F401"), ["ruff/F401"])
        self.assertEqual(self.rules("--ignore-rule", "ruff/F401,ruff/E501"), ["ruff/S105"])
        self.assertEqual(self.rules("--category", "imported", "--min-severity", "major"), ["ruff/F401", "ruff/S105"])
        self.assertEqual(self.rules("--max-per-rule", "1", "--rule", "ruff/F401"), ["ruff/F401"])
        d = self.scan("--min-severity", "critical", imports=[self.imp(self.DOC)])
        self.assertEqual(sum(d["set_aside"]["below_floor"].get(s, 0) for s in ("major", "minor")) >= 2, True)

    def test_fail_on(self):
        path = self.imp(sarif([result(level="warning")]))
        clean = os.path.join(self.root, "src", "app.py")
        with open(clean, "w") as fh:
            fh.write("import os\n")
        self.assertEqual(run_cli("scan", self.root, "--fail-on", "minor", "--import", path).returncode, 1)
        self.assertEqual(run_cli("scan", self.root, "--fail-on", "major", "--import", path).returncode, 0)
        self.assertEqual(run_cli("scan", self.root, "--fail-on", "minor").returncode, 0)

    def test_a_ruleset_rates_and_sets_aside_imported_ids(self):
        rs = os.path.join(self.out, "site.json")
        with open(rs, "w") as fh:
            json.dump({"schema_version": "jankhunt.ruleset.v1", "name": "site", "ignore": ["ruff/E501"],
                       "severity": {"ruff/F401": "critical"}}, fh)
        d = self.scan("--ruleset", rs, imports=[self.imp(self.DOC)])
        got = {f["rule"]: f["severity"] for f in d["findings"] if "/" in f["rule"]}
        self.assertEqual(got, {"ruff/F401": "critical", "ruff/S105": "critical"})
        with open(rs, "w") as fh:
            json.dump({"schema_version": "jankhunt.ruleset.v1", "name": "site", "ignore": ["Ruff/E501 x"]}, fh)
        r = run_cli("scan", self.root, "--ruleset", rs)
        self.assertEqual(r.returncode, 2)
        self.assertIn("not an imported rule id", r.stderr)

    def test_an_import_cannot_remove_or_lower_a_jankhunt42_finding(self):
        before = [(f["rule"], f["line"], f["severity"]) for f in self.scan()["findings"]]
        self.assertIn(("JH101", 5, "critical"), before)
        doc = sarif([result(rule="JH101", line=5, level="note"), result(rule="S105", line=5, level="note",
                                                                         suppressions=[{"kind": "inSource"}])],
                    tool="jankhunt42")
        after = [(f["rule"], f["line"], f["severity"]) for f in self.scan(imports=[self.imp(doc)])["findings"]]
        self.assertTrue(set(before) <= set(after))
        self.assertIn(("jankhunt42/JH101", 5, "info"), after)

    def test_the_score_is_the_same(self):
        plain = self.scan()["summary"]["jank"]
        with_import = self.scan(imports=[self.imp(self.DOC)])["summary"]["jank"]
        self.assertEqual(plain, with_import)


class Reports(Project):
    def test_without_an_import_nothing_changes_shape(self):
        d = self.scan()
        self.assertNotIn("imports", d)
        out = json.loads(run_cli("scan", self.root, "--sarif").stdout)
        self.assertEqual(len(out["runs"]), 1)
        self.assertNotIn("imports", out["runs"][0].get("properties") or {})
        for fmt in ("--md", "--summary", "--html", "--prompt"):
            with self.subTest(fmt=fmt):
                self.assertNotIn("mported", run_cli("scan", self.root, fmt).stdout)

    def test_a_long_import_path_never_hides_the_counts_in_a_summary(self):
        # a summary shortens its lines; the file's path gives way, the counts behind it stay whole (the path is
        # inside the working folder, so reports show it, relative to that folder)
        deep = os.path.join(self.out, "d" * 100, "e" * 100)
        os.makedirs(deep)
        path = self.imp(sarif([result(), result(uri="../x.py"), result(line=2, suppressions=[{"kind": "external"}])]),
                        where=deep)
        expected = "3 result(s) read, 1 imported; not imported: 1 outside the scanned folder, 1 set aside by the tool"
        out = run_cli("scan", self.root, "--summary", "--import", path, cwd=self.out).stdout
        self.assertIn(expected, out)
        self.assertIn("…" + "e" * 30, out)                      # the path keeps its end, shortened at its start
        self.assertNotIn("d" * 100, out)
        md = run_cli("scan", self.root, "--md", "--import", path, cwd=self.out).stdout
        self.assertIn(expected, md)                                    # other reports keep the whole path
        self.assertIn("d" * 100 + "/" + "e" * 100 + "/", md)

    def test_every_format_says_what_was_imported(self):
        path = self.imp(sarif([result(), result(uri="../x.py"), result(line=2, suppressions=[{"kind": "external"}])]))
        expected = "3 result(s) read, 1 imported; not imported: 1 outside the scanned folder, 1 set aside by the tool"
        d = self.scan(imports=[path])
        self.assertEqual(d["imports"][0]["results_read"], 3)
        self.assertEqual(d["imports"][0]["imported"], 1)
        self.assertEqual(d["imports"][0]["not_imported"], {"outside_folder": 1, "suppressed_by_tool": 1})
        self.assertEqual(d["imports"][0]["tools"], [{"name": "ruff", "version": "0.8.4"}])
        for fmt in ("--md", "--summary", "--html", "--prompt"):
            with self.subTest(fmt=fmt):
                out = run_cli("scan", self.root, fmt, "--import", path).stdout
                self.assertIn(expected, out)
                self.assertIn("ruff 0.8.4", out)
        out = json.loads(run_cli("scan", self.root, "--sarif", "--import", path).stdout)
        self.assertEqual([r["tool"]["driver"]["name"] for r in out["runs"]], ["jankhunt42", "ruff"])
        self.assertEqual([r["ruleId"] for r in out["runs"][1]["results"]], ["F401"])
        self.assertNotIn("ruff/F401", [r["ruleId"] for r in out["runs"][0]["results"]])
        self.assertEqual(out["runs"][0]["properties"]["imports"][0]["imported"], 1)
        import jh_render
        self.assertIn(expected, "\n".join(jh_render._tty_summary({}, {"imports": d["imports"]}, jh_render.Colors(False))))

    def test_an_import_file_inside_the_folder_is_not_scanned(self):
        doc = sarif([result(rule="generic-api-key", text="api_key = \"%s\"" % SECRET)], tool="gitleaks")
        path = self.imp(doc, where=self.root)
        d = self.scan(imports=[path])
        self.assertNotIn(os.path.basename(path), [f["path"] for f in d["findings"]])
        self.assertEqual(d["summary"]["files"], 2)


@unittest.skipUnless(shutil.which("git"), "git not installed")
class Review(Project):
    def git(self, *args):
        env = dict(os.environ, GIT_AUTHOR_NAME="fixture", GIT_AUTHOR_EMAIL="fixture@example.invalid",
                   GIT_COMMITTER_NAME="fixture", GIT_COMMITTER_EMAIL="fixture@example.invalid",
                   GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1")
        subprocess.run(["git", "-C", self.root] + list(args), check=True, capture_output=True, env=env)

    def setUp(self):
        super().setUp()
        self.git("init", "-q")
        self.git("add", "-A")
        self.git("commit", "-qm", "init")
        self.write("src/util.py", "def g():\n    return 1\nimport sys\n")
        self.doc = sarif([result(uri="src/util.py", line=3, text="`sys` imported but unused"),
                          result(uri="src/util.py", line=2, level="warning", rule="RET505", text="ret"),
                          result(uri="src/app.py", line=1)])

    def review(self, *extra):
        r = run_cli("review", self.root, "--json", "--import", self.imp(self.doc), *extra)
        return r.returncode, json.loads(r.stdout)

    def test_classed_against_the_diff_with_a_receipt(self):
        code, d = self.review("--fail-on", "major")
        self.assertEqual(code, 1)
        rv = d["review"]
        self.assertEqual([(r["rule"], r["scope"], r["line"]) for r in rv["findings"]], [("ruff/F401", "new", 3)])
        self.assertEqual([(r["rule"], r["scope"]) for r in rv["contextual"]], [("ruff/RET505", "contextual")])
        self.assertEqual(rv["summary"]["unchanged_findings"], 1)                       # src/app.py was not changed
        receipt = rv["findings"][0]
        self.assertEqual((receipt["import"]["tool"], receipt["import"]["version"], len(receipt["import"]["sha256"])),
                         ("ruff", "0.8.4", 64))
        self.assertIn("--import", receipt["repro"])
        self.assertEqual(d["imports"][0]["imported"], 3)
        self.assertEqual(rv["score"]["findings"], 0)                                  # not in the new-code score

    def test_baseline_persisting_and_resolved(self):
        _, first = self.review()
        base = os.path.join(self.out, "base.json")
        with open(base, "w") as fh:
            json.dump(first, fh)
        _, again = self.review("--baseline", base)
        self.assertEqual([r["scope"] for r in again["review"]["findings"]], ["persisting"])
        self.doc = sarif([])
        _, fixed = self.review("--baseline", base)
        self.assertEqual([r["rule"] for r in fixed["review"]["resolved"]], ["ruff/F401"])

    def test_review_reports(self):
        path = self.imp(self.doc)
        out = json.loads(run_cli("review", self.root, "--sarif", "--import", path).stdout)
        self.assertEqual([r["tool"]["driver"]["name"] for r in out["runs"]], ["jankhunt42", "ruff"])
        for fmt in ("--md", "--summary"):
            with self.subTest(fmt=fmt):
                self.assertIn("3 result(s) read, 3 imported", run_cli("review", self.root, fmt, "--import", path).stdout)
        deep = os.path.join(self.out, "d" * 100, "e" * 100)          # a long path gives way in the summary, not the counts
        os.makedirs(deep)
        out = run_cli("review", self.root, "--summary", "--import", self.imp(self.doc, where=deep)).stdout
        self.assertIn("3 result(s) read, 3 imported", out)
        self.assertNotIn("d" * 100, out)


class ToolShapes(Project):
    """One document per tool, written from the documented format; not produced by the tool."""

    def setUp(self):
        super().setUp()
        self.write("web/app.js", "const unused = 1;\nexport const used = 2;\n")
        self.write("App/Program.cs", "class P {\n    static void Main() {\n        int unused;\n    }\n}\n")
        self.write("crate/src/main.rs", "fn f() -> i32 {\n    return 1;\n}\n")
        self.write("Cargo.lock", "# lock\n")

    def test_each_tool(self):
        abs_uri = "file://" + self.root
        docs = {
            "ruff": (sarif([result(uri=abs_uri + "/src/app.py")], rules=[{"id": "F401", "name": "unused-import"}]),
                     ("ruff/F401", "src/app.py", 1, "major")),
            "eslint": ({"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "ESLint", "version": "9.17.0",
                         "rules": [{"id": "no-unused-vars", "shortDescription": {"text": "Disallow unused variables"}}]}},
                        "artifacts": [{"location": {"uri": abs_uri + "/web/app.js"}}],
                        "results": [{"level": "error", "message": {"text": "'unused' is assigned a value but never used."},
                                     "locations": [{"physicalLocation": {"artifactLocation": {"uri": abs_uri + "/web/app.js",
                                                    "index": 0}, "region": {"startLine": 1, "startColumn": 7}}}],
                                     "ruleId": "no-unused-vars", "ruleIndex": 0}]}]},
                       ("eslint/no-unused-vars", "web/app.js", 1, "major")),
            "clippy": (sarif([{"ruleId": "clippy::needless_return", "level": "warning",
                               "message": {"text": "unneeded `return` statement"},
                               "locations": [{"physicalLocation": {"artifactLocation": {"uri": "crate/src/main.rs"},
                                                                   "region": {"startLine": 2, "startColumn": 5}}}]}],
                             tool="clippy"), ("clippy/clippy::needless_return", "crate/src/main.rs", 2, "minor")),
            "dotnet": (sarif([{"ruleId": "CS0168", "level": "warning",
                               "message": {"text": "The variable 'unused' is declared but never used"},
                               "locations": [{"physicalLocation": {"artifactLocation": {"uri": abs_uri + "/App/Program.cs"},
                                                                   "region": {"startLine": 3, "startColumn": 13}}}]}],
                             tool="Microsoft (R) Visual C# Compiler", version="4.12.0-3.24572.7",
                             rules=[{"id": "CS0168", "shortDescription": {"text": "Variable is declared but never used"},
                                     "defaultConfiguration": {"level": "warning"}}]),
                       ("dotnet/CS0168", "App/Program.cs", 3, "minor")),
            "semgrep": (sarif([{"ruleId": "python.lang.security.audit.hardcoded-password",
                                "message": {"text": "Hardcoded password"},
                                "locations": [{"physicalLocation": {"artifactLocation": {"uri": "src/app.py",
                                                                                         "uriBaseId": "%SRCROOT%"},
                                                                    "region": {"startLine": 5}}}]}],
                              tool="Semgrep OSS", rules=[{"id": "python.lang.security.audit.hardcoded-password",
                                                          "defaultConfiguration": {"level": "error"},
                                                          "properties": {"security-severity": 7.5}}]),
                        ("semgrep/python.lang.security.audit.hardcoded-password", "src/app.py", 5, "major")),
            "gitleaks": (sarif([{"ruleId": "generic-api-key", "message": {"text": "generic-api-key has detected secret for file src/app.py."},
                                 "locations": [{"physicalLocation": {"artifactLocation": {"uri": "src/app.py"},
                                                                     "region": {"startLine": 5, "snippet": {"text": SECRET}}}}]}],
                               tool="gitleaks", rules=[{"id": "generic-api-key", "shortDescription": {"text": "Generic API Key"}}]),
                         ("gitleaks/generic-api-key", "src/app.py", 5, "critical")),
            "osv-scanner": (sarif([{"ruleId": "GHSA-0000-0000-0000", "level": "warning",
                                    "message": {"text": "Package 'example' is vulnerable to GHSA-0000-0000-0000"},
                                    "locations": [{"physicalLocation": {"artifactLocation": {"uri": abs_uri + "/Cargo.lock"}}}]}],
                                  tool="osv-scanner"), ("osv-scanner/GHSA-0000-0000-0000", "Cargo.lock", 1, "minor")),
        }
        for name, (doc, want) in docs.items():
            with self.subTest(tool=name):
                found, d = self.imported(doc)
                self.assertEqual([(f["rule"], f["path"], f["line"], f["severity"]) for f in found], [want])
                self.assertNotIn(SECRET, json.dumps(d))

    def test_the_rest_of_the_stack(self):
        """The shapes the import job's Semgrep, Gitleaks, OSV-Scanner and jscpd steps produce, as their documentation
        describes them: a taint result with a code flow, a secret with no level and the secret in its snippet, an
        advisory on a lockfile with no line, a duplicate named at two places."""
        token = "ghp_" + "N7qR2mXv9" + "Kp4Ls8Tz1" + "Wc6Yb3Hd5" + "Fg0JaEu2Q"
        abs_uri = "file://" + self.root
        self.write("handler.py", 'def handle(read_param, write_out):\n    value = read_param("name")\n'
                                 '    message = "hello " + value\n    write_out(message)\n')
        self.write("settings.py", '# settings\nGITHUB_TOKEN = "%s"\n' % token)
        self.write("orders.js", "const KIND = 1\nfunction summarise(items) {\n  return items.length;\n}\n")
        self.write("invoices.js", "const KIND = 2\nfunction summarise(items) {\n  return items.length;\n}\n")
        here = lambda uri, line=None, **region: {"physicalLocation": dict(
            {"artifactLocation": {"uri": uri}}, **({"region": dict({"startLine": line}, **region)} if line else {}))}
        docs = {
            "semgrep": (sarif([{"ruleId": "tmp.sg.jh-fixture-param-to-output", "level": "error",
                                "message": {"text": "a value read by read_param() reaches write_out() unchanged"},
                                "locations": [{"physicalLocation": {"artifactLocation": {"uri": "handler.py",
                                                                                         "uriBaseId": "%SRCROOT%"},
                                                                    "region": {"startLine": 4, "startColumn": 5,
                                                                               "endLine": 4, "endColumn": 23,
                                                                               "snippet": {"text": "write_out(message)"}}}}],
                                "codeFlows": [{"threadFlows": [{"locations": [{"location": here("handler.py", 2)},
                                                                              {"location": here("handler.py", 4)}]}]}],
                                "fingerprints": {"matchBasedId/v1": "0" * 64}, "properties": {}}],
                              tool="Semgrep OSS", version="1.186.0",
                              rules=[{"id": "tmp.sg.jh-fixture-param-to-output", "name": "tmp.sg.jh-fixture-param-to-output",
                                      "shortDescription": {"text": "Semgrep Finding: tmp.sg.jh-fixture-param-to-output"},
                                      "defaultConfiguration": {"level": "error"},
                                      "properties": {"precision": "very-high", "tags": []}}]),
                        ("semgrep/tmp.sg.jh-fixture-param-to-output", "handler.py", 4, "major")),
            "gitleaks": (sarif([{"ruleId": "github-pat", "message": {"text": "github-pat has detected secret for file settings.py."},
                                 "locations": [here("settings.py", 2, startColumn=16, endLine=2, endColumn=56,
                                                    snippet={"text": token})],
                                 "partialFingerprints": {"commitSha": "", "email": "", "author": "", "date": "",
                                                         "commitMessage": ""},
                                 "properties": {"tags": []}}],
                               tool="gitleaks", version="v8.30.1",
                               rules=[{"id": "github-pat", "shortDescription": {
                                   "text": "Uncovered a GitHub Personal Access Token, potentially leading to unauthorized "
                                           "repository access and sensitive content exposure."}}]),
                         ("gitleaks/github-pat", "settings.py", 2, "critical")),
            "osv-scanner": ({"version": "2.1.0", "runs": [{"tool": {"driver": {
                                "name": "osv-scanner", "version": "2.7.1",
                                "rules": [{"id": "CVE-2022-24713", "shortDescription": {"text": "CVE-2022-24713: regex"},
                                           "deprecatedIds": ["CVE-2022-24713", "RUSTSEC-2022-0013", "GHSA-m5pq-gvj9-9vr8"],
                                           # the advisory's own score, which the real tool writes: it outranks the level
                                           "properties": {"security-severity": "7.5"}}]}},
                             "artifacts": [{"location": {"uri": abs_uri + "/Cargo.lock"}, "length": -1}],
                             "results": [{"ruleId": "CVE-2022-24713", "ruleIndex": 0, "level": "warning",
                                          "message": {"text": "Package 'regex@1.5.1' is vulnerable to 'CVE-2022-24713' "
                                                              "(also known as 'RUSTSEC-2022-0013', 'GHSA-m5pq-gvj9-9vr8')."},
                                          "locations": [here(abs_uri + "/Cargo.lock")]}]}]},
                            ("osv-scanner/CVE-2022-24713", "Cargo.lock", 1, "major")),
            "jscpd": (sarif([{"ruleId": "jscpd/duplicate-code", "level": "warning",
                              "message": {"text": "Clone detected in javascript: orders.js and invoices.js"},
                              "locations": [here("orders.js", 2, endLine=4), here("invoices.js", 2, endLine=4)]}],
                            tool="jscpd", version="5.4.3", rules=[{"id": "jscpd/duplicate-code"}]),
                      ("jscpd/jscpd/duplicate-code", "orders.js", 2, "minor")),
        }
        for name, (doc, want) in docs.items():
            with self.subTest(tool=name):
                found, d = self.imported(doc)
                self.assertEqual([(f["rule"], f["path"], f["line"], f["severity"]) for f in found], [want])
                for fmt in ("--json", "--md", "--sarif", "--html", "--summary", "--prompt"):
                    out = run_cli("scan", self.root, fmt, "--min-severity", "info", "--import", self.imp(doc)).stdout
                    self.assertNotIn(token, out)
        r = run_cli("scan", self.root, "--json", "--ignore-rule", "jscpd/jscpd/duplicate-code", "--import",
                    self.imp(docs["jscpd"][0]))
        self.assertNotIn("jscpd/jscpd/duplicate-code", [f["rule"] for f in json.loads(r.stdout)["findings"]])


if __name__ == "__main__":
    unittest.main()
