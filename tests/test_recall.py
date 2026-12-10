"""The recall benchmark (references/recall.md): for the core rules and the languages or files each reads, a few
files with the flaw written the way common code and configuration write it, and a few with the safe form, in two
sets: tests/recall/ (the cases the gaps were found and fixed with) and tests/recall/heldout/ (written apart, without
sight of the code, and first scored after the fixes). The rules that read configuration, CI, infrastructure and agent
files keep their cases in files.json, whatever the file's language. Each set's baseline.json records which flawed files a default scan reports and which
safe files it reports anyway. A change that stops reporting one, or starts reporting a safe one, fails here; one that
reports more fails too, until the baselines and the tables in references/recall.md say so:

    python3 tests/test_recall.py --write
"""
import json
import os
import re
import sys
import unittest
from collections import defaultdict

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import jh_core   # noqa: E402
import jh_rules  # noqa: E402

CASES = os.path.join(HERE, "recall")
HELDOUT = os.path.join(CASES, "heldout")
DOC = os.path.join(ROOT, "references", "recall.md")
MARK = "~~JOIN~~"          # inside every invented token, so no complete token is stored; removed before scanning
SHOWN = {"minor", "major", "critical", "blocker"}       # what a default scan shows
KEYS = ["id", "lang", "file", "rule", "expect", "idiom", "framework", "line", "code"]
LANGS = ["python", "js", "ts", "java", "kotlin", "csharp", "go", "php", "ruby", "rust", "swift", "dart", "c", "cpp"]
FILES = "files"            # the group of cases in configuration, CI, infrastructure and agent files
EIGHT = {"JH101", "JH102", "JH103", "JH104", "JH105", "JH106", "JH107", "JH115"}     # measured first, on 9 Dec
CORE_CODE = {"JH109", "JH201"}                                                       # added on 10 Dec
CORE_FILES = {"JH111", "JH132", "JH134", "JH703", "JH704", "JH712"}                  # added on 10 Dec, in files.json
# each table in references/recall.md: the set it measures, the rules in it, and the markers around it
TABLES = [
    (CASES, EIGHT, "<!-- recall table: written by tests/test_recall.py --write -->", "<!-- end of recall table -->"),
    (HELDOUT, EIGHT, "<!-- held-out recall table: written by tests/test_recall.py --write -->",
     "<!-- end of held-out recall table -->"),
    (CASES, CORE_CODE, "<!-- core recall table: written by tests/test_recall.py --write -->",
     "<!-- end of core recall table -->"),
    (CASES, CORE_FILES, "<!-- core files recall table: written by tests/test_recall.py --write -->",
     "<!-- end of core files recall table -->"),
    (HELDOUT, CORE_CODE, "<!-- held-out core recall table: written by tests/test_recall.py --write -->",
     "<!-- end of held-out core recall table -->"),
    (HELDOUT, CORE_FILES, "<!-- held-out core files recall table: written by tests/test_recall.py --write -->",
     "<!-- end of held-out core files recall table -->"),
]


def load_cases(folder=CASES):
    cases = []
    for lang in LANGS + [FILES]:
        path = os.path.join(folder, lang + ".json")
        if lang == FILES and not os.path.exists(path):
            continue
        with open(path, encoding="utf-8") as fh:
            cases.extend(json.load(fh))
    return cases


def code_of(case):
    """The file's text: stored as a list of lines, so a diff shows the line that changed."""
    return "\n".join(case["code"])


def rules_of(case):
    return case["rule"] if isinstance(case["rule"], list) else [case["rule"]]


def reported(case):
    """Whether a default scan reports any of the case's rules in its file. The file is read as text, never run."""
    rel = "%s/%s" % (case["id"], case["file"])
    sf = jh_core.source_from_text(rel, os.path.join(os.sep, "nonexistent", rel), code_of(case).replace(MARK, ""))
    saved = jh_rules.WITHDRAWN_READINGS_ON, jh_rules.SQL_BUILT_ANY_VALUE, jh_rules.SHELL_HELD_READINGS_ON
    # as shipped, whatever a test left behind
    jh_rules.WITHDRAWN_READINGS_ON = jh_rules.SQL_BUILT_ANY_VALUE = jh_rules.SHELL_HELD_READINGS_ON = False
    try:
        result = jh_rules.scan_sources([sf], jh_rules.ScanOptions(min_severity="info", rule_ids=set(rules_of(case))))
    finally:
        jh_rules.WITHDRAWN_READINGS_ON, jh_rules.SQL_BUILT_ANY_VALUE, jh_rules.SHELL_HELD_READINGS_ON = saved
    return any(f.severity in SHOWN for f in result.findings)


def measure(cases):
    return {case["id"]: reported(case) for case in cases}


def table(cases, got, rules=None):
    """A Markdown table of references/recall.md: per rule and language, flawed files reported of those written,
    and a mark for each safe file reported. Rules that read configuration files get files_table instead."""
    if rules is not None:
        if rules <= CORE_FILES:
            return files_table([c for c in cases if rules_of(c)[0] in rules], got)
        cases = [c for c in cases if rules_of(c)[0] in rules]
    cells = defaultdict(lambda: [0, 0, 0])            # reported, written, safe files reported
    for case in cases:
        cell = cells[(rules_of(case)[0], case["lang"])]
        if case["expect"] == "report":
            cell[0] += got[case["id"]]
            cell[1] += 1
        else:
            cell[2] += got[case["id"]]
    langs = [lang for lang in LANGS if any(lang == key[1] for key in cells)]
    rules = sorted({key[0] for key in cells})
    names = {"python": "Python", "js": "JS", "ts": "TS", "java": "Java", "kotlin": "Kotlin", "csharp": "C#",
             "go": "Go", "php": "PHP", "ruby": "Ruby", "rust": "Rust", "swift": "Swift", "dart": "Dart", "c": "C",
             "cpp": "C++"}
    lines = ["| rule | " + " | ".join(names[lang] for lang in langs) + " | all |",
             "|---|" + "---:|" * (len(langs) + 1)]
    for rule in rules:
        row, found, written = [], 0, 0
        for lang in langs:
            cell = cells.get((rule, lang))
            if not cell or not cell[1]:
                row.append("–")
                continue
            found, written = found + cell[0], written + cell[1]
            row.append("%d/%d%s" % (cell[0], cell[1], " (%d safe)" % cell[2] if cell[2] else ""))
        lines.append("| `%s` | %s | %d/%d |" % (rule, " | ".join(row), found, written))
    per_lang = []
    for lang in langs:
        found = sum(cells[(r, lang)][0] for r in rules if (r, lang) in cells)
        written = sum(cells[(r, lang)][1] for r in rules if (r, lang) in cells)
        per_lang.append("%d/%d" % (found, written))
    total_found = sum(c[0] for c in cells.values())
    total_written = sum(c[1] for c in cells.values())
    lines.append("| all | %s | %d/%d |" % (" | ".join(per_lang), total_found, total_written))
    safe = sum(1 for case in cases if case["expect"] == "quiet")
    flagged = sum(got[case["id"]] for case in cases if case["expect"] == "quiet")
    lines.append("")
    lines.append("Flawed files reported: %d of %d. Safe files reported anyway: %d of %d." % (
        total_found, total_written, flagged, safe))
    return "\n".join(lines)


def files_table(cases, got):
    """Per rule, flawed files reported of those written and safe files reported of those written."""
    cells = defaultdict(lambda: [0, 0, 0, 0])         # reported, written, safe reported, safe written
    for case in cases:
        cell = cells[rules_of(case)[0]]
        if case["expect"] == "report":
            cell[0] += got[case["id"]]
            cell[1] += 1
        else:
            cell[2] += got[case["id"]]
            cell[3] += 1
    lines = ["| rule | flawed files reported | safe files reported anyway |", "|---|---:|---:|"]
    for rule in sorted(cells):
        cell = cells[rule]
        lines.append("| `%s` | %d/%d | %d/%d |" % (rule, cell[0], cell[1], cell[2], cell[3]))
    total = [sum(c[i] for c in cells.values()) for i in range(4)]
    lines.append("| all | %d/%d | %d/%d |" % tuple(total))
    return "\n".join(lines)


def baseline_of(cases, got):
    return {"reported": sorted(c["id"] for c in cases if c["expect"] == "report" and got[c["id"]]),
            "safe_reported": sorted(c["id"] for c in cases if c["expect"] == "quiet" and got[c["id"]])}


def doc_table(text, start, end):
    m = re.search(re.escape(start) + r"\n(.*?)\n" + re.escape(end), text, re.S)
    return m.group(1) if m else None


def write():
    measured = {}
    for folder in (CASES, HELDOUT):
        cases = load_cases(folder)
        measured[folder] = cases, measure(cases)
        with open(os.path.join(folder, "baseline.json"), "w", encoding="utf-8") as fh:
            json.dump(baseline_of(*measured[folder]), fh, indent=1)
            fh.write("\n")
    for folder, rules, start, end in TABLES:
        cases, got = measured[folder]
        with open(DOC, encoding="utf-8") as fh:
            text = fh.read()
        old = doc_table(text, start, end)
        if old is None:
            raise SystemExit("references/recall.md has no table markers %s" % start)
        new = table(cases, got, rules)
        with open(DOC, "w", encoding="utf-8") as fh:
            fh.write(text.replace(start + "\n" + old + "\n" + end, start + "\n" + new + "\n" + end))
        print(new)


class Cases(unittest.TestCase):
    """Each case is well formed and reads as application code."""

    def test_shape(self):
        cases = load_cases() + load_cases(HELDOUT)
        ids = [c["id"] for c in cases]
        self.assertEqual(len(ids), len(set(ids)))
        known = {r.id for r in jh_rules.RULES}
        for case in cases:
            self.assertEqual(list(case), KEYS, case["id"])
            self.assertIn(case["expect"], ("report", "quiet"), case["id"])
            self.assertTrue(set(rules_of(case)) <= known, case["id"])
            self.assertTrue(case["id"].startswith("%s-%s-" % (case["lang"], rules_of(case)[0])), case["id"])
            self.assertTrue(isinstance(case["code"], list) and 5 <= len(case["code"]) <= 41, case["id"])
            self.assertTrue(1 <= case["line"] <= len(case["code"]), case["id"])
            self.assertFalse(jh_core.is_test_path(case["file"]), case["id"])
            if case["lang"] == FILES:
                self.assertIn(rules_of(case)[0], CORE_FILES, case["id"])
                continue
            self.assertIn(rules_of(case)[0], EIGHT | CORE_CODE, case["id"])
            sf = jh_core.source_from_text(case["file"], case["file"], code_of(case))
            self.assertEqual(sf.lang, case["lang"], case["id"])

    def test_no_complete_token_is_stored(self):
        for case in load_cases() + load_cases(HELDOUT):
            if case["rule"] == "JH101" and case["expect"] == "report":
                self.assertIn(MARK, code_of(case), case["id"])

    def test_every_table_rule_has_cases(self):
        rules = {rules_of(c)[0] for c in load_cases()}
        self.assertEqual(rules, EIGHT | CORE_CODE | CORE_FILES)


class Recall(unittest.TestCase):
    """What a default scan reports is what the baseline and the table say, for the cases the gaps were fixed with."""
    folder = CASES

    @classmethod
    def setUpClass(cls):
        cls.cases = load_cases(cls.folder)
        cls.got = measure(cls.cases)
        with open(os.path.join(cls.folder, "baseline.json"), encoding="utf-8") as fh:
            cls.baseline = json.load(fh)

    def test_no_flawed_file_lost(self):
        lost = [i for i in self.baseline["reported"] if not self.got[i]]
        self.assertEqual(lost, [], "flawed files no longer reported")

    def test_no_safe_file_newly_reported(self):
        now = baseline_of(self.cases, self.got)["safe_reported"]
        self.assertEqual(sorted(set(now) - set(self.baseline["safe_reported"])), [], "safe files now reported")

    def test_baseline_is_current(self):
        self.assertEqual(baseline_of(self.cases, self.got), self.baseline,
                         "run python3 tests/test_recall.py --write and say what changed")

    def test_the_documented_tables_are_measured(self):
        with open(DOC, encoding="utf-8") as fh:
            text = fh.read()
        tables = [t for t in TABLES if t[0] == self.folder]
        self.assertTrue(tables)
        for _, rules, start, end in tables:
            self.assertEqual(doc_table(text, start, end), table(self.cases, self.got, rules), start)


class HeldOutRecall(Recall):
    """The same, for the held-out cases."""
    folder = HELDOUT


if __name__ == "__main__":
    if "--write" in sys.argv:
        write()
    else:
        unittest.main()
