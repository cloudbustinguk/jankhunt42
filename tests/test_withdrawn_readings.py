"""Rules withdrawn from a language before 4.24.0 (jh_rules.WITHDRAWN_READINGS): nothing is reported by default, the
code still reads each sample when switched on, and the same rules keep reporting in every other language."""
import unittest

import _util  # noqa: F401  (puts scripts/ on the path)
import jh_rules
from jh_core import source_from_text
from jh_rules import ScanOptions, scan_sources


def found(rule, name, text):
    sf = source_from_text(name, "/fixture/" + name, text)
    return [(f.line, f.severity) for f in scan_sources([sf], ScanOptions(rule_ids={rule})).findings if f.rule == rule]


def switched_on(test):
    was = jh_rules.WITHDRAWN_READINGS_ON
    jh_rules.WITHDRAWN_READINGS_ON = True
    test.addCleanup(setattr, jh_rules, "WITHDRAWN_READINGS_ON", was)


# one sample per withdrawn (rule, language), shaped like what the rule reported on the release measurement's corpus
SAMPLES = {
    ("JH501", "markdown"): ("tests/STRATEGY.md", "# Strategy\n\nA bare `if status == 503: pytest.skip(...)` accepts both.\n"),
    ("JH501", "text"): ("tests/notes.txt", "Until the fixture lands: test.skip('flaky upload', async () => {})\n"),
    ("JH306", "toml"): ("pyproject.toml", "[tool.ruff]\n# a `# noqa: E501` in a Python file documents a long URL\n"
                                          "line-length = 100\n"),
    ("JH306", "yaml"): (".golangci.yml", "linters:\n  enable:\n    - nolintlint  # flags a nolint comment without a reason\n"),
    ("JH502", "ruby"): ("spec/editor_spec.rb", "RSpec.describe Editor do\n  subject { described_class.new.count }\n"
                                               "  it(\"returns the count\") { is_expected.to eq(0) }\nend\n"),
    ("JH502", "go"): ("engine_test.go", "package engine\n\nimport \"testing\"\n\nfunc TestEngines(t *testing.T) {\n"
                                        "\tfor _, engine := range engines {\n\t\ttest(t, engine)\n\t}\n}\n"),
    ("JH104", "c"): ("src/store.h", "inline void remove(Db& db, int id) {\n"
                                    "  std::string sql = \"DELETE FROM items WHERE id = \" + std::to_string(id);\n"
                                    "  db.exec(sql);\n}\n"),
    ("JH104", "cpp"): ("src/store.cpp", "void Store::remove(int id) {\n"
                                        "  std::string sql = \"DELETE FROM items WHERE id = \" + std::to_string(id);\n"
                                        "  db.exec(sql);\n}\n"),
    ("JH104", "dart"): ("lib/store.dart", "Future<void> remove(int id) async {\n  await db.customStatement(\n"
                                          "    'DELETE FROM ${table.actualTableName} WHERE id = ?', [id]);\n}\n"),
}


class WithdrawnReadings(unittest.TestCase):
    def test_every_withdrawn_reading_has_a_sample(self):
        self.assertEqual(set(SAMPLES), set(jh_rules.WITHDRAWN_READINGS))
        for (rule, lang), (name, text) in SAMPLES.items():
            self.assertEqual(source_from_text(name, "/fixture/" + name, text).lang, lang, name)

    def test_nothing_is_reported_by_default(self):
        for (rule, lang), (name, text) in SAMPLES.items():
            with self.subTest(rule=rule, lang=lang):
                self.assertEqual(found(rule, name, text), [])

    def test_the_code_still_reads_each_sample_when_switched_on(self):
        switched_on(self)
        for (rule, lang), (name, text) in SAMPLES.items():
            with self.subTest(rule=rule, lang=lang):
                self.assertEqual(len(found(rule, name, text)), 1)

    def test_the_same_rules_still_report_in_other_languages(self):
        kept = {
            "JH501": ("tests/test_upload.py", "import pytest\n\ndef test_upload():\n    pytest.skip('flaky')\n    assert send()\n"),
            "JH306": ("app/main.py", "import os  # noqa: F401\n"),
            "JH502": ("tests/cart.test.js", "test('adds an item', () => {\n  cart.add(item)\n})\n"),
            "JH104": ("app/db.py", "def find(cur, name):\n    cur.execute(\"SELECT * FROM users WHERE name = '\" + name + \"'\")\n"),
        }
        for rule, (name, text) in kept.items():
            with self.subTest(rule=rule):
                self.assertTrue(found(rule, name, text), name)


if __name__ == "__main__":
    unittest.main()
