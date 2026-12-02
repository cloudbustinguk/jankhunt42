"""Findings a review of sampled findings judged wrong, by rule: what is no longer reported, and beside each the
nearest shape that still is."""
import json
import os
import shutil
import tempfile
import unittest

import _util  # noqa: F401  (puts scripts/ on the path)
from jh_core import detect_kinds, source_from_text
from jh_rules import ScanOptions, scan_sources


def found(files, rule, root=None):
    """Findings of one rule on invented files. With root, the files are written there, so a check that looks for
    another file on disk (a lockfile) finds it."""
    sources = []
    for rel, text in files.items():
        path = os.path.join(root or "/fixture", rel)
        if root:
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w") as fh:
                fh.write(text)
        sources.append(source_from_text(rel, path, text))
    return sorted(((f.path, f.line, f.message) for f in scan_sources([s for s in sources if s],
                   ScanOptions(rule_ids={rule})).findings if f.rule == rule))


class LockfileMissing(unittest.TestCase):
    """JH423: Bun's text lockfile counts, and a package.json that declares no dependency has nothing to lock."""

    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="jh-lock-")
        self.addCleanup(shutil.rmtree, self.root, True)
        os.makedirs(os.path.join(self.root, ".git"))           # the walk up stops at the repository root

    PKG = json.dumps({"name": "app", "version": "1.0.0", "dependencies": {"left-pad": "1.3.0"}})

    def test_bun_lock_is_a_lockfile(self):
        self.assertEqual(found({"package.json": self.PKG, "bun.lock": '{\n  "lockfileVersion": 1,\n}\n'}, "JH423",
                               self.root), [])
        self.assertIn("package_lock", detect_kinds("bun.lock", "{}", "json"))

    def test_bun_lockb_and_the_others_still_count(self):
        for name in ("bun.lockb", "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "npm-shrinkwrap.json"):
            with self.subTest(name=name):
                root = tempfile.mkdtemp(prefix="jh-lock-", dir=self.root)
                os.makedirs(os.path.join(root, ".git"))
                self.assertEqual(found({"package.json": self.PKG, name: "x"}, "JH423", root), [])

    def test_no_lockfile_with_a_dependency_is_reported(self):
        for section in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"):
            with self.subTest(section=section):
                text = json.dumps({"name": "app", section: {"left-pad": "1.3.0"}})
                self.assertEqual([(p, n) for p, n, _ in found({"package.json": text}, "JH423", self.root)],
                                 [("package.json", 1)])
        # a name like bun.lock.bak, or a lockfile of another ecosystem, is not one
        self.assertEqual(len(found({"package.json": self.PKG, "bun.lock.bak": "x", "Cargo.lock": "x"}, "JH423",
                                   self.root)), 1)

    def test_a_package_json_that_declares_no_dependency_is_not_reported(self):
        for doc in ({"name": "tool", "version": "1.0.0", "scripts": {"build": "tsc"}},
                    {"name": "tool", "dependencies": {}, "devDependencies": {}},
                    {"name": "tool", "workspaces": ["packages/*"]}, {"name": "tool", "dependencies": None}):
            with self.subTest(doc=doc):
                self.assertEqual(found({"package.json": json.dumps(doc)}, "JH423", self.root), [])

    def test_what_cannot_be_read_as_declaring_nothing_is_still_reported(self):
        for text in ('{"name": "tool", "dependencies": {"a": "1"', "[]", '{"name": "tool", "dependencies": ["a"]}',
                     '{"name": "tool", "dependencies": "a"}'):
            with self.subTest(text=text):
                self.assertEqual(len(found({"package.json": text}, "JH423", self.root)), 1)


class DebugLeftover(unittest.TestCase):
    """JH204: console output in a JS/TS command-line program (it reads process.argv, calls process.exit or imports
    chalk) is what the program is for."""

    APP = "const total = order.items.length;\n%sconsole.log(total);\n"

    def lines(self, text, name="src/report.js"):
        return [n for _, n, _ in found({name: text}, "JH204")]

    def test_a_command_line_program_is_not_reported(self):
        for signal in ("const [, , input] = process.argv;\n", "if (!ok) process.exit(1);\n",
                       "if (!ok) { process.exit (2); }\n", "const chalk = require('chalk');\n",
                       'import chalk from "chalk";\n', "const { default: chalk } = await import('chalk');\n",
                       "const args = process.argv.slice(2);\n"):
            for name in ("src/report.js", "src/report.ts", "lib/report.mjs"):
                with self.subTest(signal=signal, name=name):
                    self.assertEqual(self.lines(self.APP % signal, name), [])

    def test_app_code_is_still_reported(self):
        self.assertEqual(self.lines(self.APP % ""), [2])
        for near in ("const env = process.env.NODE_ENV;\n", "// run with: node report.js --all (reads process.argv)\n",
                     "const usage = 'call process.exit(1) when done';\n", "const chalkboard = require('chalkboard');\n",
                     "import chalk from './chalk';\n", "process.on('exit', done);\n",
                     "// import chalk from 'chalk' once the colours are agreed\n"):
            with self.subTest(near=near):
                self.assertEqual(self.lines(self.APP % near), [3])

    def test_a_debugger_statement_is_still_reported_in_a_command_line_program(self):
        self.assertEqual(self.lines("const args = process.argv;\ndebugger;\nconsole.log(args);\n"), [2])
        self.assertEqual(self.lines("const args = process.argv;\nconsole.log(args);\ndebugger;\n"), [3])

    def test_python_is_unchanged(self):
        self.assertEqual(self.lines("import sys\nargs = sys.argv\nbreakpoint()\n", "app/run.py"), [3])


if __name__ == "__main__":
    unittest.main()
