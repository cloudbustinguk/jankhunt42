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


def n8n_export(*nodes):
    return json.dumps({"name": "flow", "nodes": [dict({"id": str(i), "name": "n%d" % i, "typeVersion": 1,
                                                         "position": [0, 0]}, **n) for i, n in enumerate(nodes)],
                       "connections": {}}, indent=2)


def http_node(**params):
    return {"type": "n8n-nodes-base.httpRequest", "parameters": dict({"url": "https://api.example.invalid/v1"}, **params)}


class N8nSecrets(unittest.TestCase):
    """JH101 in n8n exports: a value beside a secret-looking name is read as the line patterns read a quoted
    credential, fill-in text is not a secret, and an expression is never a literal."""

    KEY14 = "a8Kd03" + "LmZq71Px"
    HEX64 = "3f9a1c7e" * 8

    def sites(self, *nodes):
        out = [f.extra["json_pointers"] for f in scan_sources([source_from_text("flows/export.json", "/fixture/flows/export.json",
               n8n_export(*nodes))], ScanOptions(rule_ids={"JH101"})).findings if f.extra.get("json_pointers")]
        return out[0] if out else []

    def test_a_key_of_letters_and_digits_and_a_hex_key_are_reported(self):
        for value in (self.KEY14, self.HEX64, "Bearer " + self.KEY14, "Basic " + self.HEX64):
            with self.subTest(value=value):
                self.assertEqual(self.sites(http_node(apiKey=value)), ["/nodes/0/parameters/apiKey"])
                self.assertEqual(self.sites(http_node(headerParameters={"parameters": [
                    {"name": "Authorization", "value": value}]})), ["/nodes/0/parameters/headerParameters/parameters/0/value"])

    def test_fill_in_text_is_not_reported(self):
        for value in ("YOUR_API_KEY_HERE", "PASTE_TOKEN_HERE_1", "your-api-key-1", "Bearer your_token_1", "undefined",
                      "XXXXXXXXXXXX", "sk-xxxx1234xxxx", "12345678********", "$API_KEY_1", "${N8N_TOKEN}1",
                      "Bearer <token>", "abcdefghijkl", "1234567890123", "my test token 1", "sk_test_4eC39HqLyjWDarjtT1",
                      "demo1234demo"):
            with self.subTest(value=value):
                self.assertEqual(self.sites(http_node(apiKey=value)), [])

    def test_an_expression_is_not_a_literal(self):
        for value in ("={{ $env.API_TOKEN }}", "={{ 'Bearer ' + $json.token }}", "Bearer {{ $credentials.key }}",
                      "={{ 'password: Hunter2xyz9' }}"):
            with self.subTest(value=value):
                self.assertEqual(self.sites(http_node(apiKey=value)), [])
        for value in ("=password={{ $json.password }}&user=svc", "=Server=db;Password={{ $json.pw }};",
                      '={{ { "apiKey": "YOUR_API_KEY_HERE" } }}'):
            with self.subTest(value=value):
                self.assertEqual(self.sites(http_node(body=value)), [])

    def test_a_quoted_literal_inside_an_expression_is_still_a_secret(self):
        for value in ('={{ { "apiKey": "%s" } }}' % self.KEY14, "={{ { 'api_key': 'Bearer %s' } }}" % self.KEY14):
            with self.subTest(value=value):
                self.assertEqual(self.sites(http_node(body=value)), ["/nodes/0/parameters/body"])

    def test_a_sticky_note_is_still_read(self):
        # a note can hold a real key, and the line patterns do not read `apiKey = \"...\"` inside a JSON string, so
        # sticky notes are still read as parameters; their fill-in text is not a secret
        note = {"type": "n8n-nodes-base.stickyNote", "parameters": {"content": 'apiKey = "%s"' % self.KEY14}}
        self.assertEqual(self.sites(note), ["/nodes/0/parameters/content"])
        for text in ("## Setup\nSet your api_key: YOUR_API_KEY_HERE", "Replace token: xxxxxxxx",
                     "Use Authorization: Bearer <token>"):
            with self.subTest(text=text):
                self.assertEqual(self.sites({"type": "n8n-nodes-base.stickyNote", "parameters": {"content": text}}), [])


class SecretsBaseline(unittest.TestCase):
    """JH101: a hashed_secret line of a .secrets.baseline holds a hash a secret scanner wrote."""

    LINE = '      "hashed_secret": "%s",\n' % ("9d4e1e23bd5b727046a9e3b4b7db57bd8d6ee684")
    TEXT = '{\n  "results": {\n    "app/settings.py": [\n    {\n%s      "line_number": 12\n    }\n  ]}\n}\n'

    def test_a_hash_in_the_baseline_is_not_reported(self):
        self.assertEqual(found({".secrets.baseline": self.TEXT % self.LINE}, "JH101"), [])

    def test_the_same_line_elsewhere_and_a_real_token_in_the_baseline_are_reported(self):
        self.assertEqual(len(found({"config/scanner.json": self.TEXT % self.LINE}, "JH101")), 1)
        token = "ghp" + "_" + "a1B2" * 10
        self.assertEqual(len(found({".secrets.baseline": self.TEXT % ('      "note": "%s",\n' % token)}, "JH101")), 1)
        self.assertEqual(len(found({".secrets.baseline": self.TEXT % ('      "hashed_secret": "%s",\n' % token)}, "JH101")), 1)


if __name__ == "__main__":
    unittest.main()
