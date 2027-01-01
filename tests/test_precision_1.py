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

    def test_a_service_is_not_a_command_line_program(self):
        # a server calls process.exit in its shutdown handler and may read its port from process.argv
        for service in ("app.listen(3000);\n", "const server = http.createServer(handler);\n",
                        "router.get('/health', ok);\n", "import express from 'express';\n",
                        "const fastify = require('fastify');\n", "import { NextResponse } from 'next/server';\n"):
            for signal in ("process.on('SIGTERM', () => process.exit(0));\n", "const port = process.argv[2];\n",
                           "import chalk from 'chalk';\n"):
                with self.subTest(service=service, signal=signal):
                    self.assertEqual(self.lines(self.APP % (service + signal)), [4])
        # the words in a comment or in a string make no service
        for near in ("// app.listen(3000) is in server.js\n", "const help = 'run createServer() first';\n",
                     "// import express from 'express'\n", "const listener = makeListener();\n"):
            with self.subTest(near=near):
                self.assertEqual(self.lines(self.APP % (near + "if (!ok) process.exit(1);\n")), [])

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
                      "XXXXXXXXXXXX", "sk-xxxx1234xxxx", "12345678********", "$API_KEY_1", "${N8N_TOKEN_2}", "${secrets.token1}",
                      "Bearer <token>", "<api-key>", "Bearer $API_TOKEN_1"):
            with self.subTest(value=value):
                self.assertEqual(self.sites(http_node(apiKey=value)), [])

    def lead(self, *nodes):
        found = [f for f in scan_sources([source_from_text("flows/export.json", "/fixture/flows/export.json", n8n_export(*nodes))],
                                         ScanOptions(rule_ids={"JH101"})).findings if f.extra.get("json_pointers")]
        self.assertLessEqual(len(found), 1)
        return found[0] if found else None

    def test_a_value_with_an_example_word_is_still_reported_one_level_lower(self):
        # test, demo, sample...: usually an example, and a real credential can hold one too (a test system's key)
        import jh_rules
        for node in (http_node(apiKey="my test token 1"), http_node(apiKey="sk_test_4eC39HqLyjWDarjtT1"),
                     http_node(apiKey="demo1234demo"), http_node(password="changeme123"),
                     http_node(apiKey="Bearer sample1234token"),
                     http_node(url="https://api.example.invalid/v1?api_key=demo1234demo5678&page=1"),
                     http_node(url="postgres://svc:demo1234demo@db.example.invalid/app"),
                     http_node(headers='{"Authorization": "Bearer demo1234demo5678"}'),
                     http_node(headers='{"X-Api-Key": "demo1234demo"}'),          # read as a header list, by name
                     http_node(headers='[{"name": "X-Api-Key", "value": "sample-key-for-docs"}]')):
            with self.subTest(node=str(node["parameters"])[:70]):
                f = self.lead(node)
                self.assertIsNotNone(f)
                self.assertEqual((f.severity, f.confidence, f.message), ("major", "medium", jh_rules.N8N_EXAMPLE_MESSAGE))
                self.assertIs(f.extra.get("example_words_only"), True)
                self.assertEqual(len(f.extra["json_pointers"]), 1)

    def test_a_password_built_on_passw_or_secret_is_reported_as_before(self):
        # these words say what a value is, not that it is an example: a weak real password is often built on one
        for node in (http_node(password="Passw" + "0rd2024"), http_node(apiKey="MySecret" + "99x"),
                     http_node(password="s3cret" + "Passw" + "ord1"),
                     http_node(url="postgres://svc:" + "Passw" + "0rd2024@db.example.invalid/app")):
            with self.subTest(node=str(node["parameters"])[:50]):
                f = self.lead(node)
                self.assertIsNotNone(f)
                self.assertEqual((f.severity, f.confidence), ("critical", "high"))
                self.assertNotIn("example_words_only", f.extra)
                self.assertNotIn("example value", f.message)

    def test_one_other_value_keeps_the_export_critical(self):
        f = self.lead(http_node(apiKey="demo1234demo"), http_node(apiKey=self.KEY14))
        self.assertEqual((f.severity, f.confidence), ("critical", "high"))
        self.assertNotIn("example_words_only", f.extra)
        self.assertEqual(f.extra["json_pointers"], ["/nodes/0/parameters/apiKey", "/nodes/1/parameters/apiKey"])
        # a header list with one of each is one site, and not an example
        mixed = '{"X-Api-Key": "demo1234demo5678", "Authorization": "Bearer %s"}' % self.KEY14
        self.assertEqual(self.lead(http_node(headers=mixed)).severity, "critical")
        by_name = '{"X-Api-Key": "demo1234demo", "X-Token": "%s"}' % ("correct" + "horse" + "battery")
        self.assertEqual(self.lead(http_node(headers=by_name)).severity, "critical")

    def test_the_example_words_are_the_line_patterns_words_without_secret_and_passw(self):
        import jh_n8n
        import jh_rules
        refused = jh_rules._CRED_DENY[jh_rules._CRED_DENY.index("(?i:") + 4:-2].split("|")
        example = jh_n8n._EXAMPLE_WORD.pattern[len("(?i)"):].split("|")
        self.assertEqual(sorted(refused), sorted(example + ["secret", "passw"]))

    def test_a_value_is_fill_in_text_on_what_it_says_not_on_what_it_lacks(self):
        # letters only, digits only, or a phrase: in an export these are literals, and beside a secret-looking
        # name they are reported as before
        for value in ("correct" + "horse" + "battery", "correct horse battery staple", "1234567890123", "abcdefghijkl",
                      "Bearer " + "correct" + "horse" + "battery"):
            with self.subTest(value=value):
                self.assertEqual(self.sites(http_node(apiKey=value)), ["/nodes/0/parameters/apiKey"])

    def test_a_place_for_a_credential_inside_a_longer_value(self):
        # a URL or a body written with api_key=YOUR_API_KEY_HERE holds a place for a credential, not one
        for value in ("https://api.example.invalid/v1?api_key=YOUR_API_KEY_HERE&page=1",
                      "https://api.example.invalid/v1?api_key=<api-key>",
                      "Authorization: Bearer PASTE_TOKEN_HERE_1",
                      "postgres://svc:YOUR_PASSWORD_HERE@db.example.invalid/app"):
            with self.subTest(value=value):
                self.assertEqual(self.sites(http_node(url=value)), [])
        for value in ("https://api.example.invalid/v1?api_key=%s&page=1" % self.KEY14,
                      "postgres://svc:%s@db.example.invalid/app" % self.KEY14,
                      "https://api.example.invalid/v1?api_key=YOUR_API_KEY_HERE&token=%s" % self.KEY14):
            with self.subTest(value=value.replace(self.KEY14, "<key>")):
                self.assertEqual(self.sites(http_node(url=value)), ["/nodes/0/parameters/url"])

    def test_a_known_token_format_always_counts(self):
        token = "ghp" + "_" + "a1B2" * 9
        for value in ("https://hooks.example.invalid/in?ref=" + token, "see your notes: " + token):
            with self.subTest(value=value.replace(token, "<token>")):
                self.assertEqual(self.sites(http_node(url=value)), ["/nodes/0/parameters/url"])

    def test_a_dollar_inside_a_value_is_part_of_it(self):
        # only a value that is one variable reference is fill-in text; a password may hold a '$'
        for value in ("Tr0ub4dor" + "$" + "Kx7Lm", "$" + "tr0ngKx7Lm9", "a8Kd03" + "$" + "{Lm}Zq71Px"):
            with self.subTest(value=value):
                self.assertEqual(self.sites(http_node(apiKey=value)), ["/nodes/0/parameters/apiKey"])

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
        token = "ghp" + "_" + "a9Zk7Qw2Lx4Vb8Nm1Rt6Yc3Hd5Jf0PgSuEiOaTr"
        self.assertEqual(len(found({".secrets.baseline": self.TEXT % ('      "note": "%s",\n' % token)}, "JH101")), 1)
        self.assertEqual(len(found({".secrets.baseline": self.TEXT % ('      "hashed_secret": "%s",\n' % token)}, "JH101")), 1)


class DynamicSql(unittest.TestCase):
    """JH104: a name put into SQL whose every assignment above, in the same function, is fixed text is not dynamic
    SQL. Anything else is reported as before."""

    def lines(self, text, name="db.py"):
        return [n for _, n, _ in found({name: text}, "JH104")]

    def test_fixed_names_are_not_reported(self):
        cases = {
            "a literal": 'def f(cur, uid):\n    table = "users"\n    cur.execute(f"SELECT * FROM {table} WHERE id = %s", (uid,))\n',
            "a choice of literals": 'def f(cur, desc):\n    order = "DESC" if desc else "ASC"\n'
                                    '    cur.execute("SELECT * FROM t ORDER BY id " + order)\n',
            "literals joined": 'def f(cur):\n    cols = "a, " + "b"\n    cur.execute("SELECT " + cols + " FROM t")\n',
            "two literal branches": 'def f(cur, desc):\n    if desc:\n        order = "DESC"\n    else:\n        order = "ASC"\n'
                                    '    cur.execute("SELECT * FROM t ORDER BY id %s" % order)\n',
            "a literal list's loop variable": 'def f(cur):\n    for col in ["a", "b"]:\n        cur.execute("SELECT %s FROM t" % col)\n',
            "placeholders": 'def f(cur, ids):\n    marks = ",".join("%s" for _ in ids)\n'
                            '    cur.execute("SELECT * FROM t WHERE id IN (" + marks + ")", ids)\n',
            "appended placeholders": 'def f(cur):\n    where = "a = ?"\n    where += " AND b = ?"\n'
                                     '    cur.execute("SELECT * FROM t WHERE " + where, (1, 2))\n',
            "an identifier escape": 'def f(cur, t):\n    name = sql.Identifier(t)\n    cur.execute("SELECT * FROM {}".format(name))\n',
            "quote_ident": 'def f(cur, t):\n    name = quote_ident(t, cur)\n    cur.execute("SELECT * FROM " + name)\n',
            "a quoting helper": 'def f(cur, t):\n    name = \'"\' + t.replace(\'"\', \'""\') + \'"\'\n'
                                '    cur.execute("SELECT * FROM " + name)\n',
        }
        for what, text in cases.items():
            with self.subTest(what=what):
                self.assertEqual(self.lines(text), [])
        js = {
            "a literal": 'async function list(db, id) {\n  const table = "users";\n'
                         '  return db.query(`SELECT * FROM ${table} WHERE id = $1`, [id]);\n}\n',
            "a ternary": 'async function list(db, desc) {\n  const dir = desc ? "DESC" : "ASC";\n'
                         '  return db.query("SELECT * FROM t ORDER BY id " + dir);\n}\n',
            "placeholders": 'async function list(db, ids) {\n  const marks = ids.map(() => "?").join(",");\n'
                            '  return db.query("SELECT * FROM t WHERE id IN (" + marks + ")", ids);\n}\n',
            "escape.tableName": 'async function list(db, t) {\n  const name = escape.tableName(t);\n'
                                '  return db.query(`SELECT * FROM ${name}`);\n}\n',
        }
        for what, text in js.items():
            with self.subTest(js=what):
                self.assertEqual(self.lines(text, "db.js"), [])
        self.assertEqual(self.lines('func list(db *sql.DB) {\n\ttable := "users"\n\tdb.Query("SELECT * FROM " + table)\n}\n',
                                    "db.go"), [])

    def test_anything_else_is_still_reported(self):
        cases = {
            "a parameter": ('def f(cur, table):\n    cur.execute(f"SELECT * FROM {table}")\n', [2]),
            "a second assignment that is not fixed": ('def f(cur, req):\n    order = "ASC"\n    if req.desc: order = req.args["o"]\n'
                                                      '    cur.execute("SELECT * FROM t ORDER BY id " + order)\n', [4]),
            "another list's loop variable": ('def f(cur, cols):\n    for col in cols:\n        cur.execute("SELECT %s FROM t" % col)\n', [3]),
            "no visible assignment": ('def f(cur):\n    cur.execute("SELECT * FROM " + table)\n', [2]),
            "a call beside the name": ('def f(cur, t):\n    table = "x"\n    cur.execute("SELECT * FROM " + table + str(t))\n', [3]),
            "a keyword argument of the same name": ('def f(cur):\n    g(order="x")\n    cur.execute("SELECT * FROM t ORDER BY " + order)\n', [3]),
            "unpacked": ('def f(cur, r):\n    order = "a"\n    order, x = r\n    cur.execute("SELECT * FROM t ORDER BY " + order)\n', [4]),
            "appended input": ('def f(cur, u):\n    where = "a = ?"\n    where += u\n    cur.execute("SELECT * FROM t WHERE " + where, (1,))\n', [4]),
            "an f-string": ('def f(cur, u):\n    col = f"{u}_id"\n    cur.execute("SELECT " + col + " FROM t")\n', [3]),
            "a ternary with a value": ('def f(cur, u, d):\n    order = "a" if d else u\n    cur.execute("SELECT * FROM t ORDER BY " + order)\n', [3]),
            "a join of names": ('def f(cur, cols):\n    names = ", ".join(cols)\n    cur.execute("SELECT " + names + " FROM t")\n', [3]),
            "an escape and more": ('def f(cur, t, u):\n    name = sql.Identifier(t) + str(u)\n    cur.execute("SELECT * FROM " + name)\n', [3]),
            "bound by as": ('def f(cur):\n    with open("t") as table:\n        cur.execute("SELECT * FROM " + table)\n', [3]),
            "assigned only in another function": ('def g():\n    table = "x"\n\n\ndef f(cur):\n    cur.execute("SELECT * FROM " + table)\n', [6]),
        }
        for what, (text, want) in cases.items():
            with self.subTest(what=what):
                self.assertEqual(self.lines(text), want)
        js = {
            "a parameter": ('async function list(db, table) {\n  return db.query(`SELECT * FROM ${table}`);\n}\n', [2]),
            "a method's parameter, with the name assigned in the method above":
                ('class R {\n  other() {\n    const table = "x";\n  }\n  async list(table) {\n'
                 '    return this.db.query(`SELECT * FROM ${table}`);\n  }\n}\n', [6]),
            "another line of the template": ('async function list(db, id) {\n  const table = "users";\n'
                                             '  return db.query(`SELECT * FROM ${table}\n    WHERE id = ${id}`);\n}\n', [3]),
            "a chain continued on the next line": ('async function list(db, id) {\n  const table = "users";\n'
                                                   '  return db.query("SELECT * FROM " + table\n    + " WHERE id = " + id);\n}\n', [3]),
        }
        for what, (text, want) in js.items():
            with self.subTest(js=what):
                self.assertEqual(self.lines(text, "db.js"), want)

    def test_a_name_assigned_too_far_above_is_not_seen(self):
        text = 'def f(cur):\n    table = "users"\n' + "    x = 1\n" * 61 + '    cur.execute("SELECT * FROM " + table)\n'
        self.assertEqual(self.lines(text), [64])
        near = 'def f(cur):\n    table = "users"\n' + "    x = 1\n" * 50 + '    cur.execute("SELECT * FROM " + table)\n'
        self.assertEqual(self.lines(near), [])

    def test_a_long_line_is_read_in_bounded_time(self):
        import time
        for line in ('    cur.execute("SELECT * FROM " + ' + " + ".join(["a"] * 4000) + ")\n",
                     '    cur.execute(f"SELECT * FROM {' + "x" * 50000 + '}")\n',
                     '    t = "' + "'" * 30000 + '"\n    cur.execute("SELECT * FROM " + t)\n'):
            start = time.process_time()
            self.lines("def f(cur):\n" + line)
            self.assertLess(time.process_time() - start, 2.0)


class AssertingHelpers(unittest.TestCase):
    """JH502: a test that calls a helper which asserts, defined in a test file or a test-support folder of the same
    project, asserts through it."""

    def lines(self, files, path):
        return [n for p, n, _ in found(files, "JH502") if p == path]

    PY_TEST = "def test_login():\n    user = make_user()\n    check_logged_in(user)\n"

    def test_a_python_helper_in_another_test_file_asserts(self):
        for helper in ("def check_logged_in(user):\n    assert user.session\n",
                       "def check_logged_in(user):\n    if not user.session:\n        raise AssertionError('no session')\n",
                       "def check_logged_in(\n    user,\n    strict=True,\n):\n    assert user.session\n",
                       "class Base:\n    def check_logged_in(self, user):\n        self.assertTrue(user.session)\n"):
            for where in ("tests/helpers.py", "tests/conftest.py", "testing/support.py", "helpers/auth.py",
                          "harness/auth.py"):
                with self.subTest(helper=helper[:30], where=where):
                    self.assertEqual(self.lines({"tests/test_login.py": self.PY_TEST, where: helper},
                                                "tests/test_login.py"), [])

    def test_a_raise_is_an_assertion_only_when_it_says_so(self):
        # what is raised is named for an assertion, or the helper is named for checking
        test = "def test_login():\n    step(make_user())\n"
        for raised in ("AssertionError('no session')", "self.failureException('no session')", "errors.ExpectationFailed()",
                       "ResultMismatch(user)"):
            with self.subTest(raised=raised):
                helper = "def step(user):\n    if not user.session:\n        raise %s\n" % raised
                self.assertEqual(self.lines({"tests/test_login.py": test, "tests/steps.py": helper}, "tests/test_login.py"), [])
        for name in ("check_step", "verify_user", "must_be_in", "assertSession"):
            with self.subTest(name=name):
                helper = "def %s(user):\n    if not user.session:\n        raise ValueError('no session')\n" % name
                self.assertEqual(self.lines({"tests/test_login.py": test.replace("step(", name + "("), "tests/steps.py": helper},
                                            "tests/test_login.py"), [])
        # a loader that raises on a missing file, a builder that raises on bad arguments: nothing about the result
        for raised in ("ValueError('no session')", "RuntimeError('no database')", "FileNotFoundError(path)", "KeyError(name)"):
            with self.subTest(raised=raised):
                helper = "def step(user):\n    if not user.session:\n        raise %s\n    return user\n" % raised
                self.assertEqual(self.lines({"tests/test_login.py": test, "tests/steps.py": helper}, "tests/test_login.py"), [1])

    def test_a_throw_is_an_assertion_only_when_it_says_so(self):
        spec = "test('logs in', async () => {\n  await step('ann');\n});\n"
        for thrown, lines in (("new AssertionError({ message: 'x' })", []), ("new assert.AssertionError({})", []),
                              ("new ExpectationFailed('x')", []), ("new Error('no name')", [1]), ("err", [1])):
            with self.subTest(thrown=thrown):
                helper = "export function step(name) {\n  if (!name) throw %s;\n  return name;\n}\n" % thrown
                self.assertEqual(self.lines({"tests/login.spec.js": spec, "tests/support/steps.js": helper},
                                            "tests/login.spec.js"), lines)
        helper = "export function checkStep(name) {\n  if (!name) throw new Error('no name');\n}\n"
        self.assertEqual(self.lines({"tests/login.spec.js": spec.replace("step(", "checkStep("),
                                     "tests/support/steps.js": helper}, "tests/login.spec.js"), [])

    def test_a_file_named_for_testing_holds_helpers_wherever_it_lies(self):
        test = "def test_export():\n    link_all(build())\n"
        helper = "def link_all(jobs):\n    for job in jobs:\n        assert job.ok\n"
        for where in ("app/scorecard/export_testing_utils.py", "app/testing.py", "pkg/TestHelpers.py", "pkg/testutils.py",
                      "pkg/test_support.py", "pkg/apiTestingTools.py"):
            with self.subTest(where=where):
                self.assertEqual(self.lines({"tests/test_export.py": test, where: helper}, "tests/test_export.py"), [])
        # the letters t-e-s-t inside another word name nothing
        for where in ("app/contest.py", "app/latest_utils.py", "app/attestation.py", "app/protesting.py", "app/export.py",
                      "app/test.py"):
            with self.subTest(where=where):
                self.assertEqual(self.lines({"tests/test_export.py": test, where: helper}, "tests/test_export.py"), [1])

    def test_a_helper_named_test_and_one_in_the_same_file(self):
        helper = "def test_session_of(user):\n    assert user.session\n"
        self.assertEqual(self.lines({"tests/test_login.py": "def test_login():\n    test_session_of(make_user())\n",
                                     "tests/test_common.py": helper}, "tests/test_login.py"), [])

    def test_a_helper_that_does_not_assert_or_is_not_in_a_test_path_still_leaves_the_test_reported(self):
        cases = {
            "the helper does not assert": {"tests/helpers.py": "def check_logged_in(user):\n    return user.session\n"},
            "the helper is app code": {"app/auth.py": "def check_logged_in(user):\n    assert user.session\n"},
            "no helper at all": {},
            "a helper of another name": {"tests/helpers.py": "def check_other(user):\n    assert user\n"},
            "an assertion only in a string": {"tests/helpers.py": "def check_logged_in(user):\n    return 'assert user'\n"},
        }
        for what, extra in cases.items():
            with self.subTest(what=what):
                files = dict({"tests/test_login.py": self.PY_TEST}, **extra)
                self.assertEqual(self.lines(files, "tests/test_login.py"), [1])

    def test_a_same_named_function_in_the_test_file_that_does_not_assert_shadows_the_helper(self):
        test = self.PY_TEST + "\n\ndef check_logged_in(user):\n    print(user)\n"
        self.assertEqual(self.lines({"tests/test_login.py": test,
                                     "tests/helpers.py": "def check_logged_in(user):\n    assert user.session\n"},
                                    "tests/test_login.py"), [1])

    def test_a_generic_name_does_not_count(self):
        test = "def test_login():\n    run(make_user())\n"
        self.assertEqual(self.lines({"tests/test_login.py": test, "tests/helpers.py": "def run(user):\n    assert user\n"},
                                    "tests/test_login.py"), [1])

    def test_js_and_cypress_page_objects(self):
        spec = "test('logs in', async () => {\n  await loginPage.loginAs('ann');\n});\n"
        for where, helper in (("cypress/pages/login.js", "class LoginPage {\n  loginAs(name) {\n    cy.get('#u').type(name);\n"
                                                          "    cy.get('#ok').should('be.visible');\n  }\n}\n"),
                              ("tests/support/login.ts", "export async function loginAs(name: string) {\n"
                                                         "  if (!name) throw new AssertionError({ message: 'no name' });\n}\n"),
                              ("test/helpers.js", "const loginAs = async (name) => {\n  expect(name).toBeTruthy();\n};\n")):
            with self.subTest(where=where):
                self.assertEqual(self.lines({"tests/login.spec.js": spec, where: helper}, "tests/login.spec.js"), [])
        self.assertEqual(self.lines({"tests/login.spec.js": spec,
                                     "src/pages/login.js": "export function loginAs(n) {\n  expect(n);\n}\n"},
                                    "tests/login.spec.js"), [1])

    def test_rust_helpers_assert_with_a_macro_not_unwrap(self):
        test = "#[test]\nfn parses() {\n    let v = load();\n    ensure_valid(&v);\n}\n"
        self.assertEqual(self.lines({"tests/parse.rs": test,
                                     "tests/common/mod.rs": "pub fn ensure_valid(v: &V) {\n    assert!(v.ok);\n}\n"},
                                    "tests/parse.rs"), [])
        self.assertEqual(self.lines({"tests/parse.rs": test,
                                     "tests/common/mod.rs": "pub fn ensure_valid(v: &V) {\n    v.check().unwrap();\n}\n"},
                                    "tests/parse.rs"), [2])

    def test_an_underscore_alias_of_pytest(self):
        test = "import pytest as _pytest\n\n\ndef test_bad():\n    with _pytest.raises(ValueError):\n        parse('x')\n"
        self.assertEqual(self.lines({"tests/test_parse.py": test}, "tests/test_parse.py"), [])
        self.assertEqual(self.lines({"tests/test_parse.py": test.replace("_pytest.raises", "_pytest.fixture")},
                                    "tests/test_parse.py"), [4])

    def test_a_test_of_the_same_name_elsewhere_is_not_a_call(self):
        # an asserting test_create in one file does not make another file's test_create assert through it
        self.assertEqual(self.lines({"tests/test_a.py": "def test_create():\n    assert make() == 1\n",
                                     "tests/test_b.py": "def test_create():\n    make()\n"}, "tests/test_b.py"), [1])
        # nor does a test's own def line count as a call of itself, when its body would make it a helper
        raising = "def test_create():\n    if make() != 1:\n        raise ResultMismatch('bad')\n"
        self.assertEqual(self.lines({"tests/test_b.py": raising}, "tests/test_b.py"), [1])
        alias = "import pytest as _pytest\n\n\ndef test_bad():\n    with _pytest.warns(UserWarning):\n        parse('x')\n"
        self.assertEqual(self.lines({"tests/test_parse.py": alias}, "tests/test_parse.py"), [])

    def test_a_def_nested_in_a_test_is_part_of_it(self):
        test = ("def test_outer():\n    def test_inner(x):\n        return x * 2\n    assert test_inner(2) == 4\n\n\n"
                "def test_empty():\n    def helper():\n        return 1\n    helper()\n")
        self.assertEqual(self.lines({"tests/test_nest.py": test}, "tests/test_nest.py"), [7])

    def test_a_conditional_skip_is_a_skip_and_not_a_test(self):
        # test.skip(condition, reason) is not a test block of its own (JH502); it is still a skipped test (JH501):
        # when the condition holds the test stops there, and a control that disappeared would skip, not fail
        spec = ("test('a', async ({ page, isMobile }) => {\n  test.skip(browserName === 'webkit', 'not there');\n"
                "  test.skip(isMobile, 'desktop only');\n  await expect(page).toHaveTitle('x');\n});\n")
        self.assertEqual(self.lines({"tests/a.spec.ts": spec}, "tests/a.spec.ts"), [])
        self.assertEqual([n for _, n, _ in found({"tests/a.spec.ts": spec}, "JH501")], [2, 3])
        titled = "test.skip('later', async () => {\n  await run();\n});\n"
        self.assertEqual([n for _, n, _ in found({"tests/b.spec.ts": titled}, "JH501")], [1])
        self.assertEqual([n for _, n, _ in found({"tests/b.spec.ts": "describe.skip(flag, () => {});\n"}, "JH501")], [1])

    def test_collection_is_bounded(self):
        import jh_checks
        big = "def check_big(x):\n    assert x\n" + "x = 1\n" * (jh_checks.HELPER_FILE_LINES + 1)
        self.assertEqual(self.lines({"tests/test_login.py": "def test_a():\n    check_big(1)\n", "tests/helpers.py": big},
                                    "tests/test_login.py"), [1])


if __name__ == "__main__":
    unittest.main()
