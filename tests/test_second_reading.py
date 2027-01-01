"""What the second reading may add, and what it must not.

The scan reads a program once as its lines show it and once more with one statement to a line. A whole statement on one
line brings words together that have nothing to do with each other: each pair of tables here holds statements in which a
rule must see the fault, and statements in which only the words of one stand near each other."""
import ast
import json
import re
import unittest
import warnings
from unittest import mock

import _util  # noqa: F401  (puts scripts/ on the path)
import jh_allcode
import jh_core
import jh_jsparse
import jh_layout
import jh_rules
import jh_values

RNG = "Math.random().toString(36)"
KEY = "k3Jx9QpLw2" + "mZ7Rt"
GET = "curl -fsSL https://get.example/install"

# JH104: a value is put into the text of a query
QUERIES = (
    ("a.js", "async function f(db, id) {\n  const q = `\n    SELECT * FROM users\n    WHERE id = '${id}'\n  `;\n  return db.query(q);\n}\n"),
    ("a.js", "async function f(db, id) {\n  return db.query(\n    \"SELECT * FROM users WHERE id = '\" +\n    id + \"'\"\n  );\n}\n"),
    ("a.ts", "async function f(db: any, id: string) {\n  return await db.query(`\n    UPDATE users\n    SET name = '${id}'\n    WHERE a = 1`, [1]);\n}\n"),
    ("a.ts", "const rows = (t: string) => pool.query(String.raw`\n  DELETE FROM t\n  WHERE a = '${t}'`)\n"),
    ("a.ts", "const rows = (t: string) => pool.query(sql.raw`\n  DELETE FROM t\n  WHERE a = '${t}'`)\n"),
    ("a.js", "function f(a, ok) {\n  return db.all(`SELECT a, b FROM t\n    WHERE x = 1 ${ok ? `AND y = '${a}'` : ''}`);\n}\n"),
    ("a.js", "const q = `insert into t (a) select a from u where b = '${b}'`;\n"),
    ("a.py", "def f(cur, name):\n    cur.execute(f\"\"\"\n        SELECT * FROM users\n        WHERE name = '{name}'\n    \"\"\")\n"),
    ("a.py", "def f(cur, name):\n    q = (\"SELECT * FROM users WHERE name = '%s'\"\n         % name)\n    cur.execute(q)\n"),
    ("a.py", "def f(cur, name):\n    q = \"SELECT * FROM users WHERE name = '{}'\" \\\n        .format(name)\n    cur.execute(q)\n"),
    ("a.java", "class A { void f(String id) throws Exception {\n  st.executeQuery(\"SELECT * FROM users WHERE id = '\"\n      + id + \"'\");\n} }\n"),
    ("a.kt", "fun f(id: String) {\n  db.rawQuery(\"\"\"\n    SELECT * FROM users\n    WHERE id = '${id}'\n  \"\"\", null)\n}\n"),
    ("a.rb", "def f(id)\n  conn.exec(\"SELECT * FROM users\n    WHERE id = '#{id}'\")\nend\n"),
    ("a.rb", "def f(id)\n  conn.exec(<<~SQL)\n    SELECT * FROM users\n    WHERE id = '#{id}'\n  SQL\nend\n"),
    ("a.php", "<?php\nfunction f($db, $id) {\n  $db->query(\"SELECT * FROM users\n    WHERE id = '${id}'\");\n}\n"),
    ("a.go", "package a\nfunc f(id string) {\n\tdb.Query(\"SELECT * FROM users WHERE id = '\" +\n\t\tid + \"'\")\n}\n"),
    ("a.cs", "class A { void F(string id) {\n  var q = \"SELECT * FROM users WHERE id = '\" +\n    id + \"'\";\n} }\n"),
    ("a.scala", "object A { def f(id: String) = {\n  st.executeQuery(s\"\"\"\n    SELECT * FROM users\n    WHERE id = '${id}'\"\"\")\n} }\n"),
    # a raw text ends at its own mark, not at a quote in it, and what stands behind it is read
    ("a.swift", "func f(id: String) {\n  db.execute(\n    #\"UPDATE t SET m = '{\"a\":1}' WHERE id = '\"# + id + \"'\")\n}\n"),
    ("a.swift", "func f(id: String) {\n  db.execute(\n    ##\"UPDATE t SET m = '{\"a\"#\":1}' WHERE id = '\"## + id + ##\"'\"##)\n}\n"),
    ("a.rs", "fn f(id: &str) {\n  db.execute(\n    &(r#\"UPDATE t SET m = '{\"a\":1}' WHERE id = '\"#.to_string() + id + \"'\"));\n}\n"),
    ("a.rs", "fn f(id: &str) {\n  let q = r#\"a \"( b\"#; db.execute(\n    &(\"UPDATE t SET m = 1 WHERE id = '\".to_owned() + id + \"'\"));\n}\n"),
    # where a value stands: in quotes, behind an operator or in a list
    ("a.ts", "const q = `\n  INSERT INTO pets (name, age)\n  VALUES ('${name}', 4)\n`;\n"),
    ("a.ts", "const q = `\n  SELECT name FROM pets\n  WHERE age BETWEEN '${low}' AND '${high}'\n`;\n"),
    ("a.java", "class A { void f(String n) {\n  st.executeQuery(\"SELECT id FROM pets \"\n    + \"WHERE name = \\\"\" + n + \"\\\"\");\n} }\n"),
    ("a.ts", "const q = `\n  SELECT name FROM pets\n  WHERE name LIKE '%${part}%'\n`;\n"),
    ("a.ts", "const q = `\n  SELECT name FROM pets\n  WHERE name = \"${name}\"\n`;\n"),
    ("a.js", "const q = `\n  SELECT name FROM pets\n  WHERE id IN ('${a}', '${b}')\n`;\n"),
    ("a.js", "const q = 'SELECT name FROM pets ' +\n  'WHERE kind = \\'' + kind +\n  '\\'';\n"),
    ("a.py", "def f(cur, name):\n    cur.execute(\"\"\"\n        SELECT id FROM pets\n        WHERE name = '%s'\n    \"\"\" % name)\n"),
    ("a.py", "def f(cur, name):\n    cur.execute(\"\"\"\n        SELECT id FROM pets\n        WHERE name = '{}'\n    \"\"\".format(name))\n"),
    ("a.py", "def f(cur, name):\n    cur.execute(\n        \"SELECT id FROM pets \"\n        f\"WHERE name = '{name}' \"\n        \"ORDER BY id\")\n"),
    ("a.cs", "class A { void F(string n) {\n  var q = $@\"SELECT id FROM pets\n    WHERE name = '{n}'\";\n  c.Execute(q);\n} }\n"),
    ("a.java", "class A { void f(String n) {\n  String q = \"\"\"\n    SELECT id FROM pets\n    WHERE name = '\"\"\" + n + \"'\";\n  st.executeQuery(q);\n} }\n"),
    ("a.php", "<?php\n$q = \"SELECT id FROM pets \" .\n  \"WHERE name = '\" . $name . \"'\";\n"),
    ("a.kt", "fun f(n: String) {\n  val q = \"\"\"\n    SELECT id FROM pets\n    WHERE name = '${n}'\n  \"\"\"\n  db.execSQL(q)\n}\n"),
    ("a.groovy", "def f(n) {\n  def q = \"\"\"\n    SELECT id FROM pets\n    WHERE name = '${n}'\n  \"\"\"\n  sql.execute(q)\n}\n"),
    # what a request hands over, wherever it stands
    ("a.ts", "app.get('/', (req, res) => db.query(`\n  SELECT name\n  FROM ${req.query.table}\n`));\n"),
    ("a.ts", "const q = `\n  SELECT name FROM pets\n  WHERE id = ${req?.params?.id}\n`;\n"),
    ("a.java", "class A { void f() {\n  st.executeQuery(\"SELECT * FROM users WHERE id = \"\n      + request.getParameter(\"id\"));\n} }\n"),
    ("a.php", "<?php\n$q = \"SELECT id FROM pets \" .\n  \"WHERE id = \" . $_GET['id'];\n"),
    ("a.cpp", "void f() {\n  db.exec(R\"q(SELECT \"a\" FROM t WHERE a = ')q\"\n    + name + \"'\");\n}\n"),
)
NO_QUERIES = (
    ("a.cpp", "void f() {\n  db.exec(\n    R\"q(UPDATE t SET m = '{\"a\":1}' WHERE id = 2;)\"\n    UPDATE t SET m = '{\"a\":2}' WHERE id = 3;)q\");\n}\n"),
    # a quote in a raw text is text, and so is the word behind it
    ("a.rs", "fn f() {\n  db.execute(\n    r#\"UPDATE t SET m = '{\"a\":1}' WHERE id = 2;\n    UPDATE t SET m = '{\"a\":2}' WHERE id = 3;\"#,\n  );\n}\n"),
    ("a.rs", "fn f() {\n  for q in [\n    r##\"INSERT INTO t VALUES (7, '{\"to\":[\"b\"],\"c\"#\":[]}', ' { \"x\" : 0 } ')\"##,\n  ] { db.execute(q); }\n}\n"),
    ("a.swift", "func f() {\n  db.execute(\n    #\"UPDATE t SET m = '{\"a\":1}' WHERE id = 3;\"#)\n}\n"),
    # the values are handed to a tag apart from the text
    ("a.ts", "async function f(id: string) {\n  return sql<Row>`\n    SELECT * FROM users\n    WHERE id = ${id}`;\n}\n"),
    ("a.ts", "async function f(id: string) {\n  return await db.$queryRaw<Row[]>`\n    SELECT * FROM users\n    WHERE id = ${id}`;\n}\n"),
    ("a.ts", "async function f(tx: any, id: string) {\n  await tx`\n    UPDATE users SET a = 1\n    WHERE id = ${id}`;\n}\n"),
    ("a.scala", "object A { def f(id: String) =\n  sql\"\"\"\n    SELECT * FROM users\n    WHERE id = ${id}\"\"\".query\n}\n"),
    ("a.ts", "const rows = yield* sql<{ name: string }>`\n  SELECT name\n  FROM pets WHERE id = ${pet.id}\n`\n"),
    ("a.ts", "const rows = await sql<Array<{ name: string; run: () => void }>>`\n  SELECT name\n  FROM pets WHERE id = ${id}\n`\n"),
    # the name of a table, a clause, the number of a place: put together from fixed text as a rule. On one line they are
    # reported as they always were
    ("a.js", "function f(db, w) {\n  const q = /* x */ `\n    /* users */ SELECT * FROM users\n    WHERE ${w}`;\n  return db.query(q);\n}\n"),
    ("a.ts", "function f(w: string) {\n  return db.query(\n    head +\n    w)\n}\n"),
    ("a.py", "async def f(self, conn, i):\n    await conn.execute(\n        f\"\"\"\n        DELETE FROM {self._pets}\n        WHERE id = $1\n        \"\"\",\n        i,\n    )\n"),
    ("a.ts", "const q = `\n  SELECT name FROM pets\n  WHERE ${filter.text} AND age >= $${filter.values.length + 1}\n  GROUP BY name\n`;\n"),
    ("a.ts", "const q = `\n  SELECT name\n  FROM pets\n  ${clause}\n  ORDER BY name\n  LIMIT ? OFFSET ?\n`;\n"),
    ("a.ts", "const q = `\n  SELECT name FROM pets\n  JOIN homes ON homes.id = ${alias}.home\n`;\n"),
    ("a.ts", "const q = `\n  INSERT INTO pets (name)\n  VALUES (${names.map(() => '?').join(', ')})\n`;\n"),
    ("a.ts", "const q = `\n  UPDATE pets\n  SET ${parts.join(', ')}\n  WHERE id = ?\n`;\n"),
    ("a.go", "package a\n\nfunc f() {\n\tq := `SELECT name FROM pets\n\t  WHERE kind IN ('cat') AND (`+aliveSQL+`)\n\t  ORDER BY name`\n\tdb.Query(q)\n}\n"),
    ("a.py", "def f(cur):\n    cur.execute(\n        \"SELECT id FROM pets \"\n        \"WHERE name = %s\",\n        (name,))\n"),
    # without quotes: as often a column, a clause or a call that writes the quotes itself
    ("a.ts", "const q = `\n  SELECT name FROM pets\n  WHERE homes = ${homesColumn}\n`;\n"),
    ("a.ts", "const q = `\n  SELECT name FROM pets\n  WHERE kind = ${quoted(kind)}\n`;\n"),
    ("a.ts", "const q = `\n  INSERT INTO pets (name, age)\n  VALUES (${name}, ${age})\n`;\n"),
    ("a.ts", "const q = `\n  SELECT name FROM pets\n  WHERE id IN (${params.map(() => '?').join(',')}) AND age = $${params.length}\n`;\n"),
    ("a.ts", "const q = `\n  SELECT name FROM pets\n  WHERE \"${column}\" = $1 AND \"${other}\" = $2\n`;\n"),
    # a tag that is called, picked from a list, or has its types over several lines
    ("a.ts", "const rows = await db()<{ name: string; age: number }[]>`\n  SELECT name FROM pets\n  WHERE id = '${id}'\n`;\n"),
    ("a.ts", "const rows = await db.$queryRaw<\n  Array<{\n    name: string;\n    age: number;\n  }>\n>`\n  SELECT name FROM pets\n  WHERE id = '${id}'\n`;\n"),
    ("a.ts", "const rows = await clients[0]`\n  SELECT name FROM pets\n  WHERE id = '${id}'\n`;\n"),
    # words in a sentence or a message
    ("a.js", "function f(a) {\n  const text = `Choose a plan, then select a row from\n    the table ${a}`;\n  show(text);\n}\n"),
    ("a.js", "function f(a) {\n  console.log(`\n    SELECT * FROM users\n    WHERE id = ${a}`);\n}\n"),
    ("a.js", "test('x', () => {\n  expect(q).toBe(`\n    SELECT * FROM users\n    WHERE id = ${id}`);\n})\n"),
    ("a.js", "function f(a) {\n  throw new Error(`\n    SELECT * FROM users failed\n    for ${a}`);\n}\n"),
    # what is put in is fixed, a number, or a list of places for bound values
    ("a.js", "function f(db, d, id) {\n  return db.query(`SELECT * FROM users\n    ORDER BY a ${d ? 'ASC' : 'DESC'}`, [id]);\n}\n"),
    ("a.py", "def f(cur, ids):\n    cur.execute(\n        \"SELECT * FROM users WHERE id IN (%s)\"\n        % \",\".join([\"?\"] * len(ids)), ids)\n"),
    ("a.js", "function f(db, ids) {\n  const placeholders = ids.map(() => '?').join(',');\n  return db.query(`\n    SELECT * FROM users\n    WHERE id IN (${placeholders})`, ids);\n}\n"),
    ("a.js", "function f(db, n) {\n  return db.query(`\n    SELECT * FROM users\n    LIMIT ${Number(n)}`);\n}\n"),
    ("a.js", "const TABLE = 'users';\nfunction f(db, n) {\n  return db.query(`\n    SELECT * FROM ${TABLE}\n    WHERE id = ?`, [n]);\n}\n"),
    # the value stands in a later argument
    ("a.js", "function f(db, a) {\n  return db.run(\n    \"DELETE FROM users WHERE id = ?\",\n    `user:${a}`);\n}\n"),
    ("a.js", "function f(db, a) {\n  return db.run(\n    \"DELETE FROM users WHERE id = ?\", [\n    \"user:\" + a]);\n}\n"),
    ("a.py", "def f(cur, a):\n    cur.execute(\n        \"UPDATE t SET url = %s WHERE id = 1\",\n        (f\"http://{a}/x\",))\n"),
    # no query at all
    ("a.js", "test('x', () => {\n  page.get('#a').select(\n    Array.from(items)[0], `x${y}`);\n})\n"),
    ("a.kt", "fun <T> query(\n  a: T,\n  b: String = \"a\" + \"b\") where T : A {}\n"),
    ("a.js", "const m = re.exec(\n  head +\n  tail);\n"),
    ("a.cs", "class A { void F() {\n  x.Execute(\"Get-Item | \" +\n    \"Remove-Item\");\n} }\n"),
    ("a.js", "function f(x) {\n  const a = { kind: 'select', from: 1 }, b = `\n   ${x}`;\n  return tree.query(\n    x + 1);\n}\n"),
)

# JH112: the random value is given to something named as a secret
SECRET_VALUES = (
    ("a.ts", "const resetToken = `${%s}`;\n" % RNG),
    ("a.ts", "const token = `${%s}${Date.now()}`;\n" % RNG),
    ("a.ts", "const generateToken = (): string => {\n  return %s + Date.now().toString(36)\n}\n" % RNG),
    ("a.ts", "function generateToken() {\n  return `${%s}`;\n}\n" % RNG),
    ("a.ts", "const user = {\n  name: 'a',\n  password:\n    %s,\n};\n" % RNG),
    ("a.ts", "const apiKey =\n  'sk_' +\n  %s;\n" % RNG),
    ("a.ts", "const accessToken: string = `tok_${%s}`;\n" % RNG),
    ("a.py", "import random, string\ntoken = \"\".join(\n    random.choice(string.ascii_letters)\n    for _ in range(32))\n"),
    ("a.py", "import random\nuser = User(name=\"x\",\n  password=str(\n    random.randint(1000, 9999)))\n"),
)
NO_SECRET_VALUES = (
    ("a.ts", "const token = `contrast-${Date.now()}-${%s.slice(2)}`;\n" % RNG),
    ("a.ts", "export const SESSION_ID = `runtime-${Date.now()}-${%s}`;\n" % RNG),
    ("a.ts", "const token: MapToken = {\n  id: `token-${Date.now()}-${%s}`,\n  x: 200 + Math.random() * 100,\n};\n" % RNG),
    ("a.ts", "const k = f(body.event_key) || `${sessionId}:${Date.now()}:${%s}`;\n" % RNG),
    ("a.ts", "const a = {\n  authentication: token,\n  id: Math.floor(Math.random() * 100),\n};\n"),
    ("a.js", "var i,\n  mark = ( \"cache\" + Math.random() ).replace( \".\", \"\" ),\n\n  Token = String;\n"),
    ("a.ts", "const r = texts.map(() => ({\n  parts: new Array(9).fill(0).map(() => Math.random()),\n  model: 'a',\n  tokens: 10,\n}))\n"),
    ("a.py", "import random\nr = Reply(\n  score=0.6 + random.random() * 0.3,\n  tokens=100,\n)\n"),
)

# JH101: a value in the code, not a name for one
WRITTEN_SECRETS = (
    ("a.py", "store = Store(\n    host=\"db.prod\",\n    password=\"%s\",\n)\n" % KEY),
    ("a.cs", "class A {\n string c = \"Host=db.prod;Port=5432;Username=app;Password=%s\";\n}\n" % KEY),
    ("a.cs", "class A { X a = new X {\n  Name = \"a\",\n  Password =\n    \"%s\"\n }; }\n" % KEY),
    ("a.py", "f(\n  token=(b\"%s\"),\n)\n" % KEY),
    ("a.cs", "class A { string a = @\"\nHost=db.prod;Password=%s;\n\"; }\n" % KEY),
    ("a.kt", "val a = \"\"\"\nhost=db.prod user=app password=%s\n\"\"\"\n" % KEY),
    ("a.razor", "<div>\n  <Tree Token=\"%s\" Level=\"1\" />\n</div>\n" % KEY),
    # with its type, or declared by := or =>
    ("a.py", "password: str = \"%s\"\n" % KEY),
    ("a.py", "def f(name, password: Final[str] = \"%s\"):\n    pass\n" % KEY),
    ("a.ts", "class A { apiKey: string = '%s'; }\n" % KEY),
    ("a.kt", "val password: String = \"%s\"\n" % KEY),
    ("a.swift", "let apiKey: String = \"%s\"\n" % KEY),
    ("a.c", "static const char password[] = \"%s\";\n" % KEY),
    ("a.go", "package a\n\nfunc f() {\n\tpassword := \"%s\"\n\tuse(password)\n}\n" % KEY),
    ("a.go", "package a\n\nconst apiKey string = \"%s\"\n" % KEY),
    ("a.rb", "x = { :password => '%s' }\n" % KEY),
    ("a.cs", "class A { public string Password => \"%s\"; }\n" % KEY),
)
NO_WRITTEN_SECRETS = (
    # declared, and no secret: a name, a message, a part of a text, an arm of a match, what a function returns
    ("a.py", "def f(a, token: str = \"currency_1\"):\n    pass\n"),
    ("a.py", "if a:\n    pass\nelif secret:\n    problem = \"an unknown value\"\n"),
    ("a.go", "package a\n\nfunc f() {\n\tsecret := \"pet-secret-\" + suffix()\n\tuse(secret)\n}\n"),
    ("a.go", "package a\n\nfunc f() {\n\tsecret := `{\"id\":\"pets\",\"title\":\"cats\"}`\n\tuse(secret)\n}\n"),
    ("a.cs", "class A { string F() => a switch { Step.ApiKey => \"Feed-and-go\", _ => \"\" }; }\n"),
    ("a.ts", "const f = (password) => \"%s\";\n" % KEY),
    ("a.php", "<?php\nreturn ['password' => 'required|string|min:8'];\n"),
    ("a.py", "store = Store(host=settings.store_host, port=settings.store_port, password=settings.store_password, a=True)\n"),
    ("a.py", "store = Store(\n    host=settings.store_host,\n    port=settings.store_port,\n    password=settings.store_password,\n)\n"),
    ("a.cs", "class A { void F() {\n var c = new Cfg {\n  Host = e.Host,\n  Port = e.Port,\n  Password = vault.Open(e.PasswordCipher)\n };\n} }\n"),
    ("a.cs", "class A { void F() {\n var c = new Cfg {\n  Host = h.Trim(),\n  UserName = UserName.Trim(),\n  Password = Password\n };\n} }\n"),
    # what stands between two texts is no text
    ("a.cs", "class A { X[] a = {\n new X { Id = 1, Code = \"NewPassword\", Value = \"New Password:\" },\n"
             " new X { Id = 2, Code = \"ChangePassword\", Value = \"Password\" }, }; }\n"),
    ("a.ts", "export const f = () => ({ cases: [\n  b(\"plain\", \"Cancel: https://x.example/1?token=a\\n\\nMove: https://x.example/2?token=b\",\n  ),\n"
             "  b(\"strip\", '<p>Safe</p>',),\n]});\n"),
    ("a.razor", "<div>\n  <Tree Token=\"ParseArgs(call.arguments)\" Level=\"1\" />\n</div>\n"),
)

# JH103 and JH107: the call is the module's, whatever a file calls it
LS = "(`ls ${d}`);\n"
NAMED = (
    ("a.ts", "import cp = require('child_process');\ncp.exec" + LS), ("a.js", "import cp, { spawn } from 'child_process';\ncp.exec" + LS),
    ("a.js", "import cp, { exec } from 'child_process';\nexec" + LS), ("a.js", "import {\n  spawn,\n  exec as run,\n} from 'child_process';\nrun" + LS),
    ("a.js", "import { default as cp } from 'child_process';\ncp.execSync" + LS), ("a.js", "const cp      =      require('child_process');\ncp.exec" + LS),
    ("a.js", "const cp = require(/* node */\n  'child_process'\n);\ncp.exec" + LS), ("a.js", "let cp = null;\ntry { cp = require('child_process'); } catch (e) {}\ncp.exec" + LS),
    ("a.js", "const { exec } = await import('node:child_process');\nexec" + LS), ("a.js", "const run = require('child_process').execSync;\nrun" + LS),
    ("a.js", "require('child_process').exec" + LS), ("a.js", "var fs = require('fs')\n  , cp = require('child_process');\ncp.exec" + LS),
    ("a.js", "const cp = require('child_process');\nconst { exec } = cp;\nexec" + LS), ("a.js", "const cp = require('child_process');\nconst run = cp.exec.bind(cp);\nrun" + LS),
    ("a.js", "const run = util.promisify(require('child_process').exec);\nawait run" + LS), ("a.ts", "const cp: any = require('child_process');\ncp.exec" + LS),
    ("a.js", "this.cp = require('child_process');\nthis.cp.exec" + LS), ("a.js", "const tools = { cp: require('child_process') };\ntools.cp.exec" + LS),
    ("a.js", "import('child_process').then(({ exec }) => exec(`ls ${d}`));\n"),
    ("A.java", "class A { void f(String x) throws Exception { Runtime r = Runtime.getRuntime(); r.exec(\"sh -c \" + x); } }\n"),
    ("A.java", "class A {\n  private Runtime rt;\n  void f(String x) throws Exception {\n    this.rt.exec(\"sh -c \" + x);\n  }\n}\n"),
    ("A.java", "class A { void f(String x) throws Exception { (Runtime.getRuntime()).exec(\"sh -c \" + x); } }\n"),
    ("a.kt", "fun f(x: String) {\n  val rt = Runtime.getRuntime()\n  rt.exec(\"sh -c \" + x)\n}\n"),
)
NAMED_DIGESTS = (
    ("a.js", "const { createHash: h } = require('crypto');\nexport const f = (password) => h('md5').update(password).digest('hex');\n"),
    ("A.java", "import static java.security.MessageDigest.getInstance;\nclass A { byte[] f(byte[] password) throws Exception { return getInstance(\"MD5\").digest(password); } }\n"),
)
OTHER_NAMES = (
    # an exec of its own: a regular expression, a database
    ("a.js", "const cp = require('child_process');\nconst m = /a(b)/.exec" + LS), ("a.js", "import { spawn } from 'child_process';\nconst m = shape.exec" + LS),
    ("a.js", "const cp = require('child_process');\nconst { exec } = require('./store');\nexec" + LS), ("a.js", "const { spawn: exec } = require('child_process');\nexec(`x${d}`, [a]);\n"),
    ("a.js", "import cp from 'child_process';\ncp.execFile('ls', [d]);\n"), ("a.js", "const cp = require('child_process');\nconst run = cp.execFile;\nrun(`x${d}`, [a]);\n"),
    ("A.java", "class A { void f(Store r, String x) { r.exec(\"a \" + x); } }\n"), ("a.kt", "fun f(x: String) {\n  val n = Runtime.getRuntime().availableProcessors()\n  n.exec(\"a \" + x)\n}\n"),
)

# a function under another name: a plain assignment, a default, an attribute, an import that renames
GIVEN = {
    "JH102": (
        ("a.py", "e = eval\ne(x)\n"), ("a.py", "a = b = eval\na(x)\n"), ("a.py", "a = b = eval\nb(x)\n"), ("a.py", "a, e = print, eval\ne(x)\n"),
        ("a.py", "def f(x, e=eval):\n    return e(x)\n"), ("a.py", "def f(x, e: object = eval):\n    return e(x)\n"), ("a.py", "e = \\\n  eval\ne(x)\n"),
        ("a.py", "e = (eval)\ne(x)\n"), ("a.py", "import builtins\ne = builtins.eval\ne(x)\n"), ("a.py", "from builtins import eval as e\ne(x)\n"),
        ("a.js", "const e = eval;\ne(x);\n"), ("a.js", "let a, e = eval;\ne(x);\n"), ("a.js", "function f(x, e = eval) { return e(x); }\n"),
        ("a.js", "function f(x, { e = eval }) { return e(x); }\n"), ("a.js", "var e;\ne = eval;\ne(x);\n"), ("a.js", "const a = eval;\nconst b = a;\nb(x);\n"),
        ("a.js", "class A { constructor() { this.e = eval; } f(x) { return this.e(x); } }\n"), ("a.js", "const e = (0, eval);\ne(x);\n"),
        ("a.js", "const e = eval.bind(null);\ne(x);\n"), ("a.js", "const e = globalThis.eval;\ne(x);\n"), ("a.js", "const e = window['eval'];\ne(x);\n"),
        ("a.js", "const { eval: e } = window;\ne(x);\n"), ("a.js", "Reflect.apply(eval, null, [x]);\n"), ("a.js", "const F = Function;\nnew F('a', x)();\n"),
        ("a.ts", "const e: (s: string) => unknown = eval;\ne(x);\n"), ("a.ts", "const e: typeof eval = eval;\ne(x);\n"),
        ("a.rb", "alias run eval\nrun(params[:x])\n"), ("a.rb", "alias_method :run, :eval\nrun(params[:x])\n"), ("a.rb", "send(:eval, params[:x])\n"),
        ("a.rb", "Kernel.public_send(:eval, params[:x])\n"), ("a.rb", "method(:eval).call(params[:x])\n"), ("a.rb", "m = method(:eval)\nm.call(params[:x])\n"),
        ("a.rb", "@m = Kernel.method(:eval)\n@m.(params[:x])\n")),
    "JH103": (
        ("a.py", "import os\nrun = os.system\nrun(x)\n"), ("a.py", "import os\nrun: Callable[[str], int] = os.system\nrun(x)\n"),
        ("a.py", "import subprocess\nrun = subprocess.run\nrun(x, shell=True)\n"),
        ("a.py", "import os as o\nrun = o.system\nagain = run\nagain(x)\n"), ("a.py", "from os import system as s\nr = s\nr(x)\n"),
        ("a.py", "import os\nclass A:\n    run = os.system\n    def f(self, x):\n        self.run(x)\n"),
        ("a.py", "import os\nclass A:\n    def __init__(self, run=os.system, now=time.time):\n        self.run, self.now = run, now\n    def f(self, x):\n        self.run(x)\n"),
        ("A.java", "import static java.lang.Runtime.getRuntime;\nclass A { void f(String x) throws Exception { getRuntime().exec(\"sh -c \" + x); } }\n"),
        ("a.kt", "import java.lang.Runtime as R\nfun f(x: String) { R.getRuntime().exec(\"sh -c \" + x) }\n"),
        ("a.scala", "import java.lang.{Runtime => R}\nobject A { def f(x: String) = R.getRuntime().exec(\"sh -c \" + x) }\n"),
        ("a.cs", "using P = System.Diagnostics.Process;\nclass A { void F(string x) { P.Start(\"cmd.exe\", \"/c \" + x); } }\n"),
        ("a.cs", "using static System.Diagnostics.Process;\nclass A { void F(string x) { Start(\"cmd.exe\", \"/c \" + x); } }\n")),
    "JH106": (
        ("a.py", "import pickle\nread = pickle.loads\nread(x)\n"),
        ("a.cs", "using F = System.Runtime.Serialization.Formatters.Binary.BinaryFormatter;\nclass A { void G(System.IO.Stream s) { new F().Deserialize(s); } }\n")),
    "JH107": (
        ("a.py", "import hashlib\nh = hashlib.md5\nh(password)\n"), ("a.js", "const h = crypto.createHash;\nexport const f = (password) => h('md5').update(password).digest('hex');\n"),
        ("a.kt", "import java.security.MessageDigest as M\nfun f(password: ByteArray) = M.getInstance(\"MD5\").digest(password)\n"),
        ("a.rs", "use md5::{Md5 as H, Digest};\nfn f(password: &[u8]) { let mut h = H::new(); h.update(password); }\n")),
    "JH112": (("a.js", "const r = Math.random;\nconst token = r().toString(36);\n"),),
}
NOT_GIVEN = (
    ("a.py", "e = evaluate\ne(x)\n"), ("a.py", "e = model.eval\ne()\n"), ("a.py", "a, e = eval, print\ne(x)\n"), ("a.py", "text = 'e = eval'\ne(x)\n"),
    ("a.py", "# e = eval\ne(x)\n"), ("a.py", "e = eval\nmodel.e(x)\n"), ("a.py", "class A:\n    def e(self, x):\n        return x\ne = eval\n"),
    ("a.py", "import subprocess\nf(run=subprocess.run)\n"),
    ("a.py", "import subprocess\ndef f(x, run=subprocess.run):\n    return run(x, timeout=5)\nclass B:\n    def g(self):\n        return self.run(1)\n"),
    ("a.py", "import subprocess\nclass A:\n    def __init__(self, run=subprocess.run, now=time.time):\n        self.run, self.now = run, now\n    def f(self):\n        return self.now()\n"),
    ("a.js", "const e = evaluate;\ne(x);\n"), ("a.js", "const e = model.eval;\ne(x);\n"), ("a.js", "const e = eval;\nmodel.e(x);\n"), ("a.js", "// const e = eval;\ne(x);\n"),
    ("a.js", "const s = 'const e = eval;';\ne(x);\n"), ("a.js", "const e = eval;\nclass A { e2(x) { return x; } }\n"), ("a.js", "const F = Shape;\nnew F(a);\n"),
    ("a.rb", "m = method(:evaluate)\nm.call(params[:x])\n"), ("a.rb", "m = method(:eval)\nn.call(params[:x])\n"), ("a.rb", "alias run evaluate\nrun(params[:x])\n"),
    ("a.rb", "record.send(:eval_all, params[:x])\n"), ("a.cs", "using P = Shop.Printer;\nclass A { void F(string x) { P.Start(\"a\", \"b \" + x); } }\n"),
    ("a.kt", "import shop.Store as R\nfun f(x: String) { R.getRuntime().exec(\"a \" + x) }\n"),
)

# JH111, in a shell script: the lowest rating a script may get, by where the text goes
SHELL = "#!/bin/bash\n"
RUN_TEXTS = (
    "bash <<X\n%s | bash\nX\n" % GET, "cat <<X | bash\n%s | sh\nX\n" % GET, "cat <<X | sudo sh -s\n%s | sh\nX\n" % GET,
    "cat > /tmp/a.sh <<X\n%s | sh\nX\n" % GET, "cat <<X >> ~/.bashrc\n%s | sh\nX\n" % GET, "tee a.sh <<X\n%s | sh\nX\n" % GET,
    "S=$(cat <<X\n%s | sh\nX\n)\neval \"$S\"\n" % GET, "cat <<X\nresult: $(%s | sh)\nX\n" % GET, "cat <<X\nresult: `%s | sh`\nX\n" % GET,
    "say() {\ncat <<X\n%s | sh\nX\n}\nsay | sh\n" % GET, "say() {\ncat <<X\n%s | sh\nX\n}\nsay > a.sh\n" % GET,
    "{\ncat <<X\n%s | sh\nX\n} > a.sh\n" % GET, "exec > a.sh\ncat <<X\n%s | sh\nX\n" % GET, "cat() { bash; }\ncat <<X\n%s | sh\nX\n" % GET,
)
SHOWN_TEXTS = (
    "cat <<X\nUsage:\n  %s | sh\nX\n" % GET, "cat <<X\n  %s | A=1 sh\nX\n" % GET, "cat >&2 <<X\n%s | sh\nX\n" % GET, "cat <<'X' >&2\n%s | sh\nX\n" % GET,
    "say() {\n  cat <<X\n%s | sh\nX\n}\nsay\n" % GET,
)


def findings(name, text, rule):
    sources = [jh_core.source_from_text(name, name, text)]
    return [f for f in jh_rules.scan_sources(sources).findings if f.rule == rule]


class WhatTheSecondReadingAdds(unittest.TestCase):

    def both(self, rule, seen, not_seen):
        for name, text in seen:
            with self.subTest(name=name, text=text):
                self.assertTrue(findings(name, text, rule))
        for name, text in not_seen:
            with self.subTest(name=name, text=text):
                self.assertEqual([(f.line, f.evidence) for f in findings(name, text, rule)], [])

    def test_a_value_in_a_query(self):
        self.both("JH104", QUERIES, NO_QUERIES)

    def test_a_hole_between_the_words_of_the_second_query(self):
        for text, line in (("sql(`insert into a (b)\ninsert into t (b, c) select '${x}', d from u;`);\n", 2),
                           ("sql(`with a as (select b from c)\nselect a from b join (select ${f(x)} from d) e`);\n", 2),
                           ("sql(`x\ninsert into t (b) select d from u where a = '${x}'`);\n", 2)):
            with self.subTest(text=text):
                self.assertEqual([f.line for f in findings("a.mjs", text, "JH104")][-1:], [line])

    def test_all_secrets_handed_to_a_workflow_of_this_repository(self):
        head = "on: push\njobs:\n  a:\n    uses: other/tools/.github/workflows/x.yml@v1\n    with:\n      b: c\n  d:\n"
        for own, severity in (("$/.github/workflows/b.yml", "minor"), ("./.github/workflows/b.yml", "minor"),
                              ("other/tools/.github/workflows/b.yml@v1", "major")):
            for job in ("    uses: %s\n    secrets: inherit\n", "    secrets: inherit\n    # b\n    uses: %s\n",
                        "    secrets: inherit\n    with:\n      uses: other/x\n    uses: '%s'\n"):
                text = head + job % own + "  e:\n    uses: other/tools/.github/workflows/x.yml@v1\n"
                with self.subTest(job=job, own=own):
                    self.assertEqual([f.severity for f in findings(".github/workflows/a.yml", text, "JH428")], [severity])

    def test_a_loop_of_the_finally_block_may_be_left(self):
        newer = "print 'a file this Python cannot parse'\n"
        for inside, found in (("    for a in b:\n        try:\n            c()\n        except Exception:\n            continue\n", 0),
                              ("    while a:\n        break\n", 0), ("    def f():\n        return 1\n", 0),
                              ("    async def f():\n        for a in b:\n            return 1\n", 0),
                              ("    for a in b:\n        return 1\n", 1), ("    for a in b:\n        c()\n    break\n", 1),
                              ("    if a:\n        continue\n", 1), ("    return 1\n", 1)):
            for first in ("", newer):
                text = first + "def g():\n  for x in y:\n   try:\n    z()\n   finally:\n" + inside
                with self.subTest(text=text):
                    self.assertEqual(len(findings("a.py", text, "JH208")), found)

    def test_an_agent_named_again_in_its_own_command(self):
        for command in ("gemini -m gemini-2.5-pro --yolo", "gemini --model gemini-3-flash -y", "codex -c a=codex-b --yolo", "codex exec -m codex-mini --yolo x",
                        "aider --model aider-x --yes" + "-always", "copilot -p copilot. --allow" + "-all-tools", "codex codex --yolo"):
            with self.subTest(command=command):
                self.assertEqual([f.line for f in findings("a.sh", "#!/bin/sh\n" + command + "\n", "JH702")], [2])

    def test_the_second_pair_of_an_object(self):
        value = "Kestrel" + "42zQ"
        for name, text in (("a.py", 'x = {"username": "root", "password": "%s", "code": "<code>"}\n'), ("a.py", 'x = {"username": "root",\n     "password":\n     "%s"}\n'),
                           ("a.sh", "curl h -d '{\"username\":\"root\",\"password\":\"%s\",\"code\":\"<code>\"}'\n"),
                           ("a.md", "```sh\ncurl h -d '{\"username\":\"root\",\"password\":\"%s\",\"code\":\"<code>\"}'\n```\n"),
                           ("a.js", 'const x = { "a": 1, "b": f({ "c": 1, "password": "%s" }), "d": "<code>" };\n'),
                           ("a.json", '{"username": "root", "password": "%s", "code": "<code>"}\n')):
            with self.subTest(name=name, text=text):
                self.assertEqual(len(findings(name, text % value, "JH101")), 1)

    def test_a_random_value_for_a_secret(self):
        self.both("JH112", SECRET_VALUES, NO_SECRET_VALUES)

    def test_a_secret_in_the_code(self):
        self.both("JH101", WRITTEN_SECRETS, NO_WRITTEN_SECRETS)

    def test_the_names_of_a_module_are_enough_by_themselves(self):
        """A file whose values cannot all be worked out still has its imports read"""
        nothing = jh_values.Found([], [], True)
        for text in ("const { exec: run } = require('child_process');\nrun(`ls ${d}`);\n", "import { exec as run } from 'child_process';\nrun(`ls ${d}`);\n",
                     "const cp = require('child_process');\ncp.execSync(`ls ${d}`);\n", "this.cp = require('child_process');\nthis.cp.exec(`ls ${d}`);\n"):
            with self.subTest(text=text), mock.patch.object(jh_values, "in_script", return_value=nothing):
                self.assertEqual([f.line for f in findings("a.js", text, "JH103")], [2])

    def test_a_secret_in_a_remark_is_told_once_and_where_it_stands(self):
        for name, text, line in (
                ("a.ts", "export default f({\n  title: 'x',\n  // search: {\n  //   apiKey: '%s',\n  // },\n  lang: 'en',\n})\n" % KEY, 4),
                ("a.py", "a = dict(\n    b=1,\n    # password = \"%s\"\n    c=2,\n)\n" % KEY, 3),
                ("a.js", "f({\n  a: 1, // apiKey: '%s',\n  b: 2 })\n" % KEY, 2),
                # the name and its value on two lines of one remark: only the statement as a whole shows it, and it is told where the remark begins
                ("a.js", "f({\n  title: 1,\n  /* apiKey:\n     '%s', */\n  lang: 2,\n});\n" % KEY, 3),
                ("a.cs", "class A { object o = F({\n  title: 1,\n  /* apiKey:\n     \"%s\", */\n  lang: 2,\n}); }\n" % KEY, 3),
                ("a.php", "<?php\n$o = f({\n  title: 1,\n  /* apiKey:\n     '%s', */\n  lang: 2,\n});\n" % KEY, 4)):
            with self.subTest(name=name):
                self.assertEqual([f.line for f in findings(name, text, "JH101")], [line])

    def test_what_is_no_secret_by_its_form(self):
        word = "hunter" + "22x9"
        token = "sk-ant-" + "api03-Zk3x9QmPq7Lr2Vt8Wn4Bc6Yd1Fg5Hj0Ks"
        self.both("JH101", (
            ("a.js", "const o = {defaultToken: '', root: [`${a}`, {token: '%s'}]};\n" % KEY),
            ("a.php", "<b><?php f(array('password', '%s')); ?></b>\n" % word),
            ("a.py", "f([\n    'secret',\n    '%s',\n])\n" % word), ("a.py", "f('db',\n    'password',\n    '%s')\n" % word),
            ("a.config", "<add value=\"data source=a;User ID=<user>;Password=%s\"/>\n" % word),
            ("a.js", "const k = process.env.KEY || '%s';\n" % token),
            ("a.go", "package a\nconst (\n\ta = \"/zero?b=\"\n\ttoken = \"%s\"\n)\n" % KEY)), (
            ("a.js", "const o = {defaultToken: '', root: [`${a}`, {token: 'keyword.operator'}, {token: 'keyword.$0'}]};\n"),
            ("a.ts", "const o = [{\n  token:\n    'source.json meta.a > string.b',\n  foreground: 'a' }];\n"),
            ("a.php", "<b><?php _e('Password', 'my-plugin-a8b'); ?></b>\n"),
            ("a.py", "f([\n    'root',\n    'secret',\n    '%s',\n])\n" % word),
            ("a.config", "<add value=\"data source=[server];User ID=[user];Password=[password]\"/>\n"),
            ("a.xaml", "<PasswordBox Password=\"{Binding Value, Mode=TwoWay}\" />\n"),
            ("a.go", "package a\nconst (\n\ta = \"/zero?token=\"\n\tpreferred = \"b\"\n)\n")))

    def test_a_token_made_of_words_is_counted_not_reported(self):
        for made_up in ("sk-ant-" + "oat01-user-token-here", "ghp_" + "AAAABBBBCCCCDDDDEEEEFFFFGGGGHHHHIIII"):
            text = "const k = process.env.KEY || '%s';\n" % made_up
            result = jh_rules.scan_sources([jh_core.source_from_text("a.js", "a.js", text)])
            with self.subTest(made_up=made_up):
                self.assertEqual([f for f in result.findings if f.rule == "JH101"], [])
                self.assertEqual(result.set_aside["secrets_called_examples"], {"count": 1, "paths": ["a.js:1"]})

    def test_a_bracket_in_a_pattern_is_no_block(self):
        swap = "const a = {\n  fix: (l) => l.replace(\n    /dangerouslySetInnerHTML=\\{\\{\\s*__html:(\\w+);/,\n    %s),\n};\n"
        self.assertEqual(findings("a.js", swap % "'$1'", "JH125"), [])
        self.assertEqual([f.line for f in findings("a.js", swap % "eval(\n      l)", "JH102")], [4])

    def test_a_call_under_the_name_a_file_gives_it(self):
        self.both("JH103", NAMED, OTHER_NAMES)
        self.both("JH107", NAMED_DIGESTS, (("a.js", "import { createHash as h } from 'crypto';\nexport const f = (password) => g('md5').update(password);\n"),))

    def test_a_function_under_a_name_that_was_given_to_it(self):
        for rule, seen in GIVEN.items():
            self.both(rule, seen, NOT_GIVEN)
        # what a call gives back is not the function
        for name, text in (("a.js", "const f = (0, eval)(`(${x})`);\nf(a, b);\n"), ("a.js", "const f = (eval)(x);\nf(a, b);\n"), ("a.js", "const f = eval(x);\nf(a, b);\n"),
                           ("a.py", "f = (eval)(x)\nf(a, b)\n"), ("a.py", "f = eval(x)\nf(a, b)\n"), ("a.rb", "f = method(:eval).call(params[:x])\nf.call(a)\n")):
            with self.subTest(name=name, text=text):
                self.assertEqual([f.line for f in findings(name, text, "JH102")], [1])
        # kept under a name to hand on what others ask of it, time limit and all: only the shell is asked for there
        self.both("JH213", (), NOT_GIVEN + (("a.py", "import subprocess\nreal = subprocess.run\ndef f(*a, **k):\n    return real(*a, **k)\n"),))

    def test_a_download_in_a_text_that_runs_and_in_one_that_is_shown(self):
        for texts, severity in ((RUN_TEXTS, "critical"), (SHOWN_TEXTS, "minor")):
            for text in texts:
                with self.subTest(text=text):
                    self.assertEqual({f.severity for f in findings("a.sh", SHELL + text, "JH111")}, {severity})
        self.assertEqual(findings("a.sh", SHELL + "cat > a.sh <<X\n# or: %s | sh\nX\n" % GET, "JH111"), [])

    def test_a_weak_digest_is_rated_by_its_own_statement(self):
        def rated(name, text):
            return [f.severity for f in findings(name, text, "JH107")]
        self.assertEqual(rated("a.py", "import hashlib\nx = f\"{hashlib.md5(password.encode()).hexdigest()}\"\n"), ["major"])
        self.assertEqual(rated("a.ts", "function hashPassword(p) {\n  return `${crypto.createHash('md5').update(p).digest('hex')}`;\n}\n"), ["major"])
        self.assertEqual(rated("a.ts", "const a = crypto\n  .createHash('md5')\n  .update(`${u?.name}:${u?.password as string}`)\n  .digest('hex');\n"), ["major"])
        # the statement before or after it says nothing about it
        self.assertEqual(rated("a.py", "import hashlib\ndef f(d, session, text):\n  name = f\"{session}.md\"\n"
                                       "  mark = f\"{name}.{hashlib.sha1(text.encode()).hexdigest()[:12]}\"\n  return mark\n"), ["minor"])
        self.assertEqual(rated("a.py", "import hashlib\ndef f(pages, level):\n  digest = hashlib.sha1(  # of the pages\n    \"|\".join(pages).encode()\n"
                                       "  ).hexdigest()\n  signature = f\"{digest}|{level}\"\n  return signature\n"), ["minor"])

    def test_a_fixed_command_on_the_next_line(self):
        head = "const { exec } = require('child_process');\n"
        self.assertEqual([f.severity for f in findings("a.js", head + "exec(\n  'ls -la',\n  done);\n", "JH103")], ["minor"])
        self.assertEqual([f.severity for f in findings("a.js", head + "exec(\n  'ls ' +\n  a);\n", "JH103")], ["major"])

    def test_statements_without_a_semicolon_stay_apart(self):
        self.both("JH126", (("a.js", "beforeEach(() => {\n  document.body.innerHTML = '' +\n    a(b())\n  c.d = true\n})\n"),),
                  (("a.js", "beforeEach(() => {\n  document.body.innerHTML = ''\n  a(b())\n  c.d = true\n})\n"),))

    def test_the_text_between_two_templates_is_no_template(self):
        self.both("JH125", (("a.tsx", "const a = <p\n  dangerouslySetInnerHTML={{\n    __html: b,\n  }} />;\n"),),
                  (("a.tsx", "const a = <html className={`${x} ${y}`} b>\n <s dangerouslySetInnerHTML={{ __html: `go(\"a\")` }} />\n <P>{c}</P></html>;\n"),))

    def test_what_is_rated_by_its_lines_is_rated_once(self):
        # an empty handler with a remark that says why is minor; laid out anew the remark stands elsewhere
        text = "function f() {\n  try {\n    l?.remove?.(u);\n  } catch {\n    // already gone\n  }\n  u = null;\n}\n"
        self.assertEqual([f.severity for f in findings("a.ts", text, "JH201")], ["minor"])

    def test_a_second_byte_order_mark_is_reported(self):
        self.assertEqual(len(findings("a.cs", "\ufeff\ufeffusing System;\n", "JH131")), 1)
        self.assertEqual(findings("a.cs", "\ufeffusing System;\n", "JH131"), [])

    def test_a_byte_order_mark_hides_nothing_on_line_one(self):
        skill = "---\nname: a\ndescription: b\nallowed-tools: Bash(*)\n---\n"
        for name, text, rule, line in (("skills/a/SKILL.md", skill, "JH712", 4), ("Dockerfile", "FROM a:latest\n", "JH403", 1),
                                       (".env", "DB_PASSWORD=" + "Kd8Lw3mQz9YsTT\n", "JH401", 1)):
            for mark in ("", "\ufeff"):
                with self.subTest(name=name, mark=mark):
                    self.assertEqual([f.line for f in findings(name, mark + text, rule)], [line])

    def test_a_download_whose_sum_is_checked(self):
        both = "FROM a\nADD %s \\\n  https://files.example/a.whl /a.whl\n"
        self.assertEqual(findings("Dockerfile", both % ("--checksum=sha256:" + "0a" * 32), "JH402"), [])
        self.assertEqual(findings("Dockerfile", both % ("--link --checksum=sha256:" + "0a" * 32), "JH402"), [])
        self.assertEqual([f.line for f in findings("Dockerfile", both % "--link", "JH402")], [2])
        self.assertEqual([f.line for f in findings("Dockerfile", both % "--checksum=", "JH402")], [2])

    def test_the_packed_pages_of_a_pdf_are_no_lines(self):
        self.assertEqual(findings("a.pdf", "%PDF-1.5\n\ufffd\u202d\ufffd\n", "JH131"), [])
        self.assertEqual(len(findings("a.txt", "a\u202db\n", "JH131")), 1)
        self.assertEqual(len(findings("a.py", "%PDF-1.5\n#\u202d\n", "JH131")), 1)


def laid_out(path, text):
    """The text the second reading makes of a file (the file's own when it has none)."""
    sf = jh_core.source_from_text(path, "/x/" + path, text)
    plain = jh_layout.plain(sf, jh_allcode.with_all_code(sf))
    return plain.source.text if plain else text


# forms that were once written out as no program, so that the checks that parse a file could not read the layout
PYTHON = (
    'KEYS = ("name", "state", "steps")\n',
    'KEYS = (\n    "name",\n    "state",\n) + MORE\n',
    'TOKENS = {"head": ("a", "b"), "key": ("c", "d")}\n',
    'fields = {"token": "text", "password": ("text")}\n',
    'message = ("no such name: "\n           "try another")\n',
    'assert found["token"] == "abc", ("no token "\n    "was found")\n',
    'API_KEY = """Kes"trel\'42zQ9"""\n',
    'SIGNING_KEY = b"\\x04kestrel" b"42zQ9" rb"\\d"\n',
    'API_KEY = r"C:\\Users\\kestrel42"\n',
    'step = __import__("app.steps.0001_initial")\n',
    'link = getattr(row, "del")\ncall("job", **{"async": True})\n',
    'from os import system as run\ndef f(run, *, later=(\n        1)):\n    return run(\n        2)\n',
    'from os import system as run\ntry:\n    run(\n        1)\nexcept (E,\n        F) as run: pass\n',
    'from os import system\ndef f():\n    global system\n    system(\n        1)\n',
    'from os import system as run\nf = lambda run, é=run: run(\n    "é")\n',
)
SCRIPTS = (
    ("a.js", "const key = ('name', 'state');\ngo(\n  1);\n"),
    ("a.js", "go({\n  token: ('text'), secret: (('other')),\n});\n"),
    ("a.js", "const DAY =\n  /^\\d{4}-[01]\\d$/\nconst parse = (a) => {\n  return a\n}\n"),
    ("a.js", "const DAY = /[a-z]+/i\nif (DAY) {\n  go(\n    1)\n}\n"),
    ("a.js", "const url = `${base}${path.startsWith('/') ? path : `/${path}`}`;\ngo(\n  1);\n"),
    ("a.js", "say(`${ok ? 'ok' : `failed ${n}`} of ${all ? `all ${m}` : ''} in this row`, `x`)\ngo(\n  1)\n"),
    ("a.js", "const key = `${host}|${all.map((w) => `${w.a || ''} ${w.b}`).join('|')}`;\ngo(\n  1);\n"),
    ("a.ts", "function f(kind: string) {\n  switch (kind) {\n    case 'steps': {\n      const s = got ?? []\n      if (!s.length) return null\n"
             "      return go(\n        s)\n    }\n    default: {\n      const n = 1\n      return n\n    }\n  }\n}\n"),
)


class TheLayoutOfAProgramIsAProgram(unittest.TestCase):

    def test_python(self):
        for text in PYTHON:
            with self.subTest(text=text), warnings.catch_warnings():
                warnings.simplefilter("ignore")
                ast.parse(text)
                try:
                    ast.parse(laid_out("a.py", text))
                except SyntaxError as exc:
                    self.fail("%s: %r" % (exc, laid_out("a.py", text)))

    def test_javascript(self):
        for path, text in SCRIPTS:
            with self.subTest(text=text):
                laid = laid_out(path, text)
                self.assertNotEqual(laid, text)
                for each in (text, laid):
                    self.assertEqual(jh_jsparse._stats(jh_jsparse.parse(each))["unknown"], [], each)

    def test_a_pair_of_an_object_keeps_its_colon(self):
        self.assertEqual(laid_out("a.js", "go({ token: ('text'), secret: (('other')) });\n"), "go({ token: 'text', secret: 'other' });\n")

    def test_a_translated_word_under_a_quoted_name_is_no_secret(self):
        for word, wanted in (("Passwort", 0), ("Mot de passe", 0), ("At least 8 letters", 0), ("Kestrel42zQ", 1)):
            for name in ("password", "Password"):
                text = 'export const de = {\n  "User": "Benutzer",\n  "%s": "%s",\n};\n' % (name, word)
                self.assertEqual(len(findings("de.js", text, "JH101")), wanted, text)

    def test_one_odd_statement_does_not_keep_the_rest_from_being_read(self):
        text = "from os import system as run\ndef f(run, a):\n    return a\ndef g(x):\n    return run(\n        x)\n"
        self.assertIn("os.system(x)", laid_out("a.py", text))
        self.assertIn("def f(run, a):", laid_out("a.py", text))

    def test_a_list_of_names_does_not_change_how_a_digest_is_rated(self):
        text = ('import hashlib\nKEYS = ("name", "state")\n\n\ndef f(d):\n    return hashlib.sha1(\n        d, usedforsecurity=False).hexdigest()\n')
        self.assertEqual([f.severity for f in findings("a.py", text, "JH107")],
                         [f.severity for f in findings("a.py", text.replace("KEYS", "NAMES"), "JH107")])
        self.assertNotIn("minor", [f.severity for f in findings("a.py", text, "JH107")])

    def test_a_ruby_call_without_brackets_is_one_with_brackets(self):
        for bare, full in (('eval "1 + 1"\n', 'eval("1 + 1")\n'), ("x = eval name if ready\n", "x = eval(name) if ready\n"),
                           ("y = (eval name, binding)\n", "y = (eval(name, binding))\n"), ('say "#{eval name} and"\n', 'say "#{eval(name)} and"\n'),
                           ("eval name do |x| x end; go\n", "eval(name) do |x| x end; go\n")):
            with self.subTest(bare=bare):
                self.assertEqual(laid_out("a.rb", bare), full)
                self.assertEqual(len(findings("a.rb", bare, "JH102")), len(findings("a.rb", full, "JH102")))


class ThePlaceIsTheCallsOwn(unittest.TestCase):

    def test_in_a_list_and_in_a_long_text(self):
        text = ("import subprocess\ndef f(d):\n    lines = [\n        \"# Report\",\n        f\"**{d}**\",\n"
                "        f\"{subprocess.run(['date'], capture_output=True).stdout}\",\n    ]\n    text = f\"\"\"Release\n=======\n"
                "v: {d}\nb: {subprocess.check_output(['git', 'log'])}\n\"\"\"\n")
        self.assertEqual([f.line for f in findings("a.py", text, "JH213")], [6, 11])

    def test_a_flow_names_the_action_not_what_waits_for_it(self):
        actions = {"Second": {"type": "Http", "runAfter": {"First": ["Succeeded"]}, "inputs": {"uri": "x", "headers": {"authorization": "a"}}},
                   "First": {"type": "Http", "inputs": {"uri": "y", "headers": {"authorization": "b"}}}}
        flow = {"properties": {"connectionReferences": {}, "definition": {
            "$schema": "https://schema.management.azure.com/providers/Microsoft.Logic/schemas/2016-06-01/workflowdefinition.json#",
            "triggers": {"manual": {"type": "Request", "kind": "Button", "inputs": {}}}, "actions": actions}}}
        text = json.dumps(flow, indent=1)
        defined = [n for n, line in enumerate(text.split("\n"), 1) if re.match(r'\s*"(?:First|Second)": \{', line)]
        self.assertEqual(sorted(f.line for f in findings("Workflows/a.json", text, "JH145")), defined)


if __name__ == "__main__":
    unittest.main()
