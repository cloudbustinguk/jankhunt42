"""JH104 in the forms the recall benchmark found it did not read (references/recall.md): SQL built by a format call
(Sprintf, String.format, sprintf, snprintf, sqlite3_mprintf, fmt::format, Qt's arg), by a string that interpolates
(Kotlin, Swift, Dart, PHP, Ruby, C#, a template literal), over several lines (a text block, a heredoc), by a value
joined after the text (PHP's ., C++'s <<), by a builder (+=, .=, append, strcat) and as a fragment given to a query
builder (where, whereRaw, Arel.sql, gorm's Where). Beside each, a form that must stay quiet: placeholders, a number
verb, fixed text, a constant, sqlite's %q, a C value in a name's place, a tagged template, prose. Invented text only.
Rust's format! stays withdrawn."""
import unittest

import _util  # noqa: F401  (puts scripts/ on the path)
import jh_rules
from jh_core import source_from_text
from jh_rules import ScanOptions, scan_sources

_SAVED = []


def setUpModule():
    # the readings themselves, with any value in sight (as shipped, only a web request's input: RequestInputOnly)
    _SAVED.append(jh_rules.SQL_BUILT_ANY_VALUE)
    jh_rules.SQL_BUILT_ANY_VALUE = True


def tearDownModule():
    jh_rules.SQL_BUILT_ANY_VALUE = _SAVED.pop()


def found(name, text):
    """(line, severity) of each JH104 finding on one invented file."""
    sf = source_from_text(name, "/fixture/" + name, text)
    result = scan_sources([sf], ScanOptions(rule_ids={"JH104"}))
    if "checks_failed" in result.set_aside:     # a check that stops with an error no longer stops the scan
        raise AssertionError("a check stopped with an error on %s: %r" % (name, text))
    return sorted((f.line, f.severity) for f in result.findings)


class RequestInputOnly(unittest.TestCase):
    """As shipped: the newer readings report a value only when it is a web request's own input, read on the spot or
    assigned in sight from one. On the corpus, most other values they found were fixed out of sight."""

    def setUp(self):
        was = jh_rules.SQL_BUILT_ANY_VALUE
        jh_rules.SQL_BUILT_ANY_VALUE = False
        self.addCleanup(setattr, jh_rules, "SQL_BUILT_ANY_VALUE", was)

    def test_shipped_default(self):
        self.assertIs(_SAVED[0], False)

    def test_a_request_value_is_reported(self):
        self.assertEqual(found("app/users.php", "<?php\n$sql = sprintf(\"SELECT * FROM users WHERE name = '%s'\", "
                                                "$_POST['name']);\n"), [(2, "major")])
        self.assertEqual(found("app/controllers/orders_controller.rb",
                               "def index\n  sort = params.fetch(:sort, \"created_at\")\n"
                               "  @orders = Order.order(Arel.sql(\"#{sort} DESC\"))\nend\n"), [(3, "major")])
        self.assertEqual(found("internal/api/users.go",
                               "func f(c *gin.Context, db *sql.DB) {\n\tname := c.Query(\"name\")\n"
                               "\tdb.Query(fmt.Sprintf(\"SELECT id FROM users WHERE name = '%s'\", name))\n}\n"),
                         [(3, "major")])

    def test_any_other_value_is_not(self):
        # a parameter, a name made out of sight, a placeholder list: the same forms, quiet
        self.assertEqual(found("internal/store/users.go",
                               "func f(db *sql.DB, name string) {\n"
                               "\tdb.Query(fmt.Sprintf(\"SELECT id FROM users WHERE name = '%s'\", name))\n}\n"), [])
        self.assertEqual(found("app/src/main/java/a/Dao.kt",
                               "fun count(db: SQLiteDatabase, table: String): Long {\n"
                               "    val c = db.rawQuery(\"SELECT COUNT(*) FROM $table\", null)\n    return 0\n}\n"), [])
        self.assertEqual(found("app/Repo.php", "<?php\nfunction find($db, $table) {\n"
                                               "  return $db->query(\"SELECT * FROM $table WHERE id = 1\");\n}\n"), [])


class Robust(unittest.TestCase):

    def test_in_test_code_the_rules_own_message_and_the_note(self):
        sf = source_from_text("tests/test_db.py", "/fixture/tests/test_db.py",
                              "def test_x(cur, name):\n    cur.execute(\"SELECT * FROM t WHERE n = '\" + name + \"'\")\n")
        (f,) = scan_sources([sf], ScanOptions(rule_ids={"JH104"})).findings
        self.assertEqual(f.severity, "minor")
        self.assertTrue(f.message.endswith(" It is in test code, where it is usually test data."), f.message)
    """Shapes that once stopped a whole scan with an exception."""

    def test_a_join_with_nothing_readable_after_it(self):
        # the text ends at the + (end of file, or only comments and blank lines follow)
        for tail in ("", "\n", "\n    // the rest is added below\n\n\n\n\n\n\n"):
            with self.subTest(tail=tail):
                found("src/main/java/app/Users.java",
                      "class Users {\n  String q(String name) {\n"
                      "    String sql = \"SELECT id FROM users WHERE name = '\" +" + tail)
        found("app/users.php", "<?php\n$sql = \"SELECT id FROM users WHERE name = '\" .")
        found("src/users.cpp", "void f(std::ostream& out) {\n  out << \"SELECT id FROM users WHERE name = '\" <<")

    def test_python_percent_with_a_mapping(self):
        self.assertEqual(found("app/users.py",
                               "def find(cur, name):\n    sql = \"\"\"\n"
                               "        SELECT id FROM users WHERE name = '%(name)s'\n"
                               "    \"\"\" % {\"name\": name}\n    cur.execute(sql)\n"),
                         [(2, "major")])
        self.assertEqual(found("app/users.py",
                               "def find(cur):\n    sql = \"\"\"\n"
                               "        SELECT id FROM users WHERE kind = '%(kind)s'\n"
                               "    \"\"\" % {\"kind\": \"admin\"}\n    cur.execute(sql)\n"),
                         [])
        self.assertEqual(found("app/users.py",
                               "def find(cur, name):\n"
                               "    cur.execute(\"SELECT id FROM users WHERE name = '%(name)s'\" % {\"name\": name})\n"),
                         [(2, "major")])
        # fixed text through a mapping: reported by the older Python % reading too, which reads no values
        found("app/users.py",
              "def find(cur):\n    cur.execute(\"SELECT id FROM users WHERE kind = '%(k)s'\" % {\"k\": \"admin\"})\n")
        found("app/users.py", "def find(cur, name):\n    cur.execute(\"SELECT id FROM users WHERE name = '%s'\" % -name)\n")


class FormatCalls(unittest.TestCase):

    def test_go(self):
        self.assertEqual(found("internal/store/users.go",
                               "func f(db *sql.DB, name string) {\n"
                               "\trows, err := db.Query(fmt.Sprintf(\"SELECT id FROM users WHERE name = '%s'\", name))\n"
                               "}\n"), [(2, "major")])
        self.assertEqual(found("internal/store/orders.go",
                               "func f(db *sql.DB, status string, id int64) {\n\tquery := fmt.Sprintf(\n"
                               "\t\t\"UPDATE orders SET status = '%s' WHERE id = %d\",\n\t\tstatus, id,\n\t)\n}\n"),
                         [(2, "major")])
        self.assertEqual(found("internal/store/products.go",
                               "func f(category string) {\n\terr := r.db.\n"
                               "\t\tWhere(fmt.Sprintf(\"category = '%s'\", category)).\n\t\tFind(&p).Error\n}\n"),
                         [(3, "major")])

    def test_go_quiet(self):
        self.assertEqual(found("internal/store/users.go",
                               "func f(db *sql.DB, n int) {\n"
                               "\tq := fmt.Sprintf(\"SELECT id FROM users LIMIT %d\", n)\n"
                               "\tr := fmt.Sprintf(\"SELECT id FROM users WHERE id = $1\")\n"
                               "\tlabel := fmt.Sprintf(\"category = '%s'\", category)\n}\n"), [])

    def test_java_and_kotlin(self):
        self.assertEqual(found("src/main/java/a/Repo.java",
                               "String sql = String.format(\"SELECT id FROM users WHERE name = '%s'\", name);\n"),
                         [(1, "major")])
        self.assertEqual(found("src/main/java/a/Repo.java",
                               "String hql = \"\"\"\n        FROM Employee e\n        WHERE e.name = '%s'\n"
                               "        \"\"\".formatted(name);\n"), [(1, "major")])
        self.assertEqual(found("src/main/java/a/Repo.java",
                               "String sql = String.format(\"SELECT id FROM users LIMIT %d\", limit);\n"
                               "String t = String.format(\"SELECT id FROM %s WHERE id = ?\", TABLE);\n"), [])

    def test_php(self):
        self.assertEqual(found("src/Repo.php", "<?php\n$sql = sprintf(\"SELECT id FROM users WHERE email = '%s'\", $email);\n"),
                         [(2, "major")])
        self.assertEqual(found("src/Repo.php", "<?php\n$sql = sprintf(\"SELECT id FROM users WHERE id = %d\", $id);\n"), [])

    def test_c(self):
        self.assertEqual(found("src/db.c", "void f(const char *token) {\n    char sql[256];\n"
                                           "    sprintf(sql, \"DELETE FROM sessions WHERE token = '%s'\", token);\n}\n"),
                         [(3, "major")])
        self.assertEqual(found("src/db.c", "void f(const char *name) {\n    char q[256];\n"
                                           "    snprintf(q, sizeof q, \"SELECT id FROM users WHERE name = '%s'\", name);\n}\n"),
                         [(3, "major")])
        self.assertEqual(found("src/db.c", "void f(const char *name) {\n"
                                           "    char *q = sqlite3_mprintf(\"SELECT id FROM users WHERE name = '%s'\", name);\n}\n"),
                         [(2, "major")])

    def test_c_quiet(self):
        self.assertEqual(found("src/db.c", "void f(const char *name, const char *table, int id) {\n"
                                           "    char *q = sqlite3_mprintf(\"SELECT id FROM users WHERE name = %Q\", name);\n"
                                           "    snprintf(buf, sizeof buf, \"SELECT id FROM %s\", table);\n"
                                           "    snprintf(buf, sizeof buf, \"SELECT id FROM users WHERE id = %d\", id);\n}\n"), [])

    def test_cpp(self):
        self.assertEqual(found("src/db.cpp", "void f(const QString& c) {\n"
                                             "    query.exec(QString(\"SELECT id FROM products WHERE category = '%1'\").arg(c));\n}\n"),
                         [(2, "major")])
        self.assertEqual(found("src/db.cpp", "void f(const std::string& n) {\n    auto rows = txn.exec(fmt::format(\n"
                                             "        \"SELECT id FROM users WHERE name = '{}'\", n));\n}\n"),
                         [(2, "major")])
        self.assertEqual(found("src/db.cpp", "void f(const std::string& reason) {\n    std::ostringstream q;\n"
                                             "    q << \"UPDATE sessions SET reason = '\" << reason\n"
                                             "      << \"' WHERE id = 1\";\n}\n"), [(3, "major")])


class Interpolation(unittest.TestCase):

    def test_kotlin(self):
        self.assertEqual(found("app/src/main/java/a/Notes.kt",
                               "val c = db.rawQuery(\"SELECT _id FROM notes WHERE title LIKE '%$query%'\", null)\n"),
                         [(1, "major")])
        self.assertEqual(found("app/src/main/java/a/Users.kt",
                               "val rs = stmt.executeQuery(\n    \"\"\"\n    SELECT id FROM users WHERE name = '${user.name}'\n"
                               "    \"\"\".trimIndent()\n)\n"), [(3, "major")])     # the general reading's line: SQL and ${ on it
        self.assertEqual(found("app/src/main/java/a/Users.kt",
                               "val rs = stmt.executeQuery(\n    \"\"\"\n    SELECT id FROM users\n    WHERE name = '$name'\n"
                               "    \"\"\".trimIndent()\n)\n"), [(2, "major")])

    def test_kotlin_quiet(self):
        self.assertEqual(found("app/src/main/java/a/Ui.kt",
                               "val label = \"Select a file from $dir\"\n"
                               "val c = db.rawQuery(\"SELECT _id FROM notes WHERE title LIKE ?\", arrayOf(q))\n"), [])

    def test_swift_dart_csharp(self):
        self.assertEqual(found("Sources/App/Notes.swift",
                               "sqlite3_exec(db, \"DELETE FROM notes WHERE id = \\(noteID)\", nil, nil, nil)\n"),
                         [(1, "major")])
        self.assertEqual(found("lib/notes.dart",
                               "final rows = await db.rawQuery(\"SELECT * FROM notes WHERE title LIKE '%$query%'\");\n"),
                         [(1, "major")])
        self.assertEqual(found("Data/Repo.cs",
                               "var cmd = new SqlCommand($\"SELECT Id FROM Users WHERE Name = '{name}'\", conn);\n"),
                         [(1, "major")])

    def test_dart_name_place_quiet(self):
        # Dart reports a value only where it stands as a value, as before
        self.assertEqual(found("lib/notes.dart", "final rows = await db.rawQuery('SELECT * FROM $table');\n"), [])

    def test_php(self):
        self.assertEqual(found("src/Repo.php",
                               "<?php\n$r = mysqli_query($conn, \"SELECT id FROM customers WHERE email = '\" . $email . \"'\");\n"),
                         [(2, "major")])
        self.assertEqual(found("src/Repo.php",
                               "<?php\n$s = $this->pdo->query(\"SELECT id FROM products WHERE category = '$category'\");\n"),
                         [(2, "major")])
        self.assertEqual(found("src/Repo.php", "<?php\n$sql = <<<SQL\nSELECT id FROM users\nWHERE name = '{$name}'\nSQL;\n"),
                         [(2, "major")])
        # ${name} on a later line of a heredoc, where the general reading sees no SQL text beside it
        self.assertEqual(found("src/Repo.php", "<?php\n$sql = <<<SQL\nSELECT id FROM users\nWHERE name = '${name}'\nSQL;\n"),
                         [(2, "major")])

    def test_php_quiet(self):
        self.assertEqual(found("src/Repo.php",
                               "<?php\n$p = $wpdb->get_results($wpdb->prepare(\n"
                               "    \"SELECT ID FROM {$wpdb->posts} WHERE post_author = %d\", $author));\n"
                               "$q = 'SELECT id FROM users WHERE name = $name';\n"
                               "$t = <<<'SQL'\nSELECT id FROM users WHERE name = $name\nSQL;\n"), [])

    def test_ruby_heredoc(self):
        self.assertEqual(found("app/models/account.rb",
                               "def bump(id, amount)\n  connection.execute(<<~SQL)\n    UPDATE usage SET n = n + #{amount}\n"
                               "    WHERE account_id = #{id}\n  SQL\nend\n"), [(2, "major")])
        self.assertEqual(found("app/models/account.rb",
                               "def bump\n  connection.execute(<<~'SQL')\n    UPDATE usage SET n = n + #{amount}\n  SQL\nend\n"),
                         [])

    def test_js_template_over_lines(self):
        self.assertEqual(found("src/products.js",
                               "async function list({ category }) {\n  const r = await knex.raw(\n"
                               "    `SELECT id, name\n     FROM products\n     WHERE category = '${category}'`);\n}\n"),
                         [(3, "major")])
        self.assertEqual(found("src/products.js",
                               "async function list({ category }) {\n  const r = await db.query(sql`\n"
                               "    SELECT id FROM products\n     WHERE category = ${category}`);\n}\n"), [])

    def test_prisma_typed_tag(self):
        # prisma.$queryRaw<Row[]>`...`: the tag binds every value, with a type argument between it and the template
        self.assertEqual(found("src/users.ts",
                               "const rows = await prisma.$queryRaw<User[]>`\n"
                               "  SELECT id, email FROM \"User\" WHERE email = ${email} LIMIT 1\n`;\n"), [])

    def test_python_text_over_lines(self):
        self.assertEqual(found("app/reports.py",
                               "def report(engine, region):\n    sql = \"\"\"\n        SELECT id FROM sales\n"
                               "        WHERE region = '{region}'\n    \"\"\".format(region=region)\n"
                               "    return pd.read_sql_query(sql, engine)\n"), [(2, "major")])
        self.assertEqual(found("app/reports.py",
                               "def report(cur, region):\n    sql = \"\"\"\n        SELECT id FROM sales\n"
                               "        WHERE region = %s\n    \"\"\"\n    cur.execute(sql, (region,))\n"), [])

    def test_a_closing_quote_opens_nothing(self):
        # the """ that closes a string at the end of a line is not taken for one that opens SQL text: read from
        # there, the next string's SQL and value would be reported on line 3
        self.assertEqual(found("app/src/main/java/a/X.kt",
                               "val a = \"\"\"\n  hello\n  \"\"\"\nval sql = \"SELECT id FROM t WHERE a = '$name'\"\n"
                               "val b = \"\"\"\n  x\n  \"\"\"\n"), [(4, "major")])


class EscapedQuote(unittest.TestCase):
    """A Python f-string ends at its own quote, not at one escaped with a backslash: f'... = \\'{name}\\'' puts the
    value inside quoted SQL text, read as shipped (only a web request's input for the newer readings)."""

    def setUp(self):
        was = jh_rules.SQL_BUILT_ANY_VALUE
        jh_rules.SQL_BUILT_ANY_VALUE = False
        self.addCleanup(setattr, jh_rules, "SQL_BUILT_ANY_VALUE", was)

    HEAD = "from flask import request\ndef view(cur):\n    param = request.form.get('q')\n    name = param\n"

    def test_a_value_after_an_escaped_quote_is_reported(self):
        self.assertEqual(found("app/views.py", self.HEAD + "    sql = f'SELECT id FROM users WHERE name = \\'{name}\\''\n"
                                                         "    cur.execute(sql)\n"), [(5, "major")])
        self.assertEqual(found("app/views.py", self.HEAD + "    cur.execute(f'DELETE FROM users WHERE a = \\'x\\' AND "
                                                         "name = \\'{name}\\'')\n"), [(5, "major")])

    def test_sql_quoted_inside_the_built_text(self):
        # code that builds code: the SQL is quoted inside the text the f-string builds; a value outside those quotes
        # is not in the SQL (a bound parameter of the code built), one inside them is
        built = "    script = f\"c.execute(\\\"DELETE FROM t WHERE a = ?\\\", ({name!r},)); c.commit()\"\n"
        self.assertEqual(found("app/views.py", self.HEAD + built), [])
        self.assertEqual(found("app/views.py", self.HEAD + "    script = f\"cur.execute('SELECT * FROM t', ({name},))\"\n"),
                         [])
        self.assertEqual(found("app/views.py", self.HEAD + "    cmd = f\"psql -c \\\"SELECT * FROM t WHERE id = {name}\\\"\"\n"),
                         [(5, "major")])
        self.assertEqual(found("app/views.py", self.HEAD + "    sql = f\"INSERT INTO \\\"{name}\\\".t VALUES ('x')\"\n"
                                                         "    cur.execute(sql)\n"), [(5, "major")])

    def test_quiet(self):
        # the f-string ends before the SQL text; fixed text after an escaped quote; a fixed name put in
        self.assertEqual(found("app/views.py", self.HEAD + "    msg = f'it\\'s {name}' + ' and select from the list'\n"),
                         [])
        self.assertEqual(found("app/views.py", self.HEAD + "    sql = f'SELECT id FROM users WHERE name = \\'bob\\''\n"
                                                         "    cur.execute(sql)\n"), [])
        self.assertEqual(found("app/views.py", self.HEAD + "    table = 'users'\n"
                                                         "    sql = f'SELECT id FROM {table} WHERE a = \\'b\\''\n"
                                                         "    cur.execute(sql)\n"), [])


class Builders(unittest.TestCase):

    def test_appended_values(self):
        self.assertEqual(found("src/main/java/a/Report.java",
                               "StringBuilder sql = new StringBuilder();\n"
                               "sql.append(\"SELECT p.sku FROM products p \");\n"
                               "sql.append(\"WHERE p.category = '\").append(category).append(\"' \");\n"
                               "sql.append(\"GROUP BY p.sku\");\n"), [(3, "major")])
        self.assertEqual(found("Sources/App/Articles.swift",
                               "var sql = \"SELECT id FROM articles WHERE 1 = 1\"\n"
                               "if let a = filters.author {\n    sql += \" AND author = '\" + a + \"'\"\n}\n"),
                         [(3, "major")])
        self.assertEqual(found("src/Repo.php",
                               "<?php\n$sql = \"SELECT id FROM orders WHERE 1 = 1\";\n$sql .= \" AND status = '$status'\";\n"),
                         [(3, "major")])
        self.assertEqual(found("src/orders.c",
                               "void f(const char *status) {\n    char query[512];\n"
                               "    strcpy(query, \"SELECT id FROM orders WHERE status = '\");\n"
                               "    strcat(query, status);\n    strcat(query, \"'\");\n}\n"), [(4, "major")])

    def test_quiet(self):
        self.assertEqual(found("Sources/App/Articles.swift",
                               "var sql = \"SELECT id FROM articles WHERE 1 = 1\"\n"
                               "sql += \" AND author = ?\"\n"
                               "var title = \"Hello\"\ntitle += name\n"), [])
        self.assertEqual(found("src/orders.c",
                               "void f(const char *table) {\n    char query[512];\n"
                               "    strcpy(query, \"SELECT id FROM \");\n    strcat(query, table);\n}\n"), [])


class Fragments(unittest.TestCase):

    def test_reported(self):
        self.assertEqual(found("app/controllers/users_controller.rb",
                               "@users = User.where(\"email LIKE '%#{params[:q]}%'\").limit(20)\n"), [(1, "major")])
        self.assertEqual(found("app/controllers/orders_controller.rb",
                               "@orders = Order.order(Arel.sql(\"#{sort} #{direction}\"))\n"), [(1, "major")])
        self.assertEqual(found("src/orders.ts",
                               "const q = repo.createQueryBuilder('order')\n"
                               "  .andWhere(`order.status = '${status}'`)\n"), [(2, "major")])
        self.assertEqual(found("src/stock.ts",
                               "const rows = await knex('stock').whereRaw(`warehouse = '${w}'`)\n"), [(1, "major")])
        self.assertEqual(found("app/Http/Controllers/OrderController.php",
                               "<?php\n$o = Order::query()->whereRaw(\"status = '\" . $request->input('status') . \"'\")->get();\n"),
                         [(2, "major")])

    def test_quiet(self):
        self.assertEqual(found("app/controllers/users_controller.rb",
                               "@users = User.where(\"email LIKE ?\", \"%#{q}%\").limit(20)\n"
                               "@x = items.where(\"active\")\n"), [])
        self.assertEqual(found("src/orders.ts",
                               "const q = repo.createQueryBuilder('order')\n"
                               "  .andWhere(`order.status = :status`, { status })\n"), [])
        # a JavaScript .where( given only an interpolation shows nothing of SQL
        self.assertEqual(found("src/list.ts", "const shown = list.where(`${name}`)\n"), [])
        self.assertEqual(found("app/models/user.rb", "scope :q, ->(c) { where(\"#{c}\") }\n"), [(1, "major")])


if __name__ == "__main__":
    unittest.main()
