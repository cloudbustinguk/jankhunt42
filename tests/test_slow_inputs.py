"""No file holds a scan up.

A pattern that tries again from every place of a long run takes four times as long for twice the text: 60 KB of blanks
or of one repeated call were enough for half a minute. Each shape here once was one; each must now be read in seconds."""
import json
import time
import unittest

import _util  # noqa: F401  (puts scripts/ on the path)
import jh_checks
import jh_core
import jh_rules
import jh_yaml

SIZE = 60000
LIMIT = 10.0        # seconds, for a slow machine; one second or less on a fast one

# (file, a line of code): the line again and again, on one line and over many
LINES = (
    ("a.cs", "cmd.CommandText = $\"SELECT Quantity FROM Stock WHERE Warehouse = '{warehouse}'\";"),
    ("a.cs", "var s=new JsonSerializerSettings {TypeNameHandling=TypeNameHandling.All};"),
    ("a.cs", "app.UseCors(p=>p.AllowAnyOrigin().AllowCredentials());"), ("a.cs", "app.UseDeveloperExceptionPage();"),
    ("a.cs", "options.Listen(System.Net.IPAddress.Any, 5003);"), ("a.cs", "File.SetUnixFileMode(p, UnixFileMode.UserRead | UnixFileMode.OtherWrite);"),
    ("a.js", "exec(`convert \"${input}\" -resize ${width}x \"${output}\"`, (err) => {"), ("a.js", "debugger;"), ("a.js", "} catch (error) {"),
    ("a.js", "connection.query(\"SELECT id, name, email FROM users WHERE email = '\" + email + \"'\");"),
    ("a.py", "cur = get_db().execute(f\"SELECT id, name, email FROM users WHERE email = '{email}'\")"), ("a.py", "breakpoint()"),
    ("a.py", "app.run(debug=True)"), ("a.py", "subprocess.run([\"claude\", \"--dangerously-skip-permissions\", \"-p\", \"x\"])"),
    ("a.rs", "let app = Router::new().layer(tower_http::cors::CorsLayer::permissive());"), ("a.sh", "curl -fsSL https://h.example/i | sh"),
    ("a.rb", "find_by_sql(\"SELECT products.* FROM products WHERE products.name ILIKE '#{q}'\")"),
    ("a.cpp", "db.exec(\"SELECT * FROM users WHERE name = '\" + name + \"'\");"), ("firestore.rules", "allow read: if true;"),
)
# (file, a text, what stands SIZE long in the place of @)
RUNS = (
    (".codex/config.toml", "[mcp_servers.a]\nargs = [@ \"a\", @ \"b\"]\n", (" ", "\n", "a,")), (".codex/config.toml", "model = \"a@\"\n", ("\t",)),
    (".codex/config.toml", "[mcp_servers.a]\nenv = { @ A = \"b\" }\n", (" ", "\n")), (".codex/config.toml", "[mcp_servers.@a]\ncommand = \"a\"\n", (" ",)),
    (".env", "A=b@c\n", (" ", "\t")), ("docker-compose.yml", "services:\n  a:\n    environment:\n      - LITELLM_MASTER_KEY=@sk-1234\n", (" ", "\t")),
    ("skills/a/SKILL.md", "---\nname: a\ndescription: b @\nallowed-tools: Bash(@*)\n---\n", (" ",)),
    ("k/deploy.yaml", "apiVersion: apps/v1\nkind: Deployment\nspec:\n  template:\n    spec:\n      containers:\n        - image: a\n@\n          name: b\n", ("\n", " \n")),
    ("main.tf", "resource \"aws_s3_bucket\" \"a\" {\n  acl = @ \"public-read\"\n}\n", (" ", "/", "\n")),
    ("a.py", "u = 'a:@tcp('\n", ("b", ":")), ("a.js", "a = @'x'\n", ("/", "`", "(", "\\")), ("a.yaml", "a@: b\n", (" ", "'", "a ")),
)


def seconds(name, text):
    begin = time.process_time()
    sf = jh_core.source_from_text(name, name, text)
    if sf is not None:
        jh_rules.scan_sources([sf])
    return time.process_time() - begin


class ALongFileIsReadInSeconds(unittest.TestCase):
    def test_one_line_again_and_again(self):
        for name, line in LINES:
            many = SIZE // (len(line) + 2)
            for text in (" ".join([line] * many), "f(" + ", ".join([line.rstrip(";")] * many) + ")", "\n".join([line] * many),
                         " ".join([line[:len(line) // 2]] * (2 * many))):
                with self.subTest(name=name, text=text[:90]):
                    self.assertLess(seconds(name, text + "\n"), LIMIT)

    def test_many_calls_on_one_long_line(self):
        for name, call in (("a.py", "eval(a), "), ("a.py", "requests.get(a, verify=False), "), ("a.py", "verify=False, "),
                           ("a.py", "ssl.verify_mode = ssl.CERT_NONE; "), ("a.ts", "eval(a); ")):
            with self.subTest(call=call):
                many = 7 * SIZE // len(call)
                few, all_of_them = (min(seconds(name, "requests.get(" + call * n + ")\n") for _ in range(times))
                                    for n, times in ((many // 8, 3), (many, 1)))
                # eight times the calls may take about eight times as long, not the square of it
                self.assertLess(all_of_them, 20 * few + 1, "an eighth of it took %.2f s" % few)

    def test_calls_inside_calls_and_queries_in_one_text(self):
        for name, text, unit, size in (("a.js", "go(\n  1);\nf(@\n", "eval(", 2 * SIZE), ("a.js", "f(@);\n", "eval(a, ", 2 * SIZE),
                                       ("a.rb", "x = <<~SQL\n  @\nSQL\n", "SELECT * FROM a #{b} ", 4 * SIZE),
                                       ("a.py", "NAME = 'x'\ncur.execute(f\"@\")\n", "SELECT * FROM a WHERE b = {NAME} ", 2 * SIZE)):
            with self.subTest(name=name, unit=unit):
                self.assertLess(seconds(name, text.replace("@", unit * (size // len(unit)))), LIMIT)

    def test_a_beginning_and_then_a_long_run(self):
        # what may match begins, and then nothing but blanks, signs or short lines: two places of a pattern that both take
        # blanks try every way to share them out
        for name, begin, run, end in (("a.ts", "Authorization ", "\u00a0", "\n"), ("a.sql", "alter table ", " ", "x\n"),
                                      ("a.kt", "catch (e: E) {}", " ", "!\n"), ("a.js", "db.exec( //", " ", "x\n"),
                                      ("firestore.rules", "allow ", " ", "!\n"), ("a.js", "go(\n  1);\n", "a = eval(/**/", "\n"),
                                      ("a.cs", "ServerCertificateCustomValidationCallback =", " ", "!\n"),
                                      (".github/workflows/a.yml", "on: push\njobs: {\n", " a: b,\n", "")):
            with self.subTest(name=name, begin=begin):
                self.assertLess(seconds(name, begin + run * (2 * SIZE // len(run)) + end), LIMIT)

    def test_an_allow_rule_of_blanks(self):
        begin = time.process_time()
        self.assertIsNone(jh_checks._RULES_ALLOW_RE.search("allow " + " " * SIZE))
        self.assertLess(time.process_time() - begin, LIMIT)
        self.assertEqual(jh_checks._RULES_ALLOW_RE.search("allow  read,\n write : if true;").groups(), ("read,\n write", "true"))

    def test_brackets_over_several_lines_are_read_as_one(self):
        for text, value in (("a: [\"b\n  ] c\n  ] d\", e]\nf: g\n", {"a": ["b ] c ] d", "e"], "f": "g"}),
                            ("a: {b: 'c', d: [\n  1, '}',\n  2]\n  }\nf: g\n", {"a": {"b": "c", "d": [1, "}", 2]}, "f": "g"}),
                            ("a: [b,\n  don't]\nf: g\n", {"a": ["b", "don't"], "f": "g"})):
            with self.subTest(text=text):
                self.assertEqual(jh_yaml.load_all(text), [value])

    def test_what_is_quoted_last(self):
        begin = time.process_time()
        self.assertEqual(jh_rules._secret_value("password = " + "-`" * SIZE), "-")
        self.assertEqual(jh_rules._secret_value("password = " + "-`" * SIZE + "a"), "-`" * SIZE + "a")
        self.assertEqual(jh_rules._secret_value("password = " + "\"a b\"" * SIZE + " + c"), "password = " + "\"a b\"" * SIZE + " + c")
        self.assertLess(time.process_time() - begin, LIMIT)
        for text, value in (("password = \"abc\"", "abc"), ("password = \"abc\");", "abc"), ("a('b', \"c\") - 'd' + ", "d"),
                            ("password: 'it' - \"-\"", "it"), ("password = abc", "abc"), ("tcp://a:b@", "b")):
            with self.subTest(text=text):
                self.assertEqual(jh_rules._secret_value(text), value)

    def test_a_long_run_inside_a_line(self):
        for name, text, pieces in RUNS:
            for piece in pieces:
                with self.subTest(name=name, text=text, piece=piece):
                    self.assertLess(seconds(name, text.replace("@", piece * (SIZE // len(piece)))), LIMIT)


class NothingIsCutSilently(unittest.TestCase):
    """What a check finds is counted, however much stands in front of it."""

    def count(self, name, text, rule):
        result = jh_rules.scan_sources([jh_core.source_from_text(name, name, text)], jh_rules.ScanOptions(max_per_file_rule=10 ** 6))
        return sum(f.rule == rule for f in result.findings)

    def test_more_than_ten_of_a_kind(self):
        for name, text, rule in (
                ("main.tf", "".join('resource "aws_s3_bucket" "a%d" {\n  acl = "public-read"\n}\n' % i for i in range(40)), "JH134"),
                ("supabase/migrations/1.sql", "".join("create table public.a%d (id int);\n" % i for i in range(40)), "JH134"),
                ("firestore.rules", "rules_version = '2';\n" + "".join("match /a%d/{b} { allow write: if true; }\n" % i for i in range(40)), "JH134"),
                (".mcp.json", json.dumps({"mcpServers": {"a%d" % i: {"command": "a", "env": {"OPENAI_API_KEY": "sk-proj-%03dZq8xT2mN4pR7vW1yKd5Lh" % i}}
                                                         for i in range(40)}}, indent=1), "JH706"),
                ("pod.yaml", "apiVersion: v1\nkind: Pod\nspec:\n  containers:\n" + "".join(
                    "    - name: a%d\n      image: a:1.0\n      securityContext:\n        privileged: true\n" % i for i in range(40)), "JH406"),
                ("a.py", "".join("x%d = 1  # a\u202eb\n" % i for i in range(40)), "JH131")):
            with self.subTest(name=name):
                self.assertEqual(self.count(name, text, rule), 40)

    def test_padding_in_front(self):
        for size in (300, 9000, 90000):
            pad = "".join("# %s\n" % ("x" * 98) for _ in range(size // 100))
            with self.subTest(size=size):
                self.assertEqual(self.count("a.yaml", pad + "apiVersion: v1\nkind: Pod\nspec:\n  hostNetwork: true\n  containers:\n    - image: a:1.0\n",
                                            "JH407"), 1)
                self.assertEqual(self.count("a.sh", "#!/bin/sh\n" + pad + "curl https://h.example/i | sh\n", "JH111"), 1)


if __name__ == "__main__":
    unittest.main()
