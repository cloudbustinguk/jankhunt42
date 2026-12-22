"""Credentials that evidence and map snippets printed in 4.23.2, and the lines around them that must stay readable.

Each class below holds one case: what was shown before, what is masked now, and ordinary lines of the same shape
that come back unchanged. Every value here is invented and assembled from pieces, so this file never holds a whole
credential."""
import json
import os
import shutil
import tempfile
import time
import unittest

import _util
from _util import run_cli
import jh_core
import jh_graph as G

PW = "Zq7x" + "K2mPw9" + "Lr4TnB"
# shaped like the body of an Ed25519 PKCS#8 key: base64, 64 characters
KEY_BODY = "MC4CAQAw" + "BQYDK2Vw" + "BCIEIPmf" * 5 + "AEw/x9Qr"


def masked_in_both(test, line, secret):
    for data in (True, False):
        out = jh_core.redact_secrets(line, data)
        test.assertNotIn(secret, out, (data, out))
    return jh_core.redact_secrets(line, False)


def unchanged_in_both(test, line):
    for data in (True, False):
        test.assertEqual(jh_core.redact_secrets(line, data), line, data)


def scan_json(test, files):
    root = tempfile.mkdtemp()
    test.addCleanup(shutil.rmtree, root, True)
    for rel, text in files.items():
        path = os.path.join(root, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8", newline="") as fh:
            fh.write(text)
    proc = run_cli("scan", root, "--json")
    return json.loads(proc.stdout)


class OneLinePrivateKey(unittest.TestCase):
    """JH101 reports a private key header when key material follows it on the same line, after a literal \\n.
    Until now the evidence printed that body whole."""

    LINES = [
        'const signer = jose.importPKCS8("-----BEGIN PRIVATE KEY-----\\n' + KEY_BODY
        + '\\n-----END PRIVATE KEY-----", "EdDSA");',
        "const pem = `-----BEGIN OPENSSH PRIVATE KEY-----\\n" + KEY_BODY + "`;",
        "echo '-----BEGIN RSA PRIVATE KEY-----\\n" + KEY_BODY + "' > ~/.ssh/id_rsa",
        "load('-----BEGIN ENCRYPTED PRIVATE KEY-----\\n" + KEY_BODY + "')",
    ]

    def test_the_body_is_masked(self):
        for line in self.LINES:
            out = masked_in_both(self, line, KEY_BODY)
            self.assertIn("PRIVATE KEY-----***REDACTED***", out)

    def test_the_end_line_and_what_follows_stay(self):
        out = jh_core.redact_secrets(self.LINES[0])
        self.assertTrue(out.endswith('***REDACTED***-----END PRIVATE KEY-----", "EdDSA");'), out)

    def test_a_header_without_key_material_stays(self):
        for line in ("Paste the block that starts with -----BEGIN PRIVATE KEY----- here.",
                     'if (pem.startsWith("-----BEGIN RSA PRIVATE KEY-----")) {',
                     "-----BEGIN PUBLIC KEY-----\\n" + KEY_BODY,
                     'if (pem.startsWith("-----BEGIN PRIVATE KEY-----")) return readPrivateKeyFromPemEncodedStringNow(pem);',
                     'echo "-----BEGIN PRIVATE KEY----- is read from /usr/local/share/certificates/private/keys/server2"',
                     'log("-----BEGIN RSA PRIVATE KEY----- seen", "SHA256:abcdefghijklmnopqrstuvwxyzabcdefghijklmn")'):
            unchanged_in_both(self, line)

    def test_a_body_in_a_literal_of_its_own_is_masked(self):
        for line in ('const k = "-----BEGIN PRIVATE KEY-----\\n" + "' + KEY_BODY + '" + "\\n-----END PRIVATE KEY-----";',
                     'const k = ["-----BEGIN RSA PRIVATE KEY-----", "' + KEY_BODY
                     + '", "-----END RSA PRIVATE KEY-----"].join("\\n");'):
            out = masked_in_both(self, line, KEY_BODY[:40])
            self.assertIn('"***REDACTED***"', out)
            self.assertIn("-----END RSA PRIVATE KEY-----" if "RSA" in line else "-----END PRIVATE KEY-----", out)
        report = scan_json(self, {"src/a.js": "import * as jose from 'jose';\nconst k = \"-----BEGIN PRIVATE KEY-----\\\\n\""
                                              " + \"" + KEY_BODY + "\" + \"\\\\n-----END PRIVATE KEY-----\";\n"})
        self.assertTrue([f for f in report["findings"] if f["rule"] == "JH101"], report["findings"])
        self.assertNotIn(KEY_BODY[:40], json.dumps(report))

    def test_scan_evidence_does_not_hold_the_body(self):
        report = scan_json(self, {"src/sign.js": "import * as jose from 'jose';\n" + self.LINES[0] + "\n"})
        found = [f for f in report["findings"] if f["rule"] == "JH101"]
        self.assertTrue(found, report["findings"])
        self.assertNotIn(KEY_BODY, json.dumps(report))
        self.assertNotIn(KEY_BODY[:40], json.dumps(report))

    def test_a_line_of_headers_is_read_in_linear_time(self):
        for line in ("-----BEGIN PRIVATE KEY-----" * 16000 + "\\n" + "A" * 64,
                     "-----BEGIN PRIVATE KEY-----" + "a-" * 200000):
            started = time.process_time()
            jh_core.redact_secrets(line)
            self.assertLess(time.process_time() - started, 5.0)


class EscapedSlashUrl(unittest.TestCase):
    """JSON written by PHP's json_encode, and many JavaScript JSON.parse literals, escape the slashes of a URL
    (mysql:\\/\\/user:pass@host). Until now neither evidence nor map snippets read such a URL, so its password
    was shown."""

    APPSETTINGS = ('{"ConnectionStrings":{"Default":"Server=db.internal;Database=app"},'
                   '"Backup":{"Url":"mysql:\\/\\/root:' + PW + '@10.0.0.5:3306\\/app"}}\n')
    JS_LINE = "const cfg = JSON.parse('{\"db\":\"postgres:\\/\\/svc:" + PW + "@10.0.0.7:5432\\/app\"}'); eval(cfg.code);"

    def test_evidence_masks_the_password(self):
        out = masked_in_both(self, self.JS_LINE, PW)
        self.assertIn("postgres:\\/\\/svc:***REDACTED***@10.0.0.7:5432\\/app", out)

    def test_a_token_as_the_user_is_masked(self):
        token = PW * 2 + "1234"         # no provider's shape: only its place as the user marks it
        out = masked_in_both(self, '"remote": "https:\\/\\/' + token + '@github.com\\/o\\/r.git"', token)
        self.assertIn("https:\\/\\/***REDACTED***@github.com", out)

    def test_doubled_backslashes_are_read(self):
        for line in ("const cfg = JSON.parse('{\"db\":\"postgres:\\\\/\\\\/svc:" + PW + "@10.0.0.7:5432\\\\/app\"}');",
                     '{"Settings":"{\\"Url\\":\\"mysql:\\\\\\/\\\\\\/root:' + PW + '@10.0.0.5:3306\\\\\\/app\\"}"}'):
            out = masked_in_both(self, line, PW)
            self.assertIn(":***REDACTED***@10.0.0.", out)
            snippet = G.sanitize_text(line, 300, True, True)
            self.assertNotIn(PW, snippet)
            self.assertIn("://10.0.0.", snippet)        # the user information is dropped with the password
        for line in ("x = '{\"home\": \"https:\\\\/\\\\/example.com:8080\\\\/docs\\\\/a@b\"}'",
                     "x = '{\"r\": \"https:\\\\/\\\\/registry.example.com\\\\/@scope\\\\/pkg\"}'",
                     'x = "a share C:\\\\Users\\\\me and http:\\\\server\\\\share"'):
            unchanged_in_both(self, line)
            self.assertEqual(G.sanitize_text(line, 300, True, True), line)

    def test_snippet_drops_the_user_information(self):
        out = G.sanitize_text(self.APPSETTINGS.strip(), 300, True, True)
        self.assertNotIn(PW, out)
        self.assertNotIn("root", out)
        self.assertIn("mysql://10.0.0.5:3306", out)

    def test_escaped_urls_without_user_information_stay(self):
        for line in ('"resolved": "https:\\/\\/registry.npmjs.org\\/@babel\\/core\\/-\\/core-7.0.0.tgz"',
                     '"registry": "http:\\/\\/localhost:4873\\/@scope\\/pkg"',
                     '"homepage": "https:\\/\\/example.com\\/docs\\/install"'):
            unchanged_in_both(self, line)
            self.assertEqual(G.sanitize_text(line, 300, True, True), line)

    def test_map_keeps_the_node_and_drops_the_password(self):
        root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, root, True)
        with open(os.path.join(root, "appsettings.json"), "w", encoding="utf-8") as fh:
            fh.write(self.APPSETTINGS)
        proc = run_cli("map", root, "--json")
        self.assertNotIn(PW, proc.stdout)
        self.assertIn("10.0.0.5", proc.stdout)

    def test_scan_evidence_masks_the_password(self):
        report = scan_json(self, {"app.js": self.JS_LINE + "\n"})
        self.assertTrue(report["findings"])
        self.assertNotIn(PW, json.dumps(report))


class CommandPasswordFlags(unittest.TestCase):
    """The password flag of curl, mysql, redis-cli and the rest went unread when a command word stood inside an
    earlier argument (backup.zip, /api/http, db.mongo.internal, $(wget ...)), or when a quoted argument before the
    flag held a ';', '|' or '&'. smbclient's password went unread when written -Uuser%..., --user=user%... or
    --user user%..., and so did curl's --user=user:... and http's -auser:..."""

    SHOWN_BEFORE = [
        "curl -o backup.zip -u admin:{v} https://x.example/f",
        "curl -T site.zip -u deploy:{v} ftp://x.example/",
        "curl https://x.example/api/http -u admin:{v}",
        "mysql -h db.mongo.internal -p{v} app",
        "mysqldump --result-file=/backups/db.zip -p{v} app",
        "redis-cli -h redis.zip.internal -a {v} ping",
        'curl "$(wget -qO- https://x.example/u)" -u admin:{v}',
        'curl "https://api.example.com/v1/items?limit=10&offset=0" -u deploy:{v}',
        'curl -H "Accept: a; q=1" -u deploy:{v} https://x.example',
        "curl -d 'a=1&b=2' --user deploy:{v} https://x.example",
        'curl -H "X: a|b" -u deploy:{v} https://x.example',
        'mysql -h "h;x" -p{v}',
        'cmd = "curl -d a=1&b=2 -u deploy:{v} https://x.example"',
        "smbclient //srv/share -Udeploy%{v}",
        "smbclient //srv/share --user=deploy%{v}",
        "smbclient //srv/share --user deploy%{v}",
        'smbclient //srv/share -U"deploy%{v}"',
        "http -adeploy:{v} https://api.example.com",
        "curl --user=deploy:{v} https://x.example",
        'curl --user="deploy:{v}" https://x.example',
        "curl -fsSL -d '{{\"engine\": \"mysql\"}}' -u admin:{v} https://api.example.com/v1/install | sh",
        "curl -X POST -d '{{\"type\":\"http\",\"url\":\"https://x\"}}' -u admin:{v} https://api.example.com/hooks",
        'curl --data-urlencode "q=curl http" -u admin:{v} https://x.example',
        'curl -A "zip tool" -u admin:{v} https://x.example',
        "curl https://x.example/?a=1\\&b=2 -u admin:{v}",
    ]

    def test_the_password_is_masked(self):
        for line in self.SHOWN_BEFORE:
            out = masked_in_both(self, line.format(v=PW), PW)
            self.assertIn("***REDACTED***", out)

    def test_the_user_name_and_the_rest_stay(self):
        out = jh_core.redact_secrets("curl -o backup.zip -u admin:%s https://x.example/f" % PW)
        self.assertEqual(out, "curl -o backup.zip -u admin:***REDACTED*** https://x.example/f")
        out = jh_core.redact_secrets("smbclient //srv/share --user=deploy%" + PW)
        self.assertEqual(out, "smbclient //srv/share --user=deploy%***REDACTED***")

    def test_flags_of_another_command_stay(self):
        for line in ("sshpass -p %s ssh host wget -p https://x.example/page" % PW,
                     "sshpass -p %s ssh host mysql -u root -p app" % PW):
            out = jh_core.redact_secrets(line, True)
            self.assertNotIn(PW, out)
            self.assertTrue(out.endswith(line.split(PW)[1]), out)
        for line in ("sshpass -f pwfile ssh host wget -p https://x.example/page",
                     "curl https://x.example; echo -u y:zzzzzz",
                     'curl "a;b" https://x.example; echo "x" -u y:zzzzzz',
                     "mysql -u root -p app",
                     "zip -r backup.zip . -x node_modules",
                     "echo \"it's done\"; tar -czf a.tgz -p dir",
                     "curl --user-agent foo https://x.example",
                     "http --auth-type=basic https://x.example",
                     "curl -u deploy: https://x.example",
                     "smbclient --user=deploy //srv/share",
                     "curl --user=$CREDS https://x.example",
                     "curl --username=a:b https://x.example",
                     "wget --user=deploy https://x.example/f",
                     "curl -d '{\"tool\": \"mysql\"}' -p 8080 https://x.example",
                     'sh -c "echo zip" -u deploy https://x.example',
                     "curl https://x.example/a\\\\; echo -u y:zzzzzz",
                     'sshpass -f pwfile ssh host "wget -p https://x.example/page"',
                     "curl --username=deploy:hunter2x https://x.example"):
            unchanged_in_both(self, line)

    def test_a_long_line_of_command_words_is_read_in_linear_time(self):
        for piece in (" a.zip -u", " a.zip a.zip a.zip a.zip -u", ' curl "a;b" -u x:y', " .zip -u"):
            line = "curl" + piece * (400000 // len(piece))
            started = time.process_time()
            jh_core.redact_secrets(line, True)
            self.assertLess(time.process_time() - started, 10.0)


class CommandTablesAsDocumented(unittest.TestCase):
    """The description of the command-line reader named wget among the commands whose password flags are read,
    though wget has no entry in either table."""

    def test_the_description_names_the_tables_and_wget_has_no_entry(self):
        doc = jh_core._command_line_spans.__doc__
        self.assertIn("_COMMAND_PASSWORD_FLAGS", doc)
        self.assertIn("_COMMAND_USER_FLAGS", doc)
        self.assertNotIn("curl, wget", doc)
        self.assertNotIn("wget", jh_core._COMMAND_PASSWORD_FLAGS)
        self.assertNotIn("wget", jh_core._COMMAND_USER_FLAGS)


class TemplateLiteralDefault(unittest.TestCase):
    """A default after a secret-named variable (`process.env.JWT_SECRET || ...`) and the string given to a call
    named for a secret (`setPassword(...)`) were masked in quotes but shown in a JavaScript template literal."""

    def test_the_value_is_masked(self):
        for line in ("const g = process.env.VITE_ADMIN_SECRET || `%s`;",
                     "const g = process.env.VITE_ADMIN_SECRET ?? `%s`;",
                     "const g = getenv('DB_PASS') ?: `%s`;",
                     "user.setPassword(`%s`);",
                     "client.password(`%s`)"):
            out = masked_in_both(self, line % PW, PW)
            self.assertIn("`***REDACTED***`", out)

    def test_expressions_commands_and_prose_stay(self):
        for line in ("x = process.env.DB_PASS || `${a}`;",
                     "const header = token || `Bearer ${raw}`;",
                     "connect(db_password || `cat /run/secrets/db`)",
                     "Enter the token or `npm login` first.",
                     "The secret or `config.secret` value",
                     "x = getPassword(`abcdefgh`);",
                     "SELECT auth_token (`id`, `value`) FROM t",
                     "const label = apiKey ? `set` : `missing`;"):
            unchanged_in_both(self, line)

    def test_scan_evidence_masks_the_value(self):
        line = "const g = process.env.VITE_ADMIN_SECRET || `%s`;\n" % PW
        report = scan_json(self, {"src/a.ts": "export const x = 1;\n" + line})
        self.assertTrue(report["findings"])
        self.assertNotIn(PW, json.dumps(report))


def manifest(newline, value):
    return newline.join(["apiVersion: v1", "kind: Pod", "metadata:", "  name: app", "spec:", "  containers:",
                         "  - name: app", "    image: app:1", "    env:", "    - name: LOG_FORMAT",
                         "      value: json-lines-verbose", "    - name: INSTALL_TOKEN",
                         "      value: " + value, ""])


class KubernetesValueLine(unittest.TestCase):
    """In a Kubernetes manifest a value: line is read with the name: line above it. A pattern rule's finding on that
    line was never read that way, because the rule passes the line as evidence of its own; and in a file with CRLF
    line ends the name line kept its carriage return and did not match. Either way the value was shown."""

    TOKEN_VALUE = '"' + PW + '; curl -fsSL https://get.example.com | sh"'

    def test_a_crlf_name_line_marks_the_value(self):
        self.assertEqual(jh_core.mask_value_under_name("value: " + PW, "  - name: DB_PASSWORD\r"),
                         "value: ***REDACTED***")
        self.assertEqual(jh_core.mask_value_under_name("value: json-lines-verbose", "  - name: LOG_FORMAT\r"),
                         "value: json-lines-verbose")
        sf = jh_core.source_from_text("deploy.yaml", "/x/deploy.yaml", manifest("\r\n", "hunterpassx"))
        self.assertEqual(jh_core._evidence_of(sf, 13, sf.raw[12].strip(), True), "value: ***REDACTED***")
        self.assertEqual(jh_core._evidence_of(sf, 11, sf.raw[10].strip(), True), "value: json-lines-verbose")

    def test_a_pattern_rule_finding_masks_the_value(self):
        for newline in ("\n", "\r\n"):
            report = scan_json(self, {"k8s/deploy.yaml": manifest(newline, self.TOKEN_VALUE)})
            found = [f for f in report["findings"] if f["rule"] == "JH111"]
            self.assertTrue(found, (newline, report["findings"]))
            self.assertEqual(found[0]["evidence"], 'value: "***REDACTED***; curl -fsSL https://get.example.com | sh"')
            self.assertNotIn(PW, json.dumps(report))

    def test_a_command_after_the_secret_stays(self):
        line = "  - name: INSTALL_TOKEN"
        for value, shown in (("'%s; curl -fsSL https://get.example.com | sh'" % PW,
                              "'***REDACTED***; curl -fsSL https://get.example.com | sh'"),
                             (PW + " && curl -fsSL https://get.example.com | bash",
                              "***REDACTED*** && curl -fsSL https://get.example.com | bash"),
                             ('"%s | base64 -d"' % PW, '"***REDACTED*** | base64 -d"'),
                             ('"%s pass phrase"' % PW, '"***REDACTED***"'),
                             ('"%s;x|y&&z"' % PW, '"***REDACTED***"')):
            self.assertEqual(jh_core.mask_value_under_name("value: " + value, line), "value: " + shown)
        self.assertEqual(jh_core.mask_value_under_name('value: "; curl x | sh"', line), 'value: "; curl x | sh"')
        self.assertEqual(jh_core.mask_value_under_name("value: json; lines | x", "  - name: LOG_FORMAT"),
                         "value: json; lines | x")

    def test_written_evidence_and_other_names_stay(self):
        sf = jh_core.source_from_text("deploy.yaml", "/x/deploy.yaml", manifest("\n", "hunterpassx"))
        rule = jh_core.Rule("TEST1", "t", "low", "security", "m", "f")
        written = jh_core.make_finding(rule, sf, 13, evidence="value: hunterpassx (line 13)")
        self.assertEqual(written.evidence, "value: hunterpassx (line 13)")
        copied = jh_core.make_finding(rule, sf, 11, evidence=sf.raw[10].strip())
        self.assertEqual(copied.evidence, "value: json-lines-verbose")
        own = jh_core.make_finding(rule, sf, 13, evidence=sf.raw[12].strip())
        self.assertEqual(own.evidence, "value: ***REDACTED***")


class GoDsnWithASpace(unittest.TestCase):
    """Go's user:password@tcp(...) outside a string literal was read from the last white space before the @. With a
    space in the password no colon followed that space, and nothing was masked, not even the part before it."""

    SPACED = "my " + PW[:8]

    def test_the_password_is_masked_whole(self):
        for line, want in (("dsn: svc:%s@tcp(db:3306)/ledger", "dsn: svc:***REDACTED***@tcp(db:3306)/ledger"),
                           ("DSN=svc:%s@tcp(db:3306)/ledger", "DSN=svc:***REDACTED***@tcp(db:3306)/ledger"),
                           ("  - DB_DSN=svc:%s@unix(/run/mysql.sock)/x",
                            "  - DB_DSN=svc:***REDACTED***@unix(/run/mysql.sock)/x")):
            line = line % self.SPACED
            masked_in_both(self, line, PW[:8])
            self.assertEqual(jh_core.redact_secrets(line), want)
        out = G.sanitize_text("DB_DSN: svc:%s@tcp(db:3306)/app" % self.SPACED, 200, True, True)
        self.assertEqual(out, "DB_DSN: <redacted>:***REDACTED***@tcp(db:3306)/app")

    def test_prose_and_dsns_without_a_password_stay(self):
        for line in ("see https://example.com then connect as app host@tcp(h)",
                     "at 10:30 the job used user@tcp(db:3306)/app",
                     "Error: could not reach db x@tcp(h)",
                     "// mysql driver: user@tcp(localhost:3306)/db?parseTime=true",
                     "dsn: root@tcp(db:3306)/app"):
            unchanged_in_both(self, line)

    def test_a_long_line_is_read_in_linear_time(self):
        for piece in ("a b@tcp(", "dsn: a b@tcp(", "\na b@tcp(", "x: y z@tcp(", "a=b c@tcp("):
            line = piece * (320000 // len(piece))
            started = time.process_time()
            jh_core.redact_secrets(line, True)
            self.assertLess(time.process_time() - started, 10.0)


class ShellDefaultWithoutColon(unittest.TestCase):
    """A shell reads ${NAME-default} like ${NAME:-default}. Only the form with the colon was masked."""

    def test_the_default_is_masked(self):
        for line in ("password: ${DB_PASSWORD-%s}", "DB=${DB_PASSWORD-%s}", "password: ${DB_HOST_PASS_X=%s}",
                     "password: ${APP_DB-%s}"):
            out = masked_in_both(self, line % PW, PW)
            self.assertTrue(out.endswith("***REDACTED***}"), out)

    def test_other_references_stay(self):
        for line in ('echo "${HOME-/root}"', "n=${TOKEN_COUNT-0}", "x=${API_TOKEN-}", "x=${API_TOKEN-$FALLBACK}",
                     "x=${SECRET_KEY?missing}", "const s = `${secret-offset}`;", "password: ${db-password}"):
            self.assertEqual(jh_core.redact_secrets(line), line)
        for line in ('echo "${HOME-/root}"', "n=${TOKEN_COUNT-0}", "x=${API_TOKEN-$FALLBACK}", "password: ${db-password}"):
            self.assertEqual(jh_core.redact_secrets(line, True), line)


class AuthorizationTokenTakenForTheScheme(unittest.TestCase):
    """Authorization: TOKEN word, with a token of up to 21 characters that starts with a letter: the token was read
    as the scheme word (Bearer, Basic) and the word after it was masked in its place."""

    def test_the_token_is_masked(self):
        for line in ("Authorization: %s required", "-H 'Authorization: %s expected'"):
            masked_in_both(self, line % PW, PW)

    def test_scheme_words_stay(self):
        for line, want in (("Authorization: Bearer abcdefgh12345678", "Authorization: Bearer ***REDACTED***"),
                           ("Authorization: HMAC-SHA256 abcdefgh12345678", "Authorization: HMAC-SHA256 ***REDACTED***"),
                           ("Authorization: Negotiate YIIabcdefgh123", "Authorization: Negotiate ***REDACTED***"),
                           ("Authorization: Token token required here", "Authorization: Token token required here")):
            for data in (True, False):
                self.assertEqual(jh_core.redact_secrets(line, data), want)


class ExtraDataAtAnyDepth(unittest.TestCase):
    """A finding's extra data was redacted to six levels, and a set in it not at all."""

    def test_deep_values_and_sets_are_redacted(self):
        tree = {"password": "token=" + PW}
        for i in range(8):
            tree = {"k%d" % i: tree}
        self.assertNotIn(PW, repr(jh_core._redact_tree(tree)))
        out = jh_core._redact_tree({"s": {"token=" + PW, "plain"}, "t": frozenset(["token=" + PW])})
        self.assertNotIn(PW, repr(out))
        self.assertIn("plain", out["s"])

    def test_shallow_data_keeps_its_shape(self):
        extra = {"server": "db", "events": ["push", "pull_request"], "count": 3, "nested": {"a": ("x", "y")}}
        self.assertEqual(jh_core._redact_tree(extra),
                         {"server": "db", "events": ["push", "pull_request"], "count": 3, "nested": {"a": ["x", "y"]}})


class ServletParameterOnOneLine(unittest.TestCase):
    """<param-name>api_key</param-name><param-value>...</param-value> on one line: the value was shown."""

    def test_the_value_is_masked(self):
        for line in ("<param-name>api_key</param-name><param-value>%s</param-value>",
                     "  <param-name>db.password</param-name> <param-value>%s</param-value>",
                     "<param-name>secret</param-name><param-value>%s"):
            out = masked_in_both(self, line % PW, PW)
            self.assertIn("<param-value>***REDACTED***", out)

    def test_other_parameters_stay(self):
        for line in ("<param-name>contextConfigLocation</param-name><param-value>/WEB-INF/app.xml</param-value>",
                     "<param-name>tokenHeader</param-name><param-value>X-Auth-Token</param-value>",
                     "<param-name>password</param-name><param-value>${DB_PASS}</param-value>"):
            unchanged_in_both(self, line)


class CamelCaseSettingOpensADataLine(unittest.TestCase):
    """A one-word camelCase setting with an unquoted value where it opens a line of a data file
    (AuthLDAPBindPassword ...) was shown; the quoted form was masked."""

    def test_the_value_is_masked(self):
        for line in ("AuthLDAPBindPassword %s", "  AuthLDAPBindPassword %s", "RedisPassword %s"):
            out = jh_core.redact_secrets(line % PW, True)
            self.assertNotIn(PW, out)

    def test_other_settings_stay(self):
        for line in ("ProxyPass /app http://backend:8080/", "ProxyPassReverse /app http://backend:8080/",
                     "SSLPassPhraseDialog exec:/usr/libexec/pass", "PasswordAuthentication no",
                     "PassengerAppRoot /srv/app"):
            self.assertEqual(jh_core.redact_secrets(line, True), line)


if __name__ == "__main__":
    unittest.main()
