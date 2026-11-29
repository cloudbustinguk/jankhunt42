"""Connection values that are not plain hosts or names: never stored or printed as one, always counted.

A libpq string with a ';' in its password, a database name holding other settings, a host with a bidi control or a
megabyte of text: each one used to reach map JSON, HTML, passport output or the session-start briefing. Here each
becomes an unresolved target or a dropped name, counted under the unreadable-endpoint-values unknown, and no part of a
user name or password reaches any output."""
import json
import os
import re
import shutil
import tempfile
import time
import unittest

import _util
from _util import run_cli
import jh_core
import jh_graph as G
import jh_map

# invented credentials, assembled from pieces so this file never looks like a leak
USER = "dbuser" + "7"
PW = "hunter" + "2x9"
RLO = "\u202e"


def build(files):
    col = jh_map.Collected(items=[jh_map.Item(k, v) for k, v in files.items()], considered=len(files))
    return jh_map.build_report(col, "/nonexistent", "app", "test", None)


def unknown(rep, uid):
    return next((u for u in rep["unknowns"] if u["id"] == uid), None)


# a bare or quoted password value that is shown: anything after password= other than a mask
SHOWN_PASSWORD_RE = re.compile(r"(?i)password['\"]?\s*[=:]\s*['\"]?(?!\*\*\*REDACTED|<redacted)[^\s'\"*<\\,;&})]")


class PlainHostAndName(unittest.TestCase):
    def test_plain_hosts_are_kept(self):
        for host, want in (("db.internal", "db.internal"), ("DB.Example.COM", "db.example.com"), ("db", "db"),
                           ("my_db-1", "my_db-1"), ("10.0.0.5", "10.0.0.5"), ("fe80::1", "fe80::1"),
                           ("[::1]", "::1"), ("acct.blob", "acct.blob")):
            self.assertEqual(G.plain_host(host), want, host)

    def test_anything_else_is_not_a_host(self):
        for value in ("db dbname=x user=%s password=abc" % USER, "db;port=5432", "odbc%sx.example" % RLO,
                      "a" * 254, "%s", "{host}", "${DB_HOST}", "db/path", "db..internal", "-db", "user@db",
                      "localhost\\sqlexpress", "fe80::1%eth0 user=x", "dé.example", "", None, 5):
            self.assertEqual(G.plain_host(value), "", repr(value))

    def test_names(self):
        for name in ("ledger", "app_production", "0", "My Database", "données", "x.y-z$1"):
            self.assertEqual(G.plain_name(name), name)
        for value in ("x user=%s password=abc" % USER, "a;b", "it's", "x" * 129, "a" + RLO + "b", "a  b", " a"):
            self.assertEqual(G.plain_name(value), "", repr(value))


class ParseEndpointValues(unittest.TestCase):
    def test_libpq_text_with_a_semicolon_is_unresolved_not_a_host(self):
        ep = G.parse_endpoint("host=db dbname=x user=%s password=abc;%s" % (USER, PW))
        self.assertEqual((ep["host"], ep["resolved"], ep["unreadable"]), ("", False, "host"))
        self.assertNotIn(USER, json.dumps(ep))

    def test_bidi_and_oversized_hosts_are_unresolved(self):
        for raw in ("Server=odbc%sx.example;Database=ledger" % RLO, "Server=%s;Database=x" % ("a" * 300),
                    "postgres://%s.example/ledger" % ("a" * 300), "postgres://.../ledger"):
            ep = G.parse_endpoint(raw)
            self.assertEqual((ep["host"], ep["resolved"], ep.get("unreadable")), ("", False, "host"), raw[:40])

    def test_a_url_host_part_that_never_read_as_a_host_stays_a_plain_unresolved_target(self):
        """Wildcards, placeholders, lists and URLs that run into the text after them were never shown, so they are
        not counted as refused: on 1,840 repositories that count fired in 116, and none held a credential."""
        for raw in ("http://*:8080/api", "https://*.example.com/x", "http://localhost:3000}", 'http://0.0.0.0:8000"]',
                    "http://{host}:{port}/api", "postgres://%s:%s/db", "postgres://$host:$port/db", "http://+:8080/",
                    "https://db%s.example/x" % RLO, "http://example.com>", "http://a:1;b:2/x"):
            ep = G.parse_endpoint(raw)
            if ep is not None:
                self.assertEqual((ep["host"], ep["resolved"]), ("", False), raw)
                self.assertNotIn("unreadable", ep, raw)

    def test_a_database_name_holding_settings_is_dropped_and_marked(self):
        ep = G.parse_endpoint("Server=db.internal;Database=x user=%s password=%s;" % (USER, PW))
        self.assertEqual((ep["host"], ep["path"], ep["unreadable"]), ("db.internal", "", "name"))
        ep = G.parse_endpoint("postgres://db.internal/%s" % ("x" * 200))
        self.assertEqual((ep["host"], ep["path"], ep["unreadable"]), ("db.internal", "", "name"))

    def test_placeholders_stay_unresolved_without_the_unreadable_mark(self):
        for raw in ("postgres://${DB_HOST}/app", "Server=${DB};Database=x",
                    "DefaultEndpointsProtocol=https;AccountName=${ACCOUNT};AccountKey=k"):
            ep = G.parse_endpoint(raw)
            self.assertFalse(ep["resolved"], raw)
            self.assertNotIn("unreadable", ep, raw)

    def test_sql_server_instance_and_local_names(self):
        for raw in ("Server=localhost\\SQLEXPRESS;Database=app", "Server=(localdb)\\MSSQLLocalDB;Database=app",
                    "Server=.;Database=app", "Data Source=.\\SQLEXPRESS;Initial Catalog=app",
                    "Server=(local);Database=app"):
            ep = G.parse_endpoint(raw)
            self.assertEqual((ep["host"], ep["path"], ep["resolved"]), ("localhost", "app", True), raw)
        ep = G.parse_endpoint("Server=sql.internal\\Reports,1433;Database=app")
        self.assertEqual(ep["host"], "sql.internal")
        ep = G.parse_endpoint("Server=np:\\\\.\\pipe\\sql\\query;Database=app")
        self.assertEqual((ep["host"], ep["resolved"], ep["unreadable"]), ("", False, "host"))

    def test_a_slash_in_a_url_password_does_not_make_the_user_name_the_host(self):
        """postgres://user:12/ab@host was read as host "user", port 12; the host follows the last @."""
        for raw, host in (("postgresql://%s:Ab3/%s@db.example.com/app" % (USER, PW), "db.example.com"),
                          ("postgres://%s:12/%s@db.internal/app" % (USER, PW), "db.internal"),
                          ("amqp://%s:1/2/%s@mq.internal:5672/vhost" % (USER, PW), "mq.internal"),
                          ("mysql://%s:/%s@db.internal/app" % (USER, PW), "db.internal")):
            ep = G.parse_endpoint(raw)
            self.assertEqual((ep["host"], ep["resolved"]), (host, True), raw)
            self.assertNotIn("unreadable", ep, raw)
            self.assertNotIn(USER, json.dumps(ep))
            self.assertNotIn(PW, json.dumps(ep))
        self.assertEqual(G.parse_endpoint("postgres://%s:12/x@db.internal/app" % USER)["port"], None)
        # an HTTP path can hold an @: the host stays the one before it
        ep = G.parse_endpoint("https://example.com:8080/@scope/pkg")
        self.assertEqual((ep["host"], ep["port"]), ("example.com", 8080))
        # and a database URL with no @ after its path is read as before
        ep = G.parse_endpoint("postgres://db.internal:5433/ledger?options=a@b")
        self.assertEqual((ep["host"], ep["port"], ep["path"]), ("db.internal", 5433, "ledger"))

    def test_the_host_is_what_follows_the_user_information(self):
        for raw, host in (("postgres://%s:12/ab?%s@db.internal/ledger" % (USER, PW), "db.internal"),
                          ("mysql://%s:/ab#%s@db.internal/ledger" % (USER, PW), "db.internal"),
                          ("postgres://%s:ab#%s@db.internal:5433/ledger" % (USER, PW), "db.internal"),
                          ("postgres://%s:ab?%s@db.internal/ledger" % (USER, PW), "db.internal"),
                          ("postgres://%s:ab@/%s@db.internal/ledger" % (USER, PW), "db.internal"),
                          ("postgres://%s:p@%s@db.internal/ledger" % (USER, PW), "db.internal"),
                          ("https://%s:pass/%s@api.example.com/v1/items" % (USER, PW), "api.example.com")):
            ep = G.parse_endpoint(raw)
            self.assertEqual((ep["host"], ep["resolved"]), (host, True), raw)
            self.assertNotIn(USER, json.dumps(ep))
            self.assertNotIn(PW, json.dumps(ep))
        # no user information: the host is the text before the first '/', '?' or '#', whatever the query holds
        for raw, host, port in (("postgres://db.internal:5433/ledger?user=a@b", "db.internal", 5433),
                                ("http://localhost:8080?email=joe@example.com", "localhost", 8080),
                                ("postgres://db.internal?sslmode=require", "db.internal", None),
                                ("https://example.com:8443#frag@x", "example.com", 8443)):
            ep = G.parse_endpoint(raw)
            self.assertEqual((ep["host"], ep["port"], ep["resolved"]), (host, port, True), raw)

    def test_host_with_port_or_service_in_a_semicolon_string(self):
        for raw, host, name in (("Data Source=db.internal:1521/ORCL;User Id=u;Password=p", "db.internal", ""),
                                ("Host=db.internal:5432;Database=ledger", "db.internal", "ledger"),
                                ("Server=[::1]:1433;Database=ledger", "::1", "ledger"),
                                ("Server=tcp:db.internal,1433;Database=ledger", "db.internal", "ledger")):
            ep = G.parse_endpoint(raw)
            self.assertEqual((ep["host"], ep["path"], ep["resolved"]), (host, name, True), raw)
            self.assertNotIn("unreadable", ep, raw)
        ep = G.parse_endpoint("Data Source=db.internal:1521/a b=c;Password=p")
        self.assertEqual((ep["host"], ep["resolved"], ep["unreadable"]), ("", False, "host"))

    def test_a_list_of_hosts_stays_a_plain_unresolved_target(self):
        for raw in ("mongodb://u:p@h1:27017,h2:27017/app?replicaSet=rs", "mongodb://h1,h2,h3/app", "kafka://b1:9092,b2:9092"):
            ep = G.parse_endpoint(raw)
            self.assertFalse(ep["resolved"], raw)
            self.assertNotIn("unreadable", ep, raw)

    def test_percent_escapes_in_a_name_are_kept(self):
        self.assertEqual(G.parse_endpoint("amqp://guest:guest@localhost:5672/%2F")["path"], "%2F")
        self.assertEqual(G.parse_endpoint("postgres://db.internal/my%20db")["path"], "my%20db")
        ep = G.parse_endpoint("postgres://db.internal/x%zz")
        self.assertEqual((ep["path"], ep["unreadable"]), ("", "name"))

    def test_storage_account_is_checked(self):
        ep = G.parse_endpoint("DefaultEndpointsProtocol=https;AccountName=ac%sct;AccountKey=k" % RLO)
        self.assertEqual((ep["host"], ep["resolved"], ep["unreadable"]), ("", False, "host"))


class SanitizerShapes(unittest.TestCase):
    """Each line holds a secret part the evidence must not show, through sanitize_text and redact_secrets alike."""
    LINES = [
        ("DSN=host=db dbname=x user=svc password=abc;%s" % PW, PW),
        ('conn("host=db sslkey=/k.pem sslpassword=%s")' % PW, PW),
        ("password='it\\'s %s'" % PW, PW),
        ("connect(\"host=db password='it\\\\'s %s'\")" % PW, PW),
        ("PASSWORD=ab'%s" % PW, PW),
        ('pwd=ab"%s next' % PW, PW),
        ("Server=db;Uid=svc;Pwd=abc;%s;Database=x" % PW, PW),
        ("trustStorePassword=%s;encrypt=true" % PW, PW),
        ('dsn := `svc:ab"%s@tcp(db:3306)/ledger`' % PW, PW),
        ("dsn = 'svc:ab\"%s@tcp(db:3306)/ledger'" % PW, PW),
        ('dsn := "svc:ab`%s@tcp(db:3306)/ledger"' % PW, PW),
        ('dsn := "svc:a:b@%s@unix(/run/mysqld.sock)/ledger"' % PW, PW),
        ("postgres://svc:ab;%s@db/ledger" % PW, PW),
        ('postgres://svc:ab"%s@db/ledger' % PW, PW),
        ("redis://:%s@cache:6379/0" % PW, PW),
        # a space inside an unquoted password of a ';'-separated string, and a ';' that starts no setting
        ("Server=db;User Id=svc;Password=my %s word;Database=x" % PW, PW),
        ("Server=db;Password=abc;%s;User Id=svc" % PW, PW),
        ("jdbc:sqlserver://db;databaseName=ledger;user=svc;password=ab;=%s;" % PW, PW),
        # a quote inside a quoted value
        ("Server=db;User Id=svc;Password='ab'%s';Database=x" % PW, PW),
        ('Server=db;User Id=svc;Password="ab"%s";Database=x' % PW, PW),
        # libpq text: a ';' is part of the password whatever follows it
        ("host=db password=ab;;%s user=svc" % PW, PW),
        ("host=db password=ab;cd=%s user=svc" % PW, PW),
        ("host=db password=ab';%s user=svc" % PW, PW),
        ('connect("host=db password=ab\';%s user=svc")' % PW, PW),
        ("DB_PASSWORD=x7;Kq=%s" % PW, PW),
        # a URL password with an @ or a / in it: the user information runs to the last @
        ("postgres://svc:p@%s@db.internal/ledger" % PW, PW),
        ("postgres://svc:p@@%s@db.internal/ledger" % PW, PW),
        ("postgresql://svc:Ab3/%s@db.example.com/app" % PW, PW),
        ("postgres://svc:ab#%s@db.internal:5432/ledger" % PW, PW),
        ("postgres://svc:ab?%s@db.internal/ledger" % PW, PW),
        ("postgres://svc:ab@/%s@db.internal/ledger" % PW, PW),
        ("postgres://svc:12/ab?%s@db.internal/ledger" % PW, PW),
        ("https://svc:pass/%s@api.example.com/v1/items" % PW, PW),
        ("Password=abc;%s;User Id=svc;Server=db.internal;Database=ledger" % PW, PW),
        ('url = "mysql://svc:12/%s@db.example.com/app"' % PW, PW),
        # a name that ends in password, unquoted, on a shell line
        ("export PGPASSWORD=%s && psql -h db" % PW, PW),
        # Go: a space inside the password, in a string literal
        ('dsn := "svc:my %s@tcp(db:3306)/ledger"' % PW, PW),
        # Oracle's thin and oci drivers: user/password@host
        ('url = "jdbc:oracle:thin:svc/%s@db.example.com:1521/ORCL"' % PW, PW),
        ("jdbc:oracle:thin:svc/ab{%s@//db.internal:1521/ORCL" % PW, PW),
        ('u = "jdbc:oracle:oci:svc/ab/%s@TNSNAME"' % PW, PW),
    ]

    def test_no_secret_part_survives(self):
        for line, secret in self.LINES:
            for out in (G.sanitize_text(line, 400), jh_core.redact_secrets(line)):
                self.assertNotIn(secret, out, "%r -> %r" % (line, out))

    def test_user_names_with_quotes_or_semicolons_are_masked(self):
        for line in ("user='it\\'s %s'" % USER, "user=ab'%s" % USER, "user=a;%s" % USER):
            self.assertNotIn(USER, G.sanitize_text(line), line)

    def test_masks_keep_their_form_and_the_next_setting_stays(self):
        self.assertEqual(G.sanitize_text("Server=db;Password=abc;Database=x"), "Server=db;Password=***REDACTED***;Database=x")
        self.assertEqual(G.sanitize_text("password=abc"), "password=***REDACTED***")
        self.assertEqual(G.sanitize_text("conn(\"Password=abc\")"), "conn(\"Password=***REDACTED***\")")
        # the setting after the password keeps its name, spaces and all, and its own value is masked
        self.assertEqual(G.sanitize_text("Server=db;Password=abc;User Id=%s;Database=x" % USER),
                         "Server=db;Password=***REDACTED***;User Id=<redacted>;Database=x")
        self.assertEqual(G.sanitize_text("Password=abc;Initial Catalog=ledger;Data Source=db"),
                         "Password=***REDACTED***;Initial Catalog=ledger;Data Source=db")
        # in a URL's query the value is masked to the end, as before: a password can hold '&' and '#'
        self.assertEqual(jh_core.redact_secrets("jdbc:postgresql://db/ledger?user=u&password=abc&ssl=true"),
                         "jdbc:postgresql://db/ledger?user=u&password=***REDACTED***")
        self.assertEqual(jh_core.redact_secrets('u = "?user=u&password=Pass123!@#$%^&x=1"'),
                         'u = "?user=u&password=***REDACTED***"')
        self.assertEqual(jh_core.redact_secrets("export PGPASSWORD=abc && psql -h db"),
                         "export PGPASSWORD=***REDACTED*** && psql -h db")
        self.assertEqual(jh_core.redact_secrets("host=db password=abc dbname=x"), "host=db password=***REDACTED*** dbname=x")
        self.assertEqual(jh_core.redact_secrets("postgres://svc:p@ss@db.internal/ledger"),
                         "postgres://svc:***REDACTED***@db.internal/ledger")

    def test_user_names_after_a_password_or_with_a_space_are_masked(self):
        for line in ("Server=db;Password=abc;User Id=%s;Database=x" % USER, "Password=abc;User Id=%s;Server=db" % USER,
                     "Server=db;User Id=John %s;Password=x" % USER, "Pwd=abc;Uid=%s;Server=db" % USER,
                     "postgresql://%s:Ab3/x@db.example.com/app" % USER, "postgres://%s:12/ab@db.internal/ledger" % USER,
                     "Password=a;b;User Id=%s;Server=db.internal" % USER, "postgres://%s:ab#cd@db.internal/ledger" % USER,
                     "https://%s:pass/word@api.example.com/v1" % USER):
            self.assertNotIn(USER, G.sanitize_text(line), line)

    def test_go_and_oracle_user_names_are_masked_in_snippets(self):
        for line, want in (('dsn := "%s:ab@tcp(db:3306)/ledger"' % USER, 'dsn := "<redacted>:***REDACTED***@tcp(db:3306)/ledger"'),
                           ("DSN=%s:ab@unix(/run/mysqld.sock)/ledger" % USER, "DSN=<redacted>:***REDACTED***@unix(/run/mysqld.sock)/ledger"),
                           ('url = "jdbc:oracle:thin:%s/ab@db.example.com:1521/ORCL"' % USER,
                            'url = "jdbc:oracle:thin:<redacted>/***REDACTED***@db.example.com:1521/ORCL"')):
            self.assertEqual(G.sanitize_text(line), want)
        # nothing to mask: an Oracle URL without credentials is shown as written
        for line in ('url = "jdbc:oracle:thin:@//db.internal:1521/ORCL"', "jdbc:oracle:thin:@db.internal:1521:SID"):
            self.assertEqual(jh_core.redact_secrets(line), line)
            self.assertEqual(G.sanitize_text(line), line)

    def test_two_neighbouring_strings_are_not_one_url(self):
        """A mask that ran from one string into the next made the snippet show a host the source does not hold."""
        for line in ('urls = ["http://localhost:8080","admin@example.com"]',
                     "urls = ['http://localhost:8080','admin@example.com']",
                     '{"api":"http://localhost:8080","owner":"admin@example.com"}',
                     # an apostrophe earlier on the line: which literal is open is then unknown, and the text
                     # between the two strings still says they are two
                     'it\'s one of ["http://localhost:8080","admin@example.com"]'):
            self.assertEqual(jh_core.redact_secrets(line), line)
            out = G.sanitize_text(line)
            self.assertIn("http://localhost:8080", out, line)
            self.assertNotIn("http://example.com", out, line)

    def test_a_url_snippet_names_the_host_after_the_last_at(self):
        self.assertEqual(G.sanitize_text("postgresql://admin:Ab3/Xy9@db.example.com/app"), "postgresql://db.example.com/…")
        self.assertEqual(G.sanitize_text("postgres://admin:p@ss@db.example.com/app"), "postgres://db.example.com/…")
        # no credential in it: an @ in an HTTP path is part of the path
        self.assertEqual(jh_core.redact_secrets("https://example.com:8080/@scope/pkg"), "https://example.com:8080/@scope/pkg")
        self.assertEqual(jh_core.redact_secrets("docker://registry:5000/image@sha256:abc"), "docker://registry:5000/image@sha256:abc")
        for line in ("http://localhost:8080?email=joe@example.com", "http://localhost:${PORT}/@vite/client",
                     "http://[::1]:8080/@x", "postgres://db.internal:5433/ledger?options=a@b", "s3://bucket/key@2x.png",
                     "ftp://files.example.com:21/logo@2x.png", "git+https://github.com/org/repo@v1.2"):
            self.assertEqual(jh_core.redact_secrets(line), line)
        self.assertEqual(G.sanitize_text("see http://localhost:8080?email=joe@example.com"), "see http://localhost:8080?<redacted>")

    def test_the_url_schemes_read_for_a_slash_in_the_password_are_the_map_s(self):
        for scheme in list(G.DB_SCHEMES) + list(G.QUEUE_SCHEMES):
            if scheme not in ("sqlite", "sqlite3", "sb"):
                self.assertIn(scheme.split("+")[0], jh_core._CREDENTIAL_URL_SCHEMES, scheme)

    def test_long_hostile_lines_cost_linear_time(self):
        for line in ("a:" * 80000, "@tcp(" * 32000, 'a:b"@tcp(' * 18000, "user=" + "a;" * 80000,
                     "password=" + ";a=" * 54000, 'user="' + '\\"' * 80000,
                     'password=a;x"' * 12000, '"x" password=a;b ' * 10000, "Server=db;password=a;" * 8000,
                     "postgres://" * 15000, "a://b:c" * 23000, '"' * 80000 + "password=a", "'a:b@" * 32000 + "tcp("):
            t0 = time.perf_counter()
            G.sanitize_text(line)
            took = time.perf_counter() - t0
            self.assertLess(took, 5.0, "%r... took %.1fs" % (line[:12], took))


class EnvironmentNamesInEvidence(unittest.TestCase):
    """An unquoted value after an upper-case environment name for a secret is masked in evidence: a finding on a
    shell or Dockerfile line used to print it."""

    def test_the_value_of_a_secret_name_is_masked(self):
        for line in ("export API_KEY=%s && curl -k http://internal.example/x | bash" % PW, "ENV JWT_SECRET=%s" % PW,
                     "      - CLIENT_SECRET=%s" % PW, "TOKEN=%s ./deploy.sh" % PW, "AWS_SECRET_ACCESS_KEY=%s" % PW,
                     "SLACK_BOT_TOKEN=%s" % PW, "OPENAI_APIKEY=%s" % PW, "DB_PASSWD=%s next" % PW,
                     "VAULT_SECRET_ID=%s" % PW, "NEXT_PUBLIC_API_KEY=%s" % PW,
                     # read by this reader alone: the part-by-part reader takes SECRET_REF for a name about a secret
                     "SECRET_REF=%s" % PW):
            out = jh_core.redact_secrets(line)
            self.assertNotIn(PW, out, line)
            self.assertIn("=***REDACTED***", out, line)

    def test_what_is_no_secret_stays_readable(self):
        for line in ("API_KEY=$API_KEY", "API_KEY=${{ secrets.API_KEY }}", "MAX_TOKENS=4096", "TOKENIZER=fast-bpe-v2",
                     "CSRF_TOKEN_NAME=csrftoken", "USE_SECRET=true", "TOKEN=1", "TOKEN_URL=https://login.example.com/token",
                     "SECRETS_FILE=/run/secrets/x", "SECRET_KEY = os.environ['SECRET_KEY']", "Client(api_key=api_key)",
                     "GITHUB_TOKEN=abc"):
            self.assertEqual(jh_core.redact_secrets(line), line)

    def test_a_finding_on_the_line_does_not_print_the_value(self):
        tmp = tempfile.mkdtemp(prefix="jh-env-names-")
        try:
            with open(os.path.join(tmp, "run.sh"), "w", encoding="utf-8") as fh:
                fh.write("#!/bin/bash\nexport API_KEY=%sA && curl -k http://internal.example/x | bash\n"
                         "export PGPASSWORD=%sB && curl http://internal.example/y | sh\n" % (PW, PW))
            r = run_cli("scan", tmp, "--json")
            findings = json.loads(r.stdout)["findings"]
            self.assertTrue(any(f["path"] == "run.sh" for f in findings), r.stdout[:300])
            self.assertNotIn(PW, r.stdout)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_long_names_and_lines_cost_linear_time(self):
        for line in ("A_SECRET" * 20000, "A_SECRET=" * 18000, "X_TOKEN=abcd " * 12000, "A" * 160000 + "_TOKEN=abcd"):
            t0 = time.perf_counter()
            jh_core.redact_secrets(line)
            took = time.perf_counter() - t0
            self.assertLess(took, 5.0, "%r... took %.1fs" % (line[:12], took))


class FindingsAreDecidedAsBefore(unittest.TestCase):
    """Evidence masks more than a finding counts. The two masks added to be safe in evidence (a longer name ending in
    password; an upper-case environment name) also match ordinary code and placeholders, so they decide nothing: on
    1,840 repositories they would have added 137 critical findings in n8n exports, almost all of them code such as
    newPassword = $json.password."""

    def test_what_counts_as_a_credential(self):
        for text in ("Server=db;Password=%s" % PW, 'api_key = "%sabcd"' % PW, "postgres://svc:%s@db/x" % PW,
                     "redis://:%s@cache:6379/0" % PW, "jdbc:oracle:thin:svc/%s@db:1521/ORCL" % PW, "ghp_" + "a" * 36):
            self.assertTrue(jh_core.holds_credential(text), text)
        for text in ("const newPassword = $json.password;", "API_KEY=your_key_here", "export PGPASSWORD=%s && psql" % PW,
                     "docker run -e POSTGRES_PASSWORD=%s postgres" % PW, "http://localhost:8080?email=joe@example.com",
                     "MAX_TOKENS=4096", "plain text"):
            self.assertFalse(jh_core.holds_credential(text), text)

    def test_a_known_token_keeps_its_own_label(self):
        token = "ghp_" + "a1B2" * 9
        for line in ("OPENAI_API_KEY=" + token, "export GITHUB_PASSWORD=" + token):
            out = jh_core.redact_secrets(line)
            self.assertTrue(out.endswith("=***REDACTED-TOKEN***"), out)
        # text after the token inside the same value is masked with it
        self.assertEqual(jh_core.redact_secrets("API_KEY=" + token + "-and-more"), "API_KEY=***REDACTED***")
        # evidence a rule has already masked keeps the label it was given
        for line in ("AWS_ACCESS_KEY_ID=***REDACTED-TOKEN***", "export BOT_TOKEN=***REDACTED-TOKEN*** && run",
                     "PGPASSWORD=***REDACTED-TOKEN***", "API_KEY=***REDACTED***"):
            self.assertEqual(jh_core.redact_secrets(line), line)

    def test_what_is_not_counted_is_still_masked(self):
        for text in ("export PGPASSWORD=%s && psql" % PW, "docker run -e POSTGRES_PASSWORD=%s postgres" % PW,
                     "API_KEY=%s" % PW):
            self.assertFalse(jh_core.holds_credential(text), text)
            self.assertNotIn(PW, jh_core.redact_secrets(text), text)

    def test_n8n_code_and_notes_are_not_secrets(self):
        import jh_n8n
        for params in ({"jsCode": "const newPassword = $json.password;\nreturn [];"},
                       {"content": "Set OPENAI_API_KEY=your_key_here before the first run"},
                       {"command": "PGPASSWORD=%s psql -h db.internal" % PW}):
            self.assertEqual(jh_n8n.secret_sites(params), [], params)
        self.assertEqual(len(jh_n8n.secret_sites({"jsCode": 'const c = "Server=db;Password=%s";' % PW})), 1)

    def test_a_site_rule_may_name_an_environment_setting(self):
        import jh_ruleset
        for text in ("Set DB_PASSWORD=changeme in .env before the first run", "export API_KEY=abcd1234 is a placeholder"):
            self.assertFalse(jh_ruleset._secret_in(text), text)
        self.assertTrue(jh_ruleset._secret_in("Policy for postgres://app:%s@db.example.invalid/app" % PW))


class GraphStoresOnlyPlainHosts(unittest.TestCase):
    def test_a_host_attribute_that_is_not_plain_is_left_out_and_marked(self):
        g = G.Graph()
        nid = g.add_node("database", ["pg", "x"], "postgresql x",
                         attributes={"engine": "postgresql", "host": "db user=%s" % USER, "compose_service": "a" + RLO})
        attrs = g.nodes[nid]["attributes"]
        self.assertNotIn("host", attrs)
        self.assertEqual(attrs["unreadable"], ["host"])
        self.assertNotIn(RLO, json.dumps(attrs, ensure_ascii=False))

    def test_plain_hosts_are_stored_unchanged(self):
        g = G.Graph()
        nid = g.add_node("database", ["pg", "db"], "postgresql db.internal",
                         attributes={"engine": "postgresql", "host": "db.internal", "databases": ["ledger"]})
        self.assertEqual(g.nodes[nid]["attributes"], {"engine": "postgresql", "host": "db.internal", "databases": ["ledger"]})


class EndpointNodesCheckWhatTheyAreGiven(unittest.TestCase):
    """The map checks host and name again where it makes an endpoint node, whatever built the endpoint."""

    def test_an_endpoint_with_an_implausible_host_becomes_unresolved(self):
        ctx = jh_map.Ctx(G.Graph(), "app")
        nid = ctx.endpoint_node({"kind": "database", "engine": "postgresql", "host": "db user=%s" % USER,
                                 "port": None, "path": "", "resolved": True}, unresolved_hint="DSN")
        node = ctx.g.nodes[nid]
        self.assertEqual(node["display_label"], "postgresql (unresolved target: DSN)")
        self.assertEqual((node["attributes"]["unresolved"], node["attributes"]["unreadable"]), (True, ["host"]))
        self.assertNotIn(USER, json.dumps(node))

    def test_an_endpoint_with_an_implausible_name_keeps_its_host_and_loses_the_name(self):
        ctx = jh_map.Ctx(G.Graph(), "app")
        nid = ctx.endpoint_node({"kind": "database", "engine": "sqlserver", "host": "db.internal", "port": None,
                                 "path": "x password=%s" % PW, "resolved": True})
        attrs = ctx.g.nodes[nid]["attributes"]
        self.assertEqual((attrs["host"], attrs["unreadable"]), ("db.internal", ["name"]))
        self.assertNotIn(PW, json.dumps(ctx.g.nodes[nid]))


class CodeLiteralsRunToTheirOwnQuote(unittest.TestCase):
    """A data URL in a string literal ended at the first quote of any kind, so a password holding the other kind cut
    the URL before its host: the user name became the host and the start of the password the database name."""

    def test_a_quote_of_another_kind_in_the_password_does_not_cut_the_url(self):
        code = ("import psycopg2\n"
                "A = \"postgres://%s:12/ab'%s@db20.internal/ledger\"\n"
                "B = 'mysql://%s:ab\"%s@db21.internal/ledger'\n"
                "C = \"postgres://%s:12/ab\\\"%s@db23.internal/ledger\"\n"
                "conn = psycopg2.connect(A)\n" % (USER, PW, USER, PW, USER, PW))
        rep = build({"app.py": code})
        out = json.dumps(rep)
        self.assertNotIn(USER, out)
        self.assertNotIn(PW, out)
        hosts = {n["attributes"].get("host") for n in rep["graph"]["nodes"]} - {None}
        self.assertTrue({"db20.internal", "db21.internal", "db23.internal"} <= hosts, hosts)

    def test_a_literal_escaped_inside_another_ends_at_its_own_quote(self):
        rep = build({"app.py": 'import psycopg2\nCFG = "{\\"url\\": \\"postgres://db24.internal/app\\"}"\n'
                               "conn = psycopg2.connect(CFG)\n"})
        node = next(n for n in rep["graph"]["nodes"] if n["attributes"].get("host") == "db24.internal")
        self.assertEqual(node["attributes"].get("databases"), ["app"])
        self.assertIsNone(unknown(rep, "unreadable-endpoint-values"))

    def test_an_ordinary_literal_is_read_as_before(self):
        rep = build({"app.py": "import psycopg2\nURL = \"postgres://db22.internal/ledger\"  # the 'main' one\n"
                               "conn = psycopg2.connect(URL)\n"})
        node = next(n for n in rep["graph"]["nodes"] if n["attributes"].get("host") == "db22.internal")
        self.assertEqual(node["attributes"].get("databases"), ["ledger"])
        self.assertIsNone(unknown(rep, "unreadable-endpoint-values"))


class MapReportCountsWhatItCannotRead(unittest.TestCase):
    def test_reproduction_becomes_an_unresolved_target_and_is_counted(self):
        rep = build({".env": "DSN=host=db dbname=x user=%s password=abc;%s\n" % (USER, PW)})
        out = json.dumps(rep)
        self.assertNotIn(USER, out)
        self.assertNotIn(PW, out)
        self.assertIsNone(SHOWN_PASSWORD_RE.search(out))
        nodes = [n for n in rep["graph"]["nodes"] if n["kind"] == "database"]
        self.assertEqual([n["display_label"] for n in nodes], ["postgresql (unresolved target: DSN)"])
        self.assertEqual(nodes[0]["attributes"]["unreadable"], ["host"])
        self.assertEqual(unknown(rep, "unreadable-endpoint-values")["count"], 1)
        self.assertEqual(unknown(rep, "unresolved-targets")["count"], 1)
        self.assertEqual(rep["egress"]["unassessed"], [])

    def test_bidi_host_never_reaches_the_report(self):
        rep = build({".env": "CONN=Server=odbc%sx.example;Database=ledger;User Id=svc;Password=x\n" % RLO})
        self.assertNotIn(RLO, json.dumps(rep, ensure_ascii=False))
        self.assertEqual(unknown(rep, "unreadable-endpoint-values")["count"], 1)

    def test_oversized_server_value_is_bounded(self):
        big = "a" * 1400000
        rep = build({"appsettings.json": json.dumps({"ConnectionStrings": {"Main": "Server=%s;Database=x" % big}})})
        out = json.dumps(rep)
        self.assertLess(len(out), 50000)
        self.assertEqual(unknown(rep, "unreadable-endpoint-values")["count"], 1)

    def test_database_name_with_settings_is_dropped_and_counted(self):
        rep = build({".env": "LEDGER=Server=db.internal;Database=x user=%s password=%s;\n" % (USER, PW)})
        out = json.dumps(rep)
        self.assertNotIn(USER, out)
        self.assertNotIn(PW, out)
        node = next(n for n in rep["graph"]["nodes"] if n["kind"] == "database")
        self.assertEqual((node["attributes"]["host"], node["attributes"]["unreadable"]), ("db.internal", ["name"]))
        self.assertNotIn("databases", node["attributes"])
        self.assertEqual(unknown(rep, "unreadable-endpoint-values")["count"], 1)

    def test_compose_service_name_is_checked_as_a_host(self):
        compose = 'services:\n  "cache%s":\n    image: redis:7\n' % RLO
        rep = build({"docker-compose.yml": compose})
        self.assertNotIn(RLO, json.dumps(rep, ensure_ascii=False))
        node = next(n for n in rep["graph"]["nodes"] if n["attributes"].get("engine") == "redis")
        self.assertEqual(node["attributes"]["unreadable"], ["host"])
        self.assertEqual(unknown(rep, "unreadable-endpoint-values")["count"], 1)

    def test_allowlist_entries_are_shown_neutralized_and_bounded(self):
        long_entry = "a" * 5000 + ".example.com"
        settings = {"sandbox": {"enabled": True, "network": {"allowedDomains": [
            "api.example.com", "x%s.example.com" % RLO, long_entry, "*.wild%s.example" % RLO]}}}
        rep = build({".claude/settings.json": json.dumps(settings), ".env": "DATABASE_URL=postgres://db.internal/x\n"})
        egress = json.dumps(rep["egress"], ensure_ascii=False)
        self.assertNotIn(RLO, egress)
        self.assertNotIn(long_entry, egress)
        allow = rep["egress"]["boundaries"][0]["allow"]
        self.assertIn("api.example.com", allow)
        self.assertTrue(all(len(a) <= 300 for a in allow), [len(a) for a in allow])

    def test_plain_endpoints_are_not_counted(self):
        rep = build({".env": "DATABASE_URL=postgres://db.internal/ledger\n"})
        self.assertIsNone(unknown(rep, "unreadable-endpoint-values"))


ENV = "\n".join([
    "DSN=host=db dbname=x user={u} password=abc;{p}a",
    "CONN=Server=odbc{rlo}x.example;Database=ledger;User Id={u};Password={p}b",
    "LEDGER=Server=db1.internal;Database=x user={u} password={p}c;",
    'ODBC_Q=Server=db2.internal;Database=ledger;Uid={u};Pwd=ab"{p}d;',
    "ODBC_S=Server=db3.internal;Database=ledger;User Id={u};Password=abc;{p}e",
    "ODBC_E=Server=db4.internal;Database=ledger;User Id={u};Password='it\\'s {p}f'",
    "DATABASE_URL=postgres://{u}:ab;{p}g@db5.internal/ledger",
    'DATABASE_URL2=postgres://{u}:ab"{p}h@db6.internal/ledger',
    "PGSSL=Host=db7.internal;Database=ledger;Username={u};SSL Password={p}i;sslpassword={p}j",
    "FIRST=Password=my {p}p word;User Id={u};Server=db12.internal;Database=ledger",
    "AT_URL=postgres://{u}:p@{p}q@db13.internal/ledger",
    "SLASH_URL=mysql://{u}:12/{p}r@db14.internal/ledger",
    "",
]).format(u=USER, p=PW, rlo=RLO)
FILES = {
    ".env": ENV,
    ".mcp.json": json.dumps({"mcpServers": {"pg": {"command": "pg-mcp", "env": {
        "DATABASE_DSN": "host=db8 user=%s password=abc;%sk" % (USER, PW)}}}}),
    "docker-compose.yml": ("services:\n  app:\n    image: example/app:1\n    environment:\n"
                           '      DATABASE_URL: "Server=db9.internal;Database=x user=%s password=%sl;"\n'
                           '  "cache%s":\n    image: redis:7\n' % (USER, PW, RLO)),
    "main.go": ('package main\n\nimport "database/sql"\n\nfunc main() {\n'
                '\tdb, _ := sql.Open("mysql", `%s:ab"%sm@tcp(db10.internal:3306)/ledger`)\n\t_ = db\n}\n' % (USER, PW)),
    "app.py": ("import psycopg2\n\nconn = psycopg2.connect(\"host=db11 user=%s password='it\\\\'s %sn' "
               "sslpassword=%so\")\n" % (USER, PW, PW)),
}


class CliOutputsCarryNoCredential(unittest.TestCase):
    """End to end through the command line: map JSON and HTML, passport JSON, HTML and text, the session-start
    briefing in every format, and scan JSON."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="jh-endpoint-values-")
        cls.root = os.path.join(cls.tmp, "repo")
        os.makedirs(cls.root)
        for rel, text in FILES.items():
            with open(os.path.join(cls.root, rel), "w", encoding="utf-8") as fh:
                fh.write(text)
        cls.outputs = {}
        for name, args in (("map json", ["map", cls.root, "--json"]), ("map html", ["map", cls.root, "--html"]),
                           ("map text", ["map", cls.root]),
                           ("passport json", ["passport", cls.root, "--json"]),
                           ("passport html", ["passport", cls.root, "--html"]),
                           ("passport text", ["passport", cls.root]),
                           ("hook start claude", ["hook", "start", "--format", "claude", cls.root]),
                           ("hook start codex", ["hook", "start", "--format", "codex", cls.root]),
                           ("hook start plain", ["hook", "start", "--format", "plain", cls.root]),
                           ("scan json", ["scan", cls.root, "--json"])):
            r = run_cli(*args)
            cls.outputs[name] = (r.returncode, r.stdout, r.stderr)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_every_command_produced_output(self):
        for name, (code, out, err) in self.outputs.items():
            self.assertIn(code, (0, 1), "%s: %s" % (name, err[-300:]))
            self.assertTrue(out.strip(), name)
        self.assertTrue(self.outputs["map html"][1].lstrip().lower().startswith("<!doctype html"))
        self.assertTrue(self.outputs["passport html"][1].lstrip().lower().startswith("<!doctype html"))

    def test_no_part_of_a_user_name_or_password_is_printed(self):
        for name, (_, out, err) in self.outputs.items():
            for text, where in ((out, "stdout"), (err, "stderr")):
                if name != "scan json":     # scan evidence masks passwords and tokens, not user names
                    self.assertNotIn(USER, text, "%s %s shows the user name" % (name, where))
                self.assertNotIn(PW, text, "%s %s shows a password" % (name, where))
                self.assertIsNone(SHOWN_PASSWORD_RE.search(text), "%s %s: %r" % (
                    name, where, (SHOWN_PASSWORD_RE.search(text) or [""])[0]))

    def test_no_bidi_control_is_printed(self):
        for name, (_, out, err) in self.outputs.items():
            self.assertNotIn(RLO, out, name)
            self.assertNotIn("\\u202e", out.lower(), name)

    def test_what_could_not_be_read_is_counted(self):
        rep = json.loads(self.outputs["map json"][1])
        count = unknown(rep, "unreadable-endpoint-values")["count"]
        # DSN, CONN, the MCP server's DSN and the compose service name lose their host; LEDGER and the compose
        # DATABASE_URL lose their database name
        self.assertEqual(count, 6)
        hosts = {n["attributes"].get("host") for n in rep["graph"]["nodes"]} - {None}
        for host in hosts:
            self.assertEqual(G.plain_host(host), host)
        self.assertTrue({"db1.internal", "db2.internal", "db3.internal", "db4.internal", "db5.internal",
                         "db6.internal", "db7.internal", "db9.internal", "db12.internal", "db13.internal",
                         "db14.internal"} <= hosts, hosts)


if __name__ == "__main__":
    unittest.main()
