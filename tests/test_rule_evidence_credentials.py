"""Credentials shown in report text, and connection-string passwords that were missed (4.23.1 and 4.23.2): a webhook
token in a Copilot Studio topic's URL path (JH151), a one-line key file (JH401), rule text in a site ruleset, and a
URL password with an empty user name or with '@' or '/' in it (JH101, JH706, JH401). Every value here is invented
and built from pieces, so no file in the repository holds a value shaped like a real one."""
import json
import os
import shutil
import tempfile
import time
import unittest

import _util  # noqa: F401  (puts scripts/ on the path)
from _util import run_cli
import jh_agent
import jh_powerplatform as P
import jh_ruleset
from jh_core import source_from_text
from jh_rules import ScanOptions, scan_sources

FORMATS = ((), ("--json",), ("--sarif",), ("--md",), ("--html",))


def scan(files, ids):
    sources = [source_from_text(p, "/fixture/" + p, t) for p, t in files.items()]
    return scan_sources([s for s in sources if s], ScanOptions(rule_ids=ids)).findings


def write_tree(files):
    root = tempfile.mkdtemp(prefix="jh-rr-")
    for rel, text in files.items():
        path = os.path.join(root, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as fh:
            fh.write(text)
    return root


class WebhookTokenInATopicUrl(unittest.TestCase):
    """JH151 showed the URL path, and a Slack webhook over http or on a port is not masked by the token masks."""
    SECRET = "Zq8xT2mN4pR7" + "vW1yB6cD9fH3"
    COMP = "src/botcomponents/cr123_helpdesk.topic.Orders/data"

    def topic(self, url):
        return ("kind: AdaptiveDialog\nbeginDialog:\n  kind: OnRecognizedIntent\n  id: main\n  actions:\n"
                "    - kind: HttpRequestAction\n      id: call\n      method: Post\n      url: %s\n" % url)

    def hit(self, url):
        hits = [f for f in scan({self.COMP: self.topic(url)}, {"JH151"}) if f.rule == "JH151"]
        self.assertEqual(len(hits), 1, url)
        return hits[0]

    def test_the_token_in_the_path_is_masked(self):
        for base in ("http://hooks.slack.com", "https://hooks.slack.com:8443"):
            hit = self.hit(base + "/services/T0AB1CD2E/B0FG3HI4J/" + self.SECRET)
            self.assertNotIn(self.SECRET, hit.evidence + hit.message)
            self.assertEqual(hit.evidence, "url: %s/services/T0AB1CD2E/B0FG3HI4J/***REDACTED***" % base)
            self.assertEqual(hit.severity, "major")

    def test_an_ordinary_path_is_shown_as_written(self):
        self.assertEqual(self.hit("http://api.example.invalid/api/v1/orders").evidence,
                         "url: http://api.example.invalid/api/v1/orders")
        for path in ("/api/v1/orders", "/sites/x/_api/web", "/v1.0/me", "/api/webhooks/123456789012345678/x"):
            self.assertEqual(P._shown_path(path), path)


class UnpinnedMcpPackageUrl(unittest.TestCase):
    """JH705 names the package an MCP server starts. A package given as a URL with a password was printed with it:
    the package is cut at its '@', and what is left no longer reads as a URL with a password."""
    SECRET = "Zq7x" + "K2mPw9" + "Lr4TnB"

    def servers(self, *args):
        return json.dumps({"mcpServers": {"internal": {"command": "npx", "args": ["-y"] + list(args)}}})

    def hit(self, *args):
        hits = [f for f in scan({".cursor/mcp.json": self.servers(*args)}, {"JH705"}) if f.rule == "JH705"]
        self.assertEqual(len(hits), 1, args)
        return hits[0]

    def test_a_url_password_is_not_printed(self):
        for package in ("git+https://deploy:%s@git.example.com/team/mcp-tools.git" % self.SECRET,
                        "git+https://%s@git.example.com/team/mcp-tools.git" % (self.SECRET + "9x"),
                        "https://deploy:%s@npm.example.com/mcp-tools/-/mcp-tools-1.2.3.tgz" % self.SECRET):
            hit = self.hit(package)
            self.assertNotIn(self.SECRET, hit.message + json.dumps(hit.extra), package[:20])
            self.assertIn("example.com", hit.message)

    def test_the_whole_scan_prints_it_nowhere(self):
        root = write_tree({".cursor/mcp.json": self.servers(
            "git+https://deploy:%s@git.example.com/team/mcp-tools.git" % self.SECRET)})
        try:
            for fmt in FORMATS:
                r = run_cli("scan", root, *fmt)
                self.assertIn("JH705", r.stdout, fmt)
                self.assertNotIn(self.SECRET, r.stdout + r.stderr, fmt)
        finally:
            shutil.rmtree(root, ignore_errors=True)

    def test_an_ordinary_package_is_named_as_before(self):
        self.assertIn("`npx @acme/mcp-server`", self.hit("@acme/mcp-server").message)
        self.assertIn("`npx mcp-tools`", self.hit("mcp-tools@latest").message)
        # a plain user name is no credential: the package is cut at its '@' as it always was
        self.assertIn("`npx git+ssh://git`", self.hit("git+ssh://git@git.example.com/team/mcp-tools.git").message)


class OneLineKeyFile(unittest.TestCase):
    """JH401 quoted line 1 of a key file, and a key with no PEM header has nothing on its line that marks it."""
    HEX = "5f1c0e9b" + "7a3d4c2e" + "8f6a1b0d9c7e5f3a"
    WG = "qK7vX2mN9pL4" + "wR8tY1uI6oP3" + "aS5dF0gHjZ2xC4vB6nM="
    FERNET = "Zm9vYmFyQmF6" + "UXV4MTIzNDU2" + "Nzg5MGFiY2RlZg=="
    BODY = "MIIEvQIBADAN" + "BgkqhkiG9w0B" * 8

    def test_the_key_is_not_shown(self):
        files = {"config/master.key": self.HEX + "\n", "wg/wg0.key": self.WG + "\n", "app/fernet.key": self.FERNET + "\n"}
        hits = scan(files, {"JH401"})
        self.assertEqual(sorted((f.path, f.severity) for f in hits),
                         [("app/fernet.key", "major"), ("config/master.key", "major"), ("wg/wg0.key", "major")])
        for f in hits:
            self.assertEqual(f.evidence, "(key file: content not shown)")

    def test_a_one_line_pem_shows_its_header_only(self):
        text = "-----BEGIN PRIVATE KEY-----" + self.BODY + "-----END PRIVATE KEY-----\n"
        hits = scan({"tls/server.key": text}, {"JH401"})
        self.assertEqual([f.evidence for f in hits], ["-----BEGIN PRIVATE KEY-----"])

    def test_a_header_on_its_own_line_and_an_env_line_are_shown_as_before(self):
        text = "-----BEGIN RSA PRIVATE KEY-----\n" + self.BODY + "\n-----END RSA PRIVATE KEY-----\n"
        self.assertEqual([f.evidence for f in scan({"tls/server.pem": text}, {"JH401"})],
                         ["-----BEGIN RSA PRIVATE KEY-----"])
        env = scan({".env": "SESSION_SECRET=" + self.FERNET + "\n"}, {"JH401"})
        self.assertEqual([f.evidence for f in env], ["SESSION_SECRET=***REDACTED***"])

    def test_jh101_shows_a_one_line_key_up_to_its_header(self):
        """JH101 quoted the whole line of a key written on one line, in a key file or in code, body and all."""
        text = "-----BEGIN PRIVATE KEY-----" + self.BODY + "-----END PRIVATE KEY-----\n"
        hits = scan({"tls/server.key": text}, {"JH101"})
        self.assertEqual([(f.evidence, f.severity) for f in hits], [("-----BEGIN PRIVATE KEY-----", "critical")])
        code = 'KEY = "-----BEGIN RSA PRIVATE KEY-----\\n%s\\n-----END RSA PRIVATE KEY-----"\n' % self.BODY
        hits = scan({"app/keys.py": code}, {"JH101"})
        self.assertEqual([(f.evidence, f.severity) for f in hits], [('KEY = "-----BEGIN RSA PRIVATE KEY-----', "critical")])

    def test_jh101_shows_a_header_on_its_own_line_as_before(self):
        code = 'KEY = """-----BEGIN RSA PRIVATE KEY-----\n' + self.BODY + '\n-----END RSA PRIVATE KEY-----"""\n'
        hits = scan({"app/keys.py": code}, {"JH101"})
        self.assertEqual([f.evidence for f in hits], ['KEY = """-----BEGIN RSA PRIVATE KEY-----'])

    def test_no_report_format_shows_the_key(self):
        root = write_tree({"config/master.key": self.HEX + "\n", "wg/wg0.key": self.WG + "\n",
                           "tls/server.key": "-----BEGIN PRIVATE KEY-----" + self.BODY + "-----END PRIVATE KEY-----\n"})
        self.addCleanup(shutil.rmtree, root, True)
        for fmt in FORMATS:
            r = run_cli("scan", root, "--no-config", "--no-progress", *fmt)
            self.assertIn("JH401", r.stdout, fmt)
            self.assertIn("JH101", r.stdout, fmt)
            for value in (self.HEX, self.WG, self.BODY[12:40]):
                self.assertNotIn(value, r.stdout + r.stderr, fmt)


class UrlPasswordWithAnEmptyUserOrAnAtSign(unittest.TestCase):
    """A URL password was missed when the user name was empty (redis://:PASS@host), and JH706 and JH401 missed one
    that holds '@' or '/'. These are new findings."""
    PW = "Qm7vT2pL" + "x9WkRz4N"

    def server(self, args=(), url=""):
        return jh_agent.McpServer(name="db", line=1, transport="stdio", args=list(args), url=url)

    def test_jh706_reads_the_password(self):
        self.assertEqual(jh_agent.credential_literals(self.server(["--url", "redis://:%s@cache.internal:6379/0" % self.PW])),
                         [("arg", "connection-string password")])
        self.assertEqual(jh_agent.credential_literals(self.server(url="https://:%s@mcp.internal/sse" % self.PW)),
                         [("url", "password")])
        for pw in ("Kd8@" + "Lw3mQz9Ys", "Kd8/" + "Lw3mQz9Ys", "Kd8" + "Lw3mQz9Ys"):
            arg = "postgresql://app:%s@db.corp.example:5432/app" % pw
            self.assertEqual(jh_agent.credential_literals(self.server([arg])), [("arg", "connection-string password")])

    def test_no_password_and_a_placeholder_are_not_reported(self):
        for arg in ("postgresql://app:changeme@db/app", "redis://cache.internal:6379/0", "https://example.com:8080/@scope",
                    "redis://:${REDIS_PASSWORD}@cache.internal:6379/0", "--port"):
            self.assertEqual(jh_agent.credential_literals(self.server([arg], url=arg)), [], arg)
        self.assertIsNone(jh_agent.url_password("https://example.com:8080/@scope"))
        self.assertEqual(jh_agent.url_password("redis://:%s@cache.internal:6379/0" % self.PW), self.PW)

    def test_a_scan_reports_and_masks_it(self):
        mcp = {"mcpServers": {"redis": {"command": "uvx", "args": [
            "mcp-redis==1.2.0", "--url", "redis://:%s@cache.internal:6379/0" % self.PW]}}}
        hits = scan({".mcp.json": json.dumps(mcp, indent=2)}, {"JH706", "JH101"})
        self.assertEqual(sorted(f.rule for f in hits), ["JH101", "JH706"])
        code = scan({"app/redis_url.py": 'url = "redis://:%s@cache.internal:6379/0"\n' % self.PW}, {"JH101"})
        self.assertEqual([f.evidence for f in code], ['url = "redis://:***REDACTED***@cache.internal:6379/0"'])
        for f in hits + code:
            self.assertNotIn(self.PW, f.evidence + f.message)
        plain = scan({"app/redis_url.py": 'url = "redis://cache.internal:6379/0"\n'}, {"JH101"})
        self.assertEqual(plain, [])

    def test_jh401_reads_a_password_with_a_slash(self):
        for pw in ("Kd8/" + "Lw3mQz9Ys", "admin@" + "Kd8Lw3mQz9Ys"):
            hits = scan({".env": "DATABASE_URL=postgres://app:%s@db.corp.example:5432/app\n" % pw}, {"JH401"})
            self.assertEqual([f.evidence for f in hits], ["DATABASE_URL=***REDACTED***"], pw)
        self.assertEqual(scan({".env": "DATABASE_URL=postgres://app:changeme@db.corp.example:5432/app\n"}, {"JH401"}), [])

    def test_a_long_line_of_urls_is_read_in_time(self):
        for piece in ("redis://:abcdef@", "redis://a:abcdef@", "redis://:"):
            line = 'x = "' + piece * 20000 + '"\n'
            start = time.process_time()
            scan({"app.py": line}, {"JH101"})
            took = time.process_time() - start
            self.assertLess(took, 5.0, "%r took %.1fs" % (piece, took))
        start = time.process_time()
        jh_agent.url_password("postgres://a:" * 100000, anchored=False)
        self.assertLess(time.process_time() - start, 5.0)

    def test_a_long_line_of_urls_with_an_empty_user_that_ends_in_a_placeholder_word_is_read_in_time(self):
        """Each password holds a digit, and the line ends in a placeholder word: the word was looked for from every
        scheme:// to the end of the line. How long a line takes is up to the machine; four times the line may take about
        four times as long, and took sixteen times."""
        def took(count):
            line = 'x = "' + "redis://:abc1ef@" * count + 'test"\n'
            start = time.process_time()
            scan({"app.py": line}, {"JH101"})
            return time.process_time() - start

        took(100)                               # (the rules are made ready in the first scan)
        short, long = min(took(5000) for _ in range(3)), min(took(20000) for _ in range(2))
        self.assertLess(long, 8 * short, "took %.1fs, and a quarter of it %.1fs" % (long, short))

    def test_a_placeholder_word_in_an_address(self):
        """In the password it says that this is none, and an example host makes the whole address one. The name of a
        database or of any other host says nothing about the password in front of it."""
        for url in ("redis://:abc1test@cache.internal:6379/0", "redis://:Kd8Lw3mQz9Ys@cache.example.com:6379/0",
                    "redis://app:abc1test@cache.internal:6379/0", "redis://app:Kd8Lw3mQz9Ys@cache.example.com:6379/0"):
            self.assertEqual(scan({"app/redis_url.py": 'url = "%s"\n' % url}, {"JH101"}), [], url)
        for url in ("redis://:Kd8Lw3mQz9Ys@cache.internal:6379/test", "redis://app:Kd8Lw3mQz9Ys@cache.internal:6379/latest",
                    "postgresql://app:Kd8Lw3mQz9Ys@testdb.internal/app"):
            self.assertEqual([f.severity for f in scan({"app/redis_url.py": 'url = "%s"\n' % url}, {"JH101"})], ["critical"], url)


class SiteRuleText(unittest.TestCase):
    """A site rule's text with a value that only a name beside it marks (PGPASSWORD=..., DB_PASS: ...) was accepted
    and printed as written."""
    V = "Xk9vQ2" + "mZ7pLw4"

    def rule(self):
        return {"id": "ACME001", "title": "Internal hostname in code", "severity": "major", "category": "security",
                "message": "connect with PGPASSWORD=%s only from CI." % self.V, "fix": "Set DB_PASS: %s in the vault" % self.V,
                "patterns": [r"\b[a-z0-9-]+\.corp\.acme\.internal\b"], "target": "raw", "files": ["*.py"],
                "examples": {"match": ['host = "db1.corp.acme.internal"'], "no_match": ["see acme.com"]}}

    def setUp(self):
        self.root = write_tree({"app.py": 'DB_HOST = "db1.corp.acme.internal"\n'})
        self.outside = tempfile.mkdtemp(prefix="jh-rr-ops-")
        self.addCleanup(shutil.rmtree, self.root, True)
        self.addCleanup(shutil.rmtree, self.outside, True)
        self.path = os.path.join(self.outside, "site.json")
        with open(self.path, "w") as fh:
            json.dump({"schema_version": "jankhunt.ruleset.v1", "name": "acme-site-policy", "rules": [self.rule()]}, fh)

    def test_the_value_is_masked_and_the_rest_is_kept(self):
        rs = jh_ruleset.load(self.path, self.root, set())
        rule = rs.rules[0]
        self.assertEqual(rule.message, "connect with PGPASSWORD=***REDACTED*** only from CI.")
        self.assertEqual(rule.fix, "Set DB_PASS: ***REDACTED*** in the vault")
        self.assertEqual(rule.title, "Internal hostname in code")
        self.assertEqual(rs.name, "acme-site-policy")
        self.assertFalse(jh_ruleset._secret_in("Set DB_PASSWORD=changeme in .env before the first run"))

    def test_no_report_format_shows_the_value(self):
        for fmt in FORMATS:
            r = run_cli("scan", self.root, "--no-config", "--no-progress", "--ruleset", self.path, *fmt)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("ACME001", r.stdout, fmt)
            self.assertNotIn(self.V, r.stdout + r.stderr, fmt)


if __name__ == "__main__":
    unittest.main()
