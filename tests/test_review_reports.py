"""Credentials in package sources, passport evidence, MCP server packages, capability changes and OpenAPI paths.

Every value here is invented and assembled from pieces, so no file in the repository holds anything that looks like a
real credential. Each test also keeps one ordinary value that must come back unchanged."""
import json
import os
import tempfile
import time
import unittest

import _util
from _util import run_cli
import jh_capabilities as C
import jh_explorer
import jh_map
import jh_registry

AT = "@"


class Item:
    def __init__(self, rel, text):
        self.rel, self.text = rel, text


def write(root, files):
    for rel, text in files.items():
        path = os.path.join(root, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)


class Folder(unittest.TestCase):
    def folder(self, files):
        tmp = tempfile.TemporaryDirectory(prefix="jh-review-reports-")
        self.addCleanup(tmp.cleanup)
        root = os.path.join(tmp.name, "repo")
        os.makedirs(root)
        write(root, files)
        return root

    def cli(self, *args):
        proc = run_cli(*args, env={"SOURCE_DATE_EPOCH": "1700000000"})
        self.assertIn(proc.returncode, (0, 1), proc.stderr[-2000:])
        return proc.stdout


# ---------------------------------------------------------------------------------------------------------------
# Package source URLs (passport package_sources, P-SUP-001)
# ---------------------------------------------------------------------------------------------------------------

PW1 = "Pa55" + AT + "w0rdX9"                 # a password with '@' in it
PW2 = "Zq9xW2" + AT + "vB7pK4"
PW3 = "Pq7/" + "Rt5x"                        # a password with '/' in it
QTOK = "Gq4s" + "T0ken" + "93Lm"             # a token in a query after a bare host
CS_TOK = "Ab3dE5fG" + "7hJ9kL1mN3pQ"         # a Cloudsmith entitlement token in the path
FURY_TOK = "Xy7Kp2Lm" + "9Qw4Rt6Zb8Vn"       # a Gemfury token in the path
REG_SECRETS = ("pa55", "w0rdx9", "zq9xw2", "vb7pk4", "pq7", "rt5x", QTOK.lower(), CS_TOK.lower(), FURY_TOK.lower())


class RegistryUrls(Folder):
    """Up to 4.23.2 a registry URL kept the tail of a password holding '@', the whole of a password holding '/',
    a query token after a bare host, and a token that Cloudsmith or Gemfury take in the path; a '@' in the query
    also moved the host that the allowed-registries check compared."""

    def test_user_information_runs_to_its_last_at(self):
        n = jh_registry.normalize
        self.assertEqual(n("https://deploy:" + PW1 + AT + "pypi.corp.example/simple/"), "https://pypi.corp.example/simple/")
        self.assertEqual(n("https://tok:" + PW2 + AT + "npm.corp.example/"), "https://npm.corp.example/")
        self.assertEqual(n("https://user:" + PW3 + AT + "pypi.corp.example/simple/"), "https://pypi.corp.example/simple/")

    def test_host_ends_at_query_and_fragment(self):
        n = jh_registry.normalize
        self.assertEqual(n("https://pypi2.corp.example?token=" + QTOK), "https://pypi2.corp.example/")
        self.assertEqual(n("https://host.example#" + QTOK), "https://host.example/")
        # a '@' in the query is no user information: the host stays the one before the '?'
        self.assertEqual(n("https://evil.example?x=" + AT + "pypi.corp.example/simple/"), "https://evil.example/")
        self.assertFalse(jh_registry.allowed("https://evil.example?x=" + AT + "pypi.corp.example/simple/",
                                             ["pypi.corp.example"]))
        self.assertTrue(jh_registry.allowed("https://u:p" + AT + "ss" + AT + "pypi.corp.example/simple/",
                                            ["pypi.corp.example"]))

    def test_path_token_of_known_hosts(self):
        n = jh_registry.normalize
        self.assertEqual(n("https://dl.cloudsmith.io/" + CS_TOK + "/acme/python/simple"),
                         "https://dl.cloudsmith.io/***REDACTED***/acme/python/simple/")
        self.assertEqual(n("https://pypi.fury.io/" + FURY_TOK + "/acme/"), "https://pypi.fury.io/***REDACTED***/acme/")
        self.assertEqual(n("https://npm-proxy.fury.io/" + FURY_TOK + "/acme/"),
                         "https://npm-proxy.fury.io/***REDACTED***/acme/")

    def test_ordinary_urls_unchanged(self):
        n = jh_registry.normalize
        for url, want in (("https://pypi.org/simple", "https://pypi.org/simple/"),
                          ("https://registry.npmjs.org/@scope/p/-/p-1.tgz", "https://registry.npmjs.org/@scope/p/-/p-1.tgz/"),
                          ("https://example.com:8080/@scope", "https://example.com:8080/@scope/"),
                          ("https://dl.cloudsmith.io/public/acme/python/simple/", "https://dl.cloudsmith.io/public/acme/python/simple/"),
                          ("https://dl.cloudsmith.io/basic/acme/python/simple/", "https://dl.cloudsmith.io/basic/acme/python/simple/"),
                          ("https://pypi.fury.io/acme/", "https://pypi.fury.io/acme/"),
                          ("https://Repo.Example.com/Maven2", "https://repo.example.com/Maven2/")):
            self.assertEqual(n(url), want)

    def test_collect_shows_no_password(self):
        got = jh_registry.collect([
            Item(".npmrc", "registry=https://tok:" + PW2 + AT + "npm.corp.example/\n"),
            Item("pip.conf", "[global]\nextra-index-url = https://user:" + PW3 + AT + "pypi.corp.example/simple/\n")])
        urls = sorted(s["url"] for e in got["ecosystems"].values() for s in e["sources"])
        self.assertEqual(urls, ["https://npm.corp.example/", "https://pypi.corp.example/simple/"])
        low = json.dumps(got).lower()
        for piece in REG_SECRETS:
            self.assertNotIn(piece, low)

    def test_passport_and_policy_message(self):
        root = self.folder({
            "pip.conf": "[global]\nindex-url = https://deploy:" + PW1 + AT + "pypi.corp.example/simple/\n"
                        "extra-index-url = https://pypi2.corp.example?token=" + QTOK + "\n",
            "requirements.txt": "requests==2.0\n--extra-index-url https://dl.cloudsmith.io/" + CS_TOK + "/acme/python/simple/\n"
                                "--extra-index-url https://pypi.fury.io/" + FURY_TOK + "/acme/\n"
                                "--extra-index-url https://evil.example?x=" + AT + "pypi.corp.example/simple/\n",
            ".npmrc": "registry=https://tok:" + PW2 + AT + "npm.corp.example/\n",
            "package.json": '{"name": "x"}\n'})
        policy = os.path.join(os.path.dirname(root), "policy.json")
        with open(policy, "w", encoding="utf-8") as fh:
            json.dump({"allowed_registries": ["pypi.corp.example", "https://pypi.org/simple/"]}, fh)
        outs = [self.cli("passport", root, "--json"), self.cli("passport", root, "--md"),
                self.cli("passport", root, "--json", "--policy", policy),
                self.cli("passport", root, "--md", "--policy", policy)]
        for out in outs:
            low = out.lower()
            for piece in REG_SECRETS:
                self.assertNotIn(piece, low)
        md = outs[3]
        self.assertIn("P-SUP-001", md)
        self.assertIn("https://evil.example/", md)
        self.assertIn("https://pypi.corp.example/simple/", md)


# ---------------------------------------------------------------------------------------------------------------
# Passport evidence for observability and health checks
# ---------------------------------------------------------------------------------------------------------------

OBS_TOK = "Zq7x" + "K2mPw9" + "Lr4TnB"
PROBE_TOK = "tok_" + "Wn5r" + "Y8kQ2cV"
REDIS_PW = "Rq9v" + "K2mPw9Lr"


class PassportEvidence(Folder):
    """Up to 4.23.2 the passport kept the first observability or health-check line as evidence and masked it as a
    label, not as a line of the repository, so a bearer token, a probe header value or a redis-cli password on it
    was shown in passport JSON, HTML and text."""

    CASES = (
        ({"app.py": 'import x\nexporter = OTLPSpanExporter(headers="Authorization=Bearer ' + OBS_TOK + '")  # opentelemetry\n'},
         OBS_TOK, "observability", "inferred"),
        ({"k8s.yaml": 'spec:\n  livenessProbe: {httpGet: {path: "/healthz", httpHeaders: [{name: X-Token, value: "'
                      + PROBE_TOK + '"}]}}\n'}, PROBE_TOK, "health_checks", "observed"),
        ({"docker-compose.yml": 'services:\n  r:\n    healthcheck: {test: ["CMD-SHELL", "redis-cli -a ' + REDIS_PW
                                + ' ping"]}\n'}, REDIS_PW, "health_checks", "observed"),
    )

    def test_values_on_the_line_are_masked(self):
        for files, secret, area, state in self.CASES:
            with self.subTest(area=area, secret=secret[:4]):
                root = self.folder(files)
                out = self.cli("passport", root, "--json")
                self.assertNotIn(secret, out)
                self.assertNotIn(secret, self.cli("passport", root, "--html"))
                self.assertNotIn(secret, self.cli("passport", root))
                p = json.loads(out)
                details = [e["detail"] for e in p["evidence"] if e["area"] == area]
                self.assertEqual(len(details), 1, details)
                self.assertIn("***REDACTED***", details[0])
                self.assertEqual(p["operations"][area]["state"], state)

    def test_ordinary_line_unchanged(self):
        line = 'sentry_sdk.init(dsn=os.environ["SENTRY_DSN"], traces_sample_rate=0.2)'
        root = self.folder({"app.py": line + "\n", "k8s.yaml": "livenessProbe: {httpGet: {path: /healthz, port: 8080}}\n"})
        p = json.loads(self.cli("passport", root, "--json"))
        details = {e["area"]: e["detail"] for e in p["evidence"]}
        self.assertEqual(details["observability"], line)
        self.assertEqual(details["health_checks"], "livenessProbe: {httpGet: {path: /healthz, port: 8080}}")


if __name__ == "__main__":
    unittest.main()
