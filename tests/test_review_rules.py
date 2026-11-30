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

    def test_no_report_format_shows_the_key(self):
        root = write_tree({"config/master.key": self.HEX + "\n", "wg/wg0.key": self.WG + "\n"})
        self.addCleanup(shutil.rmtree, root, True)
        for fmt in FORMATS:
            r = run_cli("scan", root, "--no-config", "--no-progress", *fmt)
            self.assertIn("JH401", r.stdout, fmt)
            for value in (self.HEX, self.WG):
                self.assertNotIn(value, r.stdout + r.stderr, fmt)

if __name__ == "__main__":
    unittest.main()
