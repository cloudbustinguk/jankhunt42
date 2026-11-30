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
                     "-----BEGIN PUBLIC KEY-----\\n" + KEY_BODY):
            unchanged_in_both(self, line)

    def test_scan_evidence_does_not_hold_the_body(self):
        report = scan_json(self, {"src/sign.js": "import * as jose from 'jose';\n" + self.LINES[0] + "\n"})
        found = [f for f in report["findings"] if f["rule"] == "JH101"]
        self.assertTrue(found, report["findings"])
        self.assertNotIn(KEY_BODY, json.dumps(report))
        self.assertNotIn(KEY_BODY[:40], json.dumps(report))

    def test_a_line_of_headers_is_read_in_linear_time(self):
        for line in ("-----BEGIN PRIVATE KEY-----" * 16000 + "\\n" + "A" * 64,
                     "-----BEGIN PRIVATE KEY-----" + "a-" * 200000):
            started = time.time()
            jh_core.redact_secrets(line)
            self.assertLess(time.time() - started, 5.0)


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
        token = "gh" + "p_" + "a1B2" * 9
        masked_in_both(self, '"remote": "https:\\/\\/' + token + '@github.com\\/o\\/r.git"', token)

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


if __name__ == "__main__":
    unittest.main()
