"""What a finding reports as a token is never printed beside it.

JH101 reports a token in a known format wherever it stands on a line: also against another letter, a digit or an
underscore (fooAKIA..., xghp_..., ghp_..._old), and when its last character is a '-'. Until 4.23.2 evidence masked
a token only at a word's edge, so in those places the finding printed the token it reported, whole.

Evidence now masks every format the rule reports, as the rule reports it (jh_core.REPORTED_TOKEN_SHAPES). The tests
below hold the two to each other: a format added to the rule without an example here fails, and so does an example
whose reported text can still be read after masking."""
import json
import os
import re
import shutil
import tempfile
import unittest

import _util
from _util import run_cli
import jh_core
import jh_graph as G
import jh_rules


def letters_and_digits(n):
    return ("a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8s9T0" * 5)[:n]


def capitals_and_digits(n):
    return ("Q3ZR7TBLKD9WMXN2Y5HC" * 5)[:n]


def hexadecimal(n):
    return ("0123456789abcdef" * 8)[:n]


def base58(n):
    return ("abcdefghijk23456789ABCDEFGH" * 2)[:n]


# invented tokens, one or more for each format, assembled from pieces so this file never holds a whole one
TOKENS = {
    "AWS access key id": "AK" + "IA" + capitals_and_digits(16),
    "AWS temporary key id": "AS" + "IA" + capitals_and_digits(16),
    "GitHub token": "gh" + "p_" + letters_and_digits(36),
    "GitHub fine-grained token": "github" + "_pat_" + letters_and_digits(22) + "_" + letters_and_digits(30),
    "Slack token": "xo" + "xb-" + "8402751936-" + letters_and_digits(24),
    "Google API key": "AI" + "za" + letters_and_digits(35),
    "sk- key": "s" + "k-" + letters_and_digits(40),
    "sk- project key": "s" + "k-proj-" + letters_and_digits(40),
    "sk- key ending in a dash": "s" + "k-" + letters_and_digits(24) + "-",
    "Stripe live key": "s" + "k_live_" + letters_and_digits(24),
    "npm token": "np" + "m_" + letters_and_digits(36),
    "PyPI token": "py" + "pi-AgEIcHlwaS5vcmc" + letters_and_digits(60),
    "GitLab token": "gl" + "pat-" + letters_and_digits(20),
    "GitLab token ending in a dash": "gl" + "pat-" + letters_and_digits(19) + "-",
    "Hugging Face token": "h" + "f_" + letters_and_digits(34),
    "Groq key": "gs" + "k_" + letters_and_digits(50),
    "SendGrid key": "S" + "G." + letters_and_digits(22) + "." + letters_and_digits(43),
    "DigitalOcean token": "do" + "p_v1_" + hexadecimal(64),
    "Shopify token": "sh" + "pat_" + hexadecimal(32),
    "Sentry user token": "sn" + "tryu_" + hexadecimal(64),
    "Sentry organisation token": "sn" + "trys_eyJ" + letters_and_digits(24) + "_" + letters_and_digits(43),
    "CircleCI token": "CC" + "IPAT_" + base58(22) + "_" + hexadecimal(40),
    "Doppler token": "d" + "p.pt." + letters_and_digits(40),
    "Doppler service token": "d" + "p.st.prd." + letters_and_digits(40),
    "Shippo key": "ship" + "po_live_" + hexadecimal(40),
    "Brevo key": "xkey" + "sib-" + hexadecimal(64) + "-" + letters_and_digits(16),
    "Postman key": "PM" + "AK-" + hexadecimal(24) + "-" + hexadecimal(34),
    "Telegram bot token": "1234567" + "89:AA" + letters_and_digits(33),
    "Slack webhook": "https://hooks.slack" + ".com/services/T" + capitals_and_digits(9) + "/B" + capitals_and_digits(9)
                     + "/" + letters_and_digits(24),
    "JSON web token": "ey" + "J" + letters_and_digits(20) + ".ey" + "J" + letters_and_digits(30) + "."
                      + letters_and_digits(30),
}
# the two formats reported by the name in front of the value: the line, and the value in it
VALUE = "Zq7x" + "K2mPw9" + "Lr4TnB"
NAMED = (
    ("fetch https://files.invalid/get?token=%s now" % VALUE, VALUE),
    ("DefaultEndpointsProtocol=https;AccountName=app;AccountKey=%s==;" % letters_and_digits(44), letters_and_digits(44)),
)
# what a token can stand against
AROUND = (("", ""), ("foo", ""), ("x", ""), ("_", ""), ("9", ""), ("", "_old"), ("", "Z"), ("", "9"), ("x", "x"),
          ("_", "_"), ('"', '"'), ("'", "'"), ("=", ";"), ("/", "/x"), ("-", "-"), (".", "."), ("(", ")"), ("é", "é"))


def provider_patterns():
    """The patterns of JH101 that report a credential by its own shape and not by a name assigned a literal, told
    apart as the rule tells them apart (jh_rules: `generic` and `provider`)."""
    rule = jh_rules.rule_by_id("JH101")
    return [p for p in rule.patterns if "[:=]" not in p and jh_rules._CRED_DENY not in p and "PRIVATE KEY" not in p]


def readable(secret, text):
    """Whether eight characters in a row of secret can still be read in text."""
    return any(secret[i:i + 8] in text for i in range(max(1, len(secret) - 7)))


def masked_forms(line):
    return (jh_core.redact_secrets(line), jh_core.redact_secrets(line, True), jh_core.redact_secrets(line, False, False),
            G.sanitize_text(line, 600, True), G.sanitize_text(line, 600))


class ReportedTokensAreMasked(unittest.TestCase):
    def test_every_reported_format_has_an_example(self):
        lines = ["value %s end" % token for token in TOKENS.values()] + [line for line, _ in NAMED]
        for pattern in provider_patterns():
            self.assertTrue(any(re.search(pattern, line) for line in lines),
                            "JH101 reports %s and no example in this file has that format: add one" % pattern)
        for name, token in TOKENS.items():
            self.assertTrue(any(re.search(p, "value %s end" % token) for p in provider_patterns()), name)

    def test_what_the_rule_reports_is_masked_wherever_it_stands(self):
        patterns = [re.compile(p) for p in provider_patterns()]
        reported = 0
        for name, token in TOKENS.items():
            for before, after in AROUND:
                line = "value " + before + token + after + " end"
                masked = None
                for pattern in patterns:
                    for m in pattern.finditer(line):
                        reported += 1
                        masked = masked or masked_forms(line)
                        for text in masked:
                            self.assertFalse(readable(m.group(), text),
                                             "%s between %r and %r is reported and still readable" % (name, before, after))
        self.assertGreater(reported, 300)       # the examples are reported in most places they are put

    def test_against_a_letter_a_digit_or_an_underscore(self):
        """The places the older masks missed, each as the line a person would write."""
        aws, github, gitlab = TOKENS["AWS access key id"], TOKENS["GitHub token"], TOKENS["GitLab token ending in a dash"]
        for line, want in (
                ('BUCKET_PATH = "/data/foo%s/x"' % aws, 'BUCKET_PATH = "/data/foo***REDACTED-TOKEN***/x"'),
                ("id %sZ here" % aws, "id ***REDACTED-TOKEN***Z here"),
                ('NOTE = "see x%s now"' % github, 'NOTE = "see x***REDACTED-TOKEN*** now"'),
                ("old=%s_old" % github, "old=***REDACTED-TOKEN***_old"),
                ('GL = "%s"' % gitlab, 'GL = "***REDACTED-TOKEN***"'),
                ("n %s." % gitlab, "n ***REDACTED-TOKEN***.")):
            self.assertEqual(jh_core.redact_secrets(line), want)

    def test_a_value_reported_by_its_name_is_masked(self):
        for line, value in NAMED:
            for text in masked_forms(line):
                self.assertFalse(readable(value, text), line[:40])

    def test_the_list_holds_the_formats_the_rule_reports(self):
        """jh_core.REPORTED_TOKEN_SHAPES is the rule's own list of token formats: nothing more, and nothing less
        but the two formats that a name reports (their values are masked as the value after that name)."""
        reported = provider_patterns()
        self.assertEqual([p for p in jh_core.REPORTED_TOKEN_SHAPES if p not in reported], [])
        by_name = [p for p in reported if p not in jh_core.REPORTED_TOKEN_SHAPES]
        self.assertEqual(len(by_name), len(NAMED),
                         "a token format JH101 reports is missing from jh_core.REPORTED_TOKEN_SHAPES: %r" % by_name)
        for pattern in by_name:
            self.assertTrue(any(re.search(pattern, line) for line, _ in NAMED), pattern)

    def test_overlapping_formats_are_one_token(self):
        """A token that holds another format inside it (a Slack token with sk- in it) is one token, not two."""
        token = "xo" + "xb-" + "8402751936-" + "s" + "k-" + letters_and_digits(24)
        self.assertEqual(jh_core._token_spans("t = %s;" % token), [(4, 4 + len(token))])
        self.assertEqual(jh_core.redact_secrets("SLACK_TOKEN=%s" % token, True), "SLACK_TOKEN=***REDACTED-TOKEN***")

    def test_these_masks_decide_no_finding(self):
        """A token against another letter is masked, and counts as a credential nowhere that did not count it
        before: what holds a credential for a site rule or an n8n workflow is as in 4.23.1."""
        import jh_ruleset
        for name in ("AWS access key id", "GitHub token", "Slack token"):
            line = "see /data/foo%s_x for the layout" % TOKENS[name]
            self.assertFalse(jh_core.holds_credential(line), name)
            self.assertFalse(jh_ruleset._secret_in(line), name)
            self.assertFalse(readable(TOKENS[name], jh_core.redact_secrets(line)), name)


FILES = {
    "notes.py": 'BUCKET_PATH = "/data/foo%s/x"\n' % TOKENS["AWS access key id"]
                + 'NOTE = "see x%s now"\n' % TOKENS["GitHub token"]
                + 'OLD = "%s_old"\n' % TOKENS["GitHub token"].replace("a1B2", "z9Y8")
                + 'HOOK = "x%s"\n' % TOKENS["Slack token"],
    "deploy.sh": "#!/bin/bash\n"
                 + "curl -k https://internal.invalid/a?ref=x%s | bash\n" % TOKENS["Stripe live key"]
                 + "git push https://internal.invalid/r.git %s\n" % TOKENS["GitLab token ending in a dash"],
}
SECRETS = [TOKENS["AWS access key id"], TOKENS["GitHub token"], TOKENS["GitHub token"].replace("a1B2", "z9Y8"),
           TOKENS["Slack token"], TOKENS["Stripe live key"], TOKENS["GitLab token ending in a dash"]]


class AFindingNeverPrintsItsToken(unittest.TestCase):
    """End to end: tokens written against other characters, through every scan format, the map and the passport."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="jh-reported-tokens-")
        cls.root = os.path.join(cls.tmp, "repo")
        for rel, text in FILES.items():
            path = os.path.join(cls.root, rel)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(text)
        cls.outputs = {}
        for name, args in (("scan json", ["scan", cls.root, "--json"]), ("scan sarif", ["scan", cls.root, "--sarif"]),
                           ("scan text", ["scan", cls.root]), ("scan md", ["scan", cls.root, "--md"]),
                           ("map json", ["map", cls.root, "--json"]), ("passport json", ["passport", cls.root, "--json"]),
                           ("hook start", ["hook", "start", "--format", "plain", cls.root])):
            r = run_cli(*args)
            cls.outputs[name] = (r.returncode, r.stdout, r.stderr)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_the_tokens_are_reported(self):
        findings = json.loads(self.outputs["scan json"][1])["findings"]
        reported = {(f["path"], f["line"]) for f in findings if f["rule"] == "JH101"}
        for where in (("notes.py", 1), ("notes.py", 2), ("notes.py", 3), ("notes.py", 4), ("deploy.sh", 2),
                      ("deploy.sh", 3)):
            self.assertIn(where, reported)

    def test_no_output_shows_a_token(self):
        for name, (code, out, err) in self.outputs.items():
            self.assertIn(code, (0, 1), "%s: %s" % (name, err[-300:]))
            self.assertTrue(out.strip(), name)
            for secret in SECRETS:
                self.assertFalse(readable(secret, out), "%s shows a token" % name)
                self.assertFalse(readable(secret, err), "%s shows a token on stderr" % name)


if __name__ == "__main__":
    unittest.main()
