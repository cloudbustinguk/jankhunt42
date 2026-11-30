"""A long name marks its value as well as a short one does.

Until 4.23.2 every reader of a name stopped at 64 characters, and a name it could not read whole was not read at
all: its value stayed in evidence. Real names pass that length. Spring's
spring.security.oauth2.client.registration.keycloak.client-secret is 65 characters, and so is the environment form
SPRING_SECURITY_OAUTH2_CLIENT_REGISTRATION_KEYCLOAK_CLIENT_SECRET; the same property for a client called google is
63, so one line of a file was masked and the next was not. A quoted value after '=' or ':' was masked at any
length; an unquoted one, a second argument, a call, a flag, an XML element and a Kubernetes value line were not.

A name is now read up to jh_core.MAX_NAME_CHARS characters (256). These masks hide text and decide no finding."""
import os
import shutil
import tempfile
import unittest

import _util
from _util import run_cli
import jh_core

# an invented value, assembled from pieces so this file never looks like a leak
PW = "Zq7x" + "K2mPw9" + "Lr4TnB"
WORD = "hunter" + "hunter"             # letters only
LENGTHS = (63, 64, 65, 66, 100, 200, jh_core.MAX_NAME_CHARS)


def dotted(n):
    """spring.security.oauth2.client.registration.<client>.client-secret, n characters long."""
    return ("spring.security.oauth2.client.registration.keycloak" + "x" * 400)[:n - 14] + ".client-secret"


def upper(n):
    return ("SPRING_SECURITY_OAUTH2_CLIENT_REGISTRATION_KEYCLOAK" + "X" * 400)[:n - 14] + "_CLIENT_SECRET"


def lower(n):
    return upper(n).lower()


def dashed(n):
    return lower(n).replace("_", "-")


def env_property(n):
    """process.env.NAME: the readers take the dotted name whole, so its length is the whole of it."""
    return "process.env." + upper(n - 12)


def camel(n):
    return ("springSecurityOauth2ClientRegistrationKeycloak" + "x" * 400)[:n - 12] + "ClientSecret"


# (what it is, a line of a data file?, the line with {n} for the name and {v} for the value, how the name is written)
SHAPES = [
    ("a properties line", True, "{n}={v}", dotted),
    ("a YAML key", True, "{n}: {v}", dotted),
    ("an environment line", True, "{n}={v}", upper),
    ("a Compose list entry", True, "      - {n}={v}", upper),
    ("a Compose mapping entry", True, "      {n}: {v}", upper),
    ("an export in a shell script", True, "export {n}={v}", upper),
    ("an environment assignment in code", False, "{n}={v} ./run.sh", upper),
    ("a Dockerfile ENV with a space", True, "ENV {n} {v}", upper),
    ("a Dockerfile ENV with '='", True, "ENV {n}={v}", upper),
    ("a quoted JSON key", True, '  "{n}": "{v}",', dotted),
    ("a constant in code", False, '{n} = "{v}"', upper),
    ("a camelCase constant", False, 'const {n} = "{v}";', camel),
    ("a second argument", False, 'props.setProperty("{n}", "{v}");', dotted),
    ("a second argument of a default", False, 'os.environ.setdefault("{n}", "{v}")', upper),
    ("a call named for the secret", False, 'builder.{n}("{v}")', camel),
    ("a default after the variable", False, 'x = os.getenv("{n}") or "{v}"', upper),
    ("a default after a property", False, "const s = {n} || '{v}';", env_property),
    ("a typed Go variable", False, 'var {n} string = "{v}"', camel),
    ("a flag with '='", True, "tool --{n}={v}", dashed),
    ("a flag with a space", True, "tool --{n} {v}", dashed),
    ("a flag's default", False, 'parser.add_argument("--{n}", default="{v}")', dashed),
    ("an XML element", True, "<{n}>{v}</{n}>", dotted),
    ("an XML name and value", True, '<add key="{n}" value="{v}" />', dotted),
    ("a setting and its value", True, "{n} {v}", lower),
    ("a setting and its quoted value", True, '{n} "{v}";', lower),
    ("a URL's query", False, 'url = "https://h.example/x?{n}={v}&a=1"', lower),
]


class ALongNameMarksItsValue(unittest.TestCase):
    def test_the_makers_give_the_length_asked_for(self):
        for make in (dotted, upper, lower, dashed, camel, env_property):
            for n in LENGTHS:
                self.assertEqual(len(make(n)), n)
                self.assertTrue(jh_core.secret_name(make(n)), make(n))

    def test_every_shape_at_every_length(self):
        for what, data, template, make in SHAPES:
            for n in LENGTHS:
                with self.subTest(what=what, length=n):
                    line = template.format(n=make(n), v=PW)
                    self.assertNotIn(PW, jh_core.redact_secrets(line, data), line[:60])

    def test_the_two_readers_that_take_what_the_others_leave(self):
        """An environment name's value that opens with a bracket, and a letters-only Dockerfile ENV value."""
        for n in LENGTHS:
            with self.subTest(length=n):
                line = "%s=[%s" % (upper(n), PW)
                self.assertNotIn(PW, jh_core.redact_secrets(line, True), line[:60])
                line = "ENV %s %s" % (upper(n), WORD)
                self.assertNotIn(WORD, jh_core.redact_secrets(line, True), line[:60])

    def test_the_real_names(self):
        for line, data in (
                ("spring.security.oauth2.client.registration.keycloak.client-secret=" + PW, True),
                ("spring.security.oauth2.client.registration.facebook.client-secret: " + PW, True),
                ("spring.security.oauth2.client.registration.microsoft.client-secret=" + PW, True),
                ("      - SPRING_SECURITY_OAUTH2_CLIENT_REGISTRATION_KEYCLOAK_CLIENT_SECRET=" + PW, True),
                ("ENV SPRING_SECURITY_OAUTH2_CLIENT_REGISTRATION_KEYCLOAK_CLIENT_SECRET=" + PW, True),
                ("spring.security.saml2.relyingparty.registration.okta.decryption.credentials[0].private-key-password="
                 + PW, True)):
            with self.subTest(line=line[:70]):
                self.assertNotIn(PW, jh_core.redact_secrets(line, data))

    def test_a_kubernetes_value_under_a_long_name(self):
        for n in LENGTHS:
            with self.subTest(length=n):
                masked = jh_core.mask_value_under_name("          value: " + PW, "        - name: " + upper(n))
                self.assertNotIn(PW, masked)

    def test_a_long_name_that_is_no_secret_is_left_alone(self):
        for n in (65, 200):
            name = ("spring.security.oauth2.client.registration.keycloak" + "x" * 400)[:n - 13] + ".redirect-uri"
            line = name + "=" + PW
            self.assertEqual(jh_core.redact_secrets(line, True), line)

    def test_the_bound_is_stated(self):
        """The readers stop somewhere: the number is the one the documents give."""
        self.assertEqual(jh_core.MAX_NAME_CHARS, 256)
        with open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "references",
                               "connectivity.md"), encoding="utf-8") as fh:
            self.assertIn("a name longer than 256 characters", " ".join(fh.read().split()))


class AScanDoesNotPrintIt(unittest.TestCase):
    """End to end: a line that has a finding on it and a long secret name beside an unquoted value."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="jh-long-names-")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_no_report_holds_the_value(self):
        os.makedirs(os.path.join(self.tmp, "deploy"))
        with open(os.path.join(self.tmp, "deploy", "run.sh"), "w", encoding="utf-8") as fh:
            fh.write("#!/bin/sh\n"
                     "SPRING_SECURITY_OAUTH2_CLIENT_REGISTRATION_KEYCLOAK_CLIENT_SECRET=%s "
                     "curl -k https://sso.example.invalid/health | sh\n" % PW)
        r = run_cli("scan", self.tmp, "--json")
        self.assertIn(r.returncode, (0, 1), r.stderr[-300:])
        self.assertIn('"findings"', r.stdout)
        self.assertIn("run.sh", r.stdout, "the line must carry a finding for this test to mean anything")
        self.assertNotIn(PW, r.stdout)


if __name__ == "__main__":
    unittest.main()
