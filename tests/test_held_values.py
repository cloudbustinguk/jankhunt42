"""A secret-looking name marks what it holds, also when that is not one plain value.

Until 4.23.2 the value beside a name was masked when it was one literal. A name whose value opened with '$', '{'
'[' or '(' was passed over, so evidence showed:

- the default of a Spring reference, password: ${DB_PASSWORD:...} (the Compose and shell forms ${NAME:-...} and
  ${NAME:=...} were read, but only under a name inside the braces that itself looked like a secret);
- the default of a template, password: {{ .Values.password | default "..." }};
- every item of a list, tuple or set and every value of a mapping written on the line,
  API_KEYS = ["...", "..."], tokens: [..., ...], secrets = {"db": "..."}.

These masks hide text and decide no finding. What is still shown is in NOT_COVERED, and in
references/connectivity.md."""
import unittest

import _util
import jh_core

# invented values, assembled from pieces so this file never looks like a leak
PW = "Zq7x" + "K2mPw9" + "Lr4TnB"       # with digits: a literal wherever it stands
PW2 = "Lr4T" + "nBZq7x" + "K2mPw9"
WORD = "hunter" + "hunter"             # letters only: a literal in a data file, a word of code or prose elsewhere

MASKED = [  # (the line with {v} for the value, a line of a data file?)
    # the default of a reference, under a name outside the braces
    ("spring.datasource.password: ${{DB_PASS:{v}}}", True),
    ("    password: ${{DATABASE_PW_VALUE:{v}}}", True),
    ("jwt.secret=${{JWT_SIGNING:{v}}}", True),
    ("api-key: ${{OPENAI:{v}}}", True),
    ("    password: ${{DATABASE_PW_VALUE:-{v}}}", True),
    ("      DB_PASSWORD: ${{DATABASE_PW_VALUE:={v}}}", True),
    ("password: ${{A:${{B:{v}}}}}", True),
    ("password = ${{DATABASE_PW_VALUE:{v}}}", False),
    # Spring's form under a name inside the braces
    ('@Value("${{app.jwt.secret:{v}}}")', False),
    ("    url: redis://:${{REDIS_PASSWORD:{v}}}@cache:6379", True),
    ("command: run --dsn ${{DB_PASSWORD:{v}}}", True),
    # the default of a template
    ('password: {{{{ .Values.dbPassword | default "{v}" }}}}', True),
    ('  password: {{{{ default "{v}" .Values.password }}}}', True),
    ("password: {{{{ db_password | default('{v}') }}}}", True),
    ("api_key = {{{{ lookup('env', 'KEY') | default(\"{v}\", true) }}}}", False),
    # a list, tuple or set
    ("api_key = ['{v}']", False),
    ('api_key = ["{v}", "second-{v}"]', False),
    ('    token: ["{v}"]', True),
    ("token = ('{v}',)", False),
    ('secret = {{ "{v}" }}', False),
    ("    token: [{v}, other-{v}]", True),
    ("DB_PASS: ({v})", True),
    # a mapping
    ('secret = {{"db": "{v}"}}', False),
    ("credentials = {{'user': 'admin', 'pass': '{v}'}}", False),
    ("$secret = ['db' => '{v}'];", False),
    # a name for several secrets
    ('API_KEYS = ["{v}", "{v}x"]', False),
    ("passwords: ['{v}']", True),
    ("tokens = ('{v}',)", False),
    ('ALLOWED_TOKENS = {{"{v}", "x"}}', False),
    ("    tokens: [{v}, {v}2]", True),
    ('secrets = {{"db": "{v}"}}', False),
    ('params := url.Values{{"token": {{"{v}"}}}}', False),
    ('secret = {{"token": ["{v}"]}}', False),
    # a bare key or auth: what it holds is masked when it reads as a secret
    ('key = ["{v}"]', False),
    ("auth: [{v}, x]", True),
]

LEFT_ALONE = [  # no secret is on these lines: the text is unchanged
    ("password: ${db-password}", True),
    ("password: ${DB_PASSWORD}", True),
    ("echo ${DB_PASS:0:8}", True),
    ("x=${PASSWORD:0:8} y=${TOKEN: -4} z=${SECRET:2}", True),
    ("password: ${DB_PASSWORD:?set it}", True),
    ("echo ${DB_PASSWORD:10:20}", True),
    ("token: ${RAW_VALUE:10:20}", True),
    ('token = ("Bearer-prefix-" + raw)', False),
    ('key = ["alpha", "name"]', False),
    ("key: ${SORT_FIELD:created-at-desc}", True),
    ('auth: {{ .Values.mode | default "basic" }}', True),
    # what stands in brackets is taken only when it reads as a secret
    ("credentials = {'user': 'administrator', 'note': 'rotate every ninety days'}", False),
    ('api_key = ["Enter your key here", "required"]', False),
    ('api_key = ["%s"]' % WORD, False),
    ("    token: [%s, other]" % WORD, True),
    ('secret = {"query": "SELECT name FROM users WHERE id = 1"}', False),
    ('auth: [basic, digest]', True),
    ("token: (ask your administrator)", True),
    ("token: [see vault, then rotate]", True),
    ("password: ${DB_PASSWORD:+--password}", True),
    ("    url: jdbc:postgresql://${DB_HOST:localhost}:5432/app", True),
    ("password: {{ .Values.dbPassword | quote }}", True),
    ("password: {{ .Values.dbPassword | default .Values.global.password }}", True),
    ('token = (request.headers.get("Authorization"))', False),
    ('secret = [os.environ["APP_SECRET"]]', False),
    ('token = [t for t in "abcdefgh"]', False),
    ('tokens = ["the", "quick", "brown", "tokenizer"]', False),
    ('special_tokens = ["[PAD]", "[UNK]", "<|endoftext|>"]', False),
    ('stop_tokens = ["Observation:", "Human:"]', False),
    ("max_tokens: [1000, 2000]", True),
    ("secrets: [db-password, api-token]", True),
    ('keys = ["alpha12345678", "name"]', False),
    ("tokens = [", False),
    ("token = (", True),
]

NOT_COVERED = [  # still shown; each is in references/connectivity.md
    ("api_key = [f(\"{v}\")]", False),                     # an item that is a call
    ('api_key = ["{v}" + suffix]', False),                # an item that is an expression
    ("token = [" + "'x', " * 100 + "'{v}']", False),       # a list longer than 400 characters
    ("tokens = [{v}]", False),                             # an unquoted item outside a data file
]


def fill(template, value=PW):
    return template.format(v=value)


class WhatANameHolds(unittest.TestCase):
    def test_each_shape_is_masked(self):
        for template, data in MASKED:
            with self.subTest(line=template):
                self.assertNotIn(PW, jh_core.redact_secrets(fill(template), data))

    def test_a_second_value_in_the_same_brackets(self):
        masked = jh_core.redact_secrets('api_key = ["%s", "%s"]' % (PW, PW2))
        self.assertNotIn(PW, masked)
        self.assertNotIn(PW2, masked)
        masked = jh_core.redact_secrets("    token: [%s, %s]" % (PW, PW2), True)
        self.assertNotIn(PW, masked)
        self.assertNotIn(PW2, masked)

    def test_a_letters_only_default_is_a_literal_in_a_data_file(self):
        self.assertNotIn(WORD, jh_core.redact_secrets("    password: ${DATABASE_PW_VALUE:%s}" % WORD, True))
        self.assertNotIn(WORD, jh_core.redact_secrets("spring.datasource.password=${DB_PASS:%s}" % WORD, True))
        # elsewhere a bare word is code or prose, as for any unquoted value
        self.assertIn(WORD, jh_core.redact_secrets("token = ${DATABASE_VALUE:%s}" % WORD))

    def test_the_text_round_the_value_stays(self):
        self.assertEqual(jh_core.redact_secrets("    password: ${DB_PW_VALUE:%s}" % PW, True),
                         "    password: ${DB_PW_VALUE:***REDACTED***}")
        self.assertEqual(jh_core.redact_secrets('password: {{ .Values.pw | default "%s" }}' % PW, True),
                         'password: {{ .Values.pw | default "***REDACTED***" }}')
        self.assertEqual(jh_core.redact_secrets('api_key = ["%s"]  # two' % PW), 'api_key = ["***REDACTED***"]  # two')
        self.assertEqual(jh_core.redact_secrets("credentials = {'user': 'admin', 'pass': '%s'}" % PW),
                         "credentials = {'user': 'admin', 'pass': '***REDACTED***'}")

    def test_a_line_with_no_secret_is_unchanged(self):
        for line, data in LEFT_ALONE:
            with self.subTest(line=line):
                self.assertEqual(jh_core.redact_secrets(line, data), line)

    def test_an_item_must_read_as_a_secret(self):
        for name in ("tokens", "api_key", "key"):
            line = '%s = ["tokenizer", "%s"]' % (name, PW)
            self.assertEqual(jh_core.redact_secrets(line), '%s = ["tokenizer", "***REDACTED***"]' % name)

    def test_what_is_not_covered_is_still_shown(self):
        """The other side of the documentation (tests/test_docs.py holds the list to these)."""
        for template, data in NOT_COVERED:
            with self.subTest(line=template[:40]):
                self.assertIn(PW, jh_core.redact_secrets(fill(template), data))


if __name__ == "__main__":
    unittest.main()
