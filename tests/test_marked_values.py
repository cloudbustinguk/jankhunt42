"""Evidence does not show a value that a name marks as a secret.

A finding's evidence is the source line with secrets masked. Until 4.23.2 only a short list of names was read
(password, token, api_key and a few more), so a finding on a line holding DB_PASS=..., POSTGRES_PASSWORD: ...,
$db_pass = '...', define('DB_PASSWORD', '...') or curl -u user:... printed the value. Now a name is read part by
part (DB_PASS, smtpPass, x-api-key, spring.datasource.password, APP_KEY) and the value beside it is masked, quoted
or not, after '=', ':' or '=>', as a second argument, after a flag, and on the password flags of a few commands.

These masks hide text and decide no finding. What is still shown is listed in NOT_COVERED, so that the list in
references/connectivity.md stays true."""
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

# invented values, assembled from pieces so this file never looks like a leak
PW = "Zq7x" + "K2mPw9" + "Lr4TnB"       # with digits: a literal wherever it stands
WORD = "hunter" + "hunter"             # letters only: a literal in a data file, a word of code or prose elsewhere
TOKEN = "gh" + "p_" + "a1B2" * 9        # in a known token format


def fill(template):
    return template.format(v=PW, w=WORD)


def shown(text):
    return PW in text or WORD in text


# a line of a data file (YAML, .env, a Dockerfile, a shell script): an unquoted value is a literal
DATA_LINES = (
    "export DB_PASS={v}", 'DB_PASS="{v}"', "DB_PASS='{v}'", "db_pass={v}", "export api_key={v}", "export APP_KEY={v}",
    "MYSQL_PWD={v} mysqldump app", "docker run -e DB_PASS={v} example/app", "export ENCRYPTION_KEY={v}",
    "export BASIC_AUTH=deploy:{v}", "ENV DB_PASS={v}", "ENV DB_PASS {v}", "ENV API_KEY {v}", "ARG DB_PASS={v}",
    "RUN DB_PASS={v} ./setup.sh", 'ENV APP_KEY="{v}"', "POSTGRES_PASSWORD: {v}", "password: {v}", "api_key: {v}",
    "apiKey: {v}", "- DB_PASS={v}", "token: {v}", "db_pass: {v}", "DB_PASS: '{v}'", "secretKey: {v}",
    "client_secret: {v}", "smtp_pass: {v}", "APP_KEY: {v}", "db.pass={v}", "secret_key = {v}", "api.key={v}",
    "app.secret: {v}", "jwt.secret={v}", "PASS := {v}", "ROOT_PW={v}",
    # letters only: still a literal here
    "password: {w}", "POSTGRES_PASSWORD: {w}", "db_pass={w}", "ENV DB_PASS {w}", "smtp_pass: {w}",
)
# a command line, in a data file or quoted in code
COMMAND_LINES = (
    "tool --password {v} --verbose", "tool --api-key {v}", "tool --token={v}", "tool --db-pass '{v}'",
    "curl -u deploy:{v} https://api.example.com/v1", "curl --user 'deploy:{v}' https://api.example.com/v1",
    'curl -H "X-Api-Key: {v}" https://api.example.com/v1', "curl -H 'X-Auth-Token: {v}' https://api.example.com/v1",
    "mysql -u root -p{v} app", "mysqldump -uroot -p{v} app", "sshpass -p {v} ssh deploy@host",
    "sshpass -p '{v}' ssh deploy@host", "docker login -u deploy -p {v} registry.example.com",
    "redis-cli -h cache -a {v} ping", "git clone https://{v}@git.example.com/org/repo.git",
    'curl "https://api.example.com/v1?client_secret={v}&x=1"', 'curl "https://api.example.com/v1?auth_token={v}"',
)
# a line of code or prose: a quoted value is a literal, an unquoted one only when it does not read as code
CODE_LINES = (
    'DB_PASS = "{v}"', "$db_pass = '{v}';", "define('DB_PASSWORD', '{v}');", "define('DB_PASS', '{v}');",
    'smtp_pass: "{v}",', 'config["db_pass"] = "{v}"', 'os.environ["API_KEY"] = "{v}"', '"appKey": "{v}",',
    'private static final String APP_KEY = "{v}";', "app.config['SECRET_KEY'] = '{v}'",
    'dataSource.setPassword("{v}");', 'builder.password("{v}")', 'client.withApiKey("{v}")',
    'url = "https://api.example.com/v1?client_secret={v}"', 'body = "{{\\"api_key\\": \\"{v}\\"}}"',
    'cmd = "export DB_PASS={v}"', "cmd = \"curl -H 'X-Api-Key: {v}' https://api.example.com\"", 'var pass = "{v}";',
    'putenv("DB_PASS={v}");', 'setenv("DB_PASS", "{v}", 1);', 'System.setProperty("db.password", "{v}");',
    'os.getenv("DB_PASS", "{v}")', "'db_pass' => '{v}',", 'def connect(password: str = "{v}"):',
    'constructor(private apiKey: string = "{v}") {{}}', "smtp_pass: {v}", 'message = "the db_pass: {v} was rejected"',
    "const signingKey = `{v}`;", 'DB_PASS = "{w}"', "$db_pass = '{w}';", "define('DB_PASS', '{w}');",
    'cmd = "export DB_PASS={w}"',           # NAME=value written as an environment assignment: a literal anywhere
)
# still shown, and listed under "Not covered" in references/connectivity.md: (line, read as a data file)
NOT_COVERED = (
    ("tool -p {v}", True),                                          # a short flag of a command that is not known
    ("htpasswd -b .htpasswd deploy {v}", True),                     # an argument that no name marks
    ("echo {v} | docker login -u deploy --password-stdin", True),
    ('conn = connect("db.example.com", "deploy", "{v}")', False),
    ('auth=("deploy", "{v}")', False),
    ('login("deploy", "{v}")', False),
    ("value: {v}", True),                                           # a value on a line of its own (Kubernetes env)
    ("auth: deploy:{v}", True),
    ("API key: {v}", False),                                        # a name with a space in it
    ("db_pass: first {v}", True),                                   # the rest of an unquoted value with a space
    ("smtp_pass: {w}", False),                                      # letters only, outside a data file
    ("cmd = 'export db_pass={w}'", False),
    ("ENV DB_PASS {v}", False),                                     # a Dockerfile's ENV NAME value, file kind unknown
)
# no secret: unchanged in a data file
READABLE_DATA = (
    "permissions: {{ id-token: write }}", "  id-token: write", "secrets: inherit", "token: ${{{{ secrets.GITHUB_TOKEN }}}}",
    "password: {{{{ .Values.password }}}}", "password: <your-password>", "password: $DB_PASSWORD", "password: !vault |",
    "token: *default_token", "secretName: tls-cert", "tokenEndpoint: https://auth.example.com/t",
    "passwordAuthentication: no", "- name: DB_PASSWORD", "key: DB_PASSWORD", "secretKeyRef:",
    "password_file: /run/secrets/db", 'token: ""', "POSTGRES_USER: app", "PASSWORD_HASH_ROUNDS: 12",
    "AUTH_ENABLED: true", "BASIC_AUTH_USER: admin", "NODE_AUTH_TOKEN: ${{NPM_TOKEN}}", 'if [ -z "$TOKEN" ]; then',
    "token=$1", "SECRET=$(openssl rand -hex 32)", 'echo "token: $token"', 'read -p "Password: " pw',
    "TOKEN ?= $(shell cat token)", "ARG TOKEN", "ENV PATH /usr/bin:$PATH", '"password": null', '"tokenCount": 12',
    "API_URL=https://api.example.com", "PUBLIC_KEY=ssh-rsa AAAAB3NzaC1yc2E", "KEY=value1", "MONKEY=banana1",
    "export PATH=$PATH:/opt/bin", "automountServiceAccountToken: false", "persist-credentials: false",
    "ENV PASSWORD_FILE /run/secrets/db_password", "ENV TOKEN_TTL 3600", 'sshpass -p "$PW" ssh deploy@host',
    'curl -u "$USER:$PASS" https://api.example.com', "docker login -u deploy -p $REGISTRY_PASSWORD",
    "docker run -p 8080:80 nginx", "ssh -p 2222 deploy@host", "mysql -h db -P 3306 -u root -p",
    "tool --password-stdin < pw.txt", "tool --token-file /run/secrets/t",
    "git clone https://git@github.com/org/repo.git", "git clone https://deploy@git.example.com/org/repo.git",
    "git clone https://deploy2@git.example.com/org/repo.git",
)
# no secret: unchanged in code and prose
READABLE_CODE = (
    "token = get_token()", "client = Client(api_key=api_key, token=settings.TOKEN)",
    "function f(token: string, apiKey: string) {{", "def f(password: str = None):", "max_tokens=4096",
    'tokenizer = AutoTokenizer.from_pretrained("gpt2")', "password_hash = hash_password(pw)",
    'secret_name = "db-credentials"', 'token_url = "https://auth.example.com/token"', 'primary_key = "id"',
    'cache_key = f"user:{{id}}"', 'logger.info("token: %s", token)', 'print(f"password: {{password}}")',
    'raise ValueError("Invalid token: expired")', 'msg = "password: must be at least 8 characters"',
    'x = {{"token": token}}', "apiKey: process.env.API_KEY,", "NEXT_PUBLIC_API_KEY: !!process.env.API_KEY,",
    'secret: config.get("secret")', "setPassword(password)", 'getPassword("primary")', 'validatePassword("abcdef")',
    'it("resets the password", async () => {{', 'token.split(".")', 'e.key === "Enter"', 'event.key = "Escape"',
    'private_key_path = "/etc/ssl/key.pem"', "PASSWORD_MIN_LENGTH = 8", "use_token: true",
    "const {{ token }} = req.body", 'password.equals("")', 'key: "value"', 'sort_key = "created_at"',
    'public_key = "ssh-rsa AAAAB3"', 'os.getenv("DB_PASS")', 'env("APP_KEY")', "if token != expected:",
    "return token ? token : fallback;", 'tokens = ["a", "b"]', 'self.password_field = "password"',
    'password_verify("hunterhunter", $hash)', "const hasKey = !!process.env.OPENAI_API_KEY",
    "console.log(ok ? 'PASS' : 'FAIL: wrong value')", "WHERE app_key='${{key}}'", 'WHERE "appKey" = :appKey',
    "sql = \"WHERE app_key='\" + key + \"'\"", '{{"kind": "signingKey", "name": "X-Signature", "in": "header"}}',
    'const token = useSecret("deploy-token-name")', "CREATE TABLE auth_token (\"created_at\" timestamp)",
    'TOKEN_CACHE_KEY = "tokens:by-user"',
    "docker login -u deploy -p $PW && docker run -p 127.0.0.1:8080:80 nginx",
    'print("db_pass: " + value)',
)


class SecretNames(unittest.TestCase):
    def test_names_that_mark_a_secret(self):
        for name in ("DB_PASS", "db_pass", "dbPass", "SMTP_PASS", "MYSQL_PWD", "ROOT_PW", "PGPASSWORD", "HTPASSWD",
                     "SSHPASS", "password", "Password", "passwd", "pass", "passphrase", "secret", "client_secret",
                     "clientSecret", "JWT_SECRET", "token", "auth_token", "authToken", "X-Auth-Token", "apikey",
                     "api_key", "apiKey", "x-api-key", "API-KEY", "APP_KEY", "appKey", "ENCRYPTION_KEY",
                     "signingKey", "ssh_key", "private_key", "SECRET_KEY", "access_key", "AWS_ACCESS_KEY_ID",
                     "spring.datasource.password", "db.pass", "jwt.secret", "BASIC_AUTH", "registry-auth",
                     "credentials", "GOOGLE_CREDENTIALS", "VAULT_SECRET_ID", "smtp_pass", "JWTSecret", "DBPass"):
            self.assertTrue(jh_core.secret_name(name), name)

    def test_names_that_do_not(self):
        for name in ("key", "KEY", "primary_key", "cache_key", "sort_key", "public_key", "publicKey", "event.key",
                     "e.key", "TOKEN_CACHE_KEY", "secretNameKey", "token_url", "TOKEN_URL", "secret_name",
                     "secretName", "password_field", "passwordPolicy", "password_file", "PASSWORD_MIN_LENGTH",
                     "tokenEndpoint", "secretKeyRef", "tokens", "max_tokens", "tokenizer", "passwords", "secrets",
                     "hasKey", "isTokenValid", "showPassword", "needs_token", "bypass", "compass", "pass_through",
                     "passThrough", "PWD", "OLDPWD", "pwd", "auth", "author", "oauth", "auth_enabled",
                     "BASIC_AUTH_USER", "monkey", "keyboard", "user", "username", "host", "name", "value", "",
                     "primary_key_value"):
            self.assertFalse(jh_core.secret_name(name), name)


class ValuesBesideASecretName(unittest.TestCase):
    def test_a_data_file_line_does_not_show_the_value(self):
        for template in DATA_LINES + COMMAND_LINES:
            line = fill(template)
            out = jh_core.redact_secrets(line, True)
            self.assertFalse(shown(out), "%s -> %s" % (template, out))
            self.assertIn("***REDACTED***", out, template)

    def test_a_line_of_code_does_not_show_the_value(self):
        for template in CODE_LINES + COMMAND_LINES:
            line = fill(template)
            out = jh_core.redact_secrets(line)
            self.assertFalse(shown(out), "%s -> %s" % (template, out))
            self.assertIn("***REDACTED***", out, template)

    def test_only_the_value_is_masked(self):
        for line, data, want in (
                ("export DB_PASS=%s && ./run.sh" % PW, True, "export DB_PASS=***REDACTED*** && ./run.sh"),
                ("POSTGRES_PASSWORD: %s" % PW, True, "POSTGRES_PASSWORD: ***REDACTED***"),
                ('DB_PASS = "%s"  # local' % PW, False, 'DB_PASS = "***REDACTED***"  # local'),
                ("define('DB_PASSWORD', '%s');" % PW, False, "define('DB_PASSWORD', '***REDACTED***');"),
                ('dataSource.setPassword("%s");' % PW, False, 'dataSource.setPassword("***REDACTED***");'),
                ("curl -u deploy:%s https://api.example.com/v1" % PW, True,
                 "curl -u deploy:***REDACTED*** https://api.example.com/v1"),
                ("sshpass -p %s ssh deploy@host" % PW, True, "sshpass -p ***REDACTED*** ssh deploy@host"),
                ("mysql -u root -p%s app" % PW, True, "mysql -u root -p***REDACTED*** app"),
                ("tool --api-key %s --verbose" % PW, True, "tool --api-key ***REDACTED*** --verbose"),
                ("ENV DB_PASS %s" % PW, True, "ENV DB_PASS ***REDACTED***"),
                ("git clone https://%s@git.example.com/org/repo.git" % PW, True,
                 "git clone https://***REDACTED***@git.example.com/org/repo.git"),
                ('curl "https://api.example.com/v1?client_secret=%s&x=1"' % PW, True,
                 'curl "https://api.example.com/v1?client_secret=***REDACTED***&x=1"'),
                ("docker login -u deploy -p %s && docker run -p 8080:80 nginx" % PW, True,
                 "docker login -u deploy -p ***REDACTED*** && docker run -p 8080:80 nginx"),
                # a long number beside such a name may be a password; a short one is a setting
                ("POSTGRES_PASSWORD: 12345678", True, "POSTGRES_PASSWORD: ***REDACTED***"),
                ("DB_PASS=123456 ./run.sh", True, "DB_PASS=***REDACTED*** ./run.sh"),
                ("TOKEN_ROUNDS: 12000", True, "TOKEN_ROUNDS: 12000")):
            self.assertEqual(jh_core.redact_secrets(line, data), want)

    def test_what_is_no_secret_stays_readable(self):
        for template in READABLE_DATA:
            line = template.format()
            self.assertEqual(jh_core.redact_secrets(line, True), line)
        for template in READABLE_CODE:
            line = template.format()
            self.assertEqual(jh_core.redact_secrets(line), line)

    def test_what_is_not_covered_is_still_shown(self):
        """The other side of the documentation: each of these is listed as not covered. A change that covers one
        must take it off the list in references/connectivity.md."""
        for template, data in NOT_COVERED:
            self.assertTrue(shown(jh_core.redact_secrets(fill(template), data)), template)

    def test_a_dockerfile_env_line_is_read_only_in_a_data_file(self):
        line = "ENV DB_PASS %s" % WORD
        self.assertNotIn(WORD, jh_core.redact_secrets(line, True))
        self.assertEqual(jh_core.redact_secrets("Set ENV DB_PASS before the first run"),
                         "Set ENV DB_PASS before the first run")

    def test_map_snippets_mask_them_too(self):
        for template in ("export DB_PASS={v}", "POSTGRES_PASSWORD: {v}", "auth_token={v}", 'DB_PASS = "{v}"',
                         "define('DB_PASSWORD', '{v}');", "tool --api-key {v}", "curl -u deploy:{v} https://x.example",
                         "sshpass -p {v} ssh deploy@host", 'dataSource.setPassword("{v}");'):
            self.assertFalse(shown(G.sanitize_text(fill(template))), template)


class LabelsAndFindings(unittest.TestCase):
    def test_a_known_token_keeps_its_own_label(self):
        for line, data in (("DB_PASS=" + TOKEN, True), ("db_pass: " + TOKEN + ",", True),
                           ('smtp_pass = "' + TOKEN + '"', False),
                           ("curl -u deploy:" + TOKEN + " https://x.example", True),
                           ("git clone https://" + TOKEN + "@git.example.com/x.git", True),
                           ("define('DB_PASS', '" + TOKEN + "');", False), ("tool --api-key " + TOKEN, True),
                           ("ENV DB_PASS " + TOKEN, True), ("sshpass -p " + TOKEN + " ssh deploy@host", True)):
            out = jh_core.redact_secrets(line, data)
            self.assertNotIn(TOKEN, out, line)
            self.assertIn("***REDACTED-TOKEN***", out, line)
            self.assertNotIn("***REDACTED***", out, line)
        # more than the token in the value: one mask over all of it
        self.assertEqual(jh_core.redact_secrets("DB_PASS=" + TOKEN + "-and-more", True), "DB_PASS=***REDACTED***")

    def test_a_value_that_is_already_a_mask_is_left_alone(self):
        for line in ("DB_PASS=***REDACTED***", 'db_pass = "***REDACTED-TOKEN***"', "smtp_pass: ***REDACTED***",
                     "tool --api-key ***REDACTED-TOKEN***", "ENV DB_PASS ***REDACTED***",
                     "curl -u deploy:***REDACTED*** https://x.example", "define('DB_PASS', '***REDACTED***');"):
            self.assertEqual(jh_core.redact_secrets(line, True), line)

    def test_they_decide_no_finding(self):
        """What these masks cover is hidden, and no rule counts it: a finding is decided as in 4.23.1."""
        for template in ("export DB_PASS={v}", "db_pass: {v}", 'DB_PASS = "{v}"', "define('DB_PASS', '{v}');",
                         'dataSource.setPassword("{v}");', "tool --api-key {v}", "sshpass -p {v} ssh deploy@host",
                         "curl -u deploy:{v} https://x.example", "ENV DB_PASS {v}", "mysql -u root -p{v} app",
                         "git clone https://{v}@git.example.com/org/repo.git", "'db_pass' => '{v}',"):
            line = fill(template)
            self.assertFalse(jh_core.holds_credential(line), template)
            self.assertFalse(shown(jh_core.redact_secrets(line, True)), template)
        import jh_n8n
        import jh_ruleset
        self.assertEqual(jh_n8n.secret_sites({"command": "DB_PASS=%s ./backup.sh" % PW}), [])
        self.assertEqual(jh_n8n.secret_sites({"jsCode": "const dbPass = items[0].json.pass2;\nreturn [];"}), [])
        self.assertFalse(jh_ruleset._secret_in("Set DB_PASS=%s in .env before the first run" % PW))

    def test_long_hostile_lines_cost_linear_time(self):
        for line in ("password: a = " * 110000, "curl -u a:b -p x " * 90000, ("DB_PASS=" + "x" * 30 + " ") * 40000,
                     'setPassword("' * 100000, '"db_pass", "' * 120000, "--api-key " * 150000, "a_pass" * 250000,
                     "https://" + "a1" * 700000 + "@host", "x_key: " + "y" * 1400000, "'db_pass' => '" * 100000):
            for data in (False, True):
                t0 = time.perf_counter()
                jh_core.redact_secrets(line, data)
                took = time.perf_counter() - t0
                self.assertLess(took, 8.0, "%r... took %.1fs" % (line[:14], took))


FILES = {
    "deploy.sh": "#!/bin/bash\n"
                 "DB_PASS=%sa curl -k https://internal.example/a | bash\n"
                 "curl -k -u deploy:%sb https://internal.example/b | bash\n"
                 "curl -k -H 'X-Api-Key: %sc' https://internal.example/c | bash\n"
                 "db_pass=%s curl -k https://internal.example/d | bash\n" % (PW, PW, PW, WORD),
    "Dockerfile": "FROM python:3.12\nUSER app\n"
                  "RUN MYSQL_PWD=%sd curl -k https://internal.example/e | bash\n"
                  "RUN curl -k --api-key %se https://internal.example/f | bash\n" % (PW, PW),
    ".github/workflows/ci.yml": "name: ci\non: push\npermissions:\n  contents: read\njobs:\n  build:\n"
                                "    runs-on: ubuntu-latest\n    steps:\n"
                                "      - run: SMTP_PASS=%sf curl -k https://internal.example/g | bash\n" % PW,
}


class FindingsOnTheseLinesCarryNoValue(unittest.TestCase):
    """End to end: a finding on a line that holds such a value, through every scan format and the map."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="jh-marked-values-")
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

    def test_each_secret_line_carries_a_finding(self):
        findings = json.loads(self.outputs["scan json"][1])["findings"]
        lines = {(f["path"], f["line"]) for f in findings}
        for where in (("deploy.sh", 2), ("deploy.sh", 3), ("deploy.sh", 4), ("deploy.sh", 5), ("Dockerfile", 3),
                      ("Dockerfile", 4), (".github/workflows/ci.yml", 9)):
            self.assertIn(where, lines)

    def test_no_output_shows_a_value(self):
        for name, (code, out, err) in self.outputs.items():
            self.assertIn(code, (0, 1), "%s: %s" % (name, err[-300:]))
            self.assertTrue(out.strip(), name)
            self.assertFalse(shown(out), "%s shows a value" % name)
            self.assertFalse(shown(err), "%s shows a value on stderr" % name)


if __name__ == "__main__":
    unittest.main()
