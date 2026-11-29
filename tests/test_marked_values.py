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
    'const PASSWORD: &str = "{v}";',        # a type before the default (Rust)
)
# a keyword, a second setting or a well-known call marks the value: masked in a data file and in code alike
KEYWORD_AND_CALL_LINES = (
    "<password>{v}</password>", "<dbPassword>{v}</dbPassword>", "<api-key>{v}</api-key>",
    '<property name="password">{v}</property>', '<add key="DbPassword" value="{v}" />',
    '<option name="--password" value="{v}" />', "env: - name: DB_PASS value: {v}",
    'env: [{{ "name": "API_KEY", "value": "{v}" }}]', "string(name: 'API_KEY', value: '{v}')",
    "CREATE USER 'app' IDENTIFIED BY '{v}';", "ALTER ROLE app WITH PASSWORD '{v}';", "SET PASSWORD FOR 'app' = '{v}';",
    "credentials {{ password '{v}' }}", "getenv('DB_PASS') ?: '{v}';", "const s = process.env.JWT_SECRET || '{v}';",
    'os.environ.get("DB_PASS") or "{v}"', 'var dbPass string = "{v}"', 'jwtSecret := []byte("{v}")',
    "auth=('deploy', '{v}')", "const credentials = ['admin', '{v}'];", "mysqli_connect('localhost', 'root', '{v}');",
    "new PDO('mysql:host=db;dbname=app', 'root', '{v}');", 'DriverManager.getConnection(url, "app", "{v}");',
    "jwt.sign(payload, '{v}')", 'req.SetBasicAuth("deploy", "{v}")', "client.username_pw_set('deploy', '{v}')",
    "db.auth('root', '{v}')", 'login("deploy", "{v}")', "ConvertTo-SecureString '{v}' -AsPlainText -Force",
    "New-Thing -Password '{v}'", "keytool -storepass {v} -list", "openssl rsa -in key.pem -passin pass:{v}",
    "sqlcmd -S db -U sa -P {v}", "ldapsearch -x -D cn=admin -w {v}", "smbclient //srv/share -U deploy%{v}",
    "http -a deploy:{v} https://api.example.com", "mongosh -u root -p {v} db.example.com", "unzip -P {v} archive.zip",
    "curl -udeploy:{v} https://api.example.com/v1", "curl -u {v}: https://api.example.com", "args: ['--password', '{v}']",
    'mapOf("db_pass" to "{v}")', "parser.add_argument('--db-password', default='{v}')",
    "curl_setopt($ch, CURLOPT_USERPWD, 'deploy:{v}');", 'auth_header = "Bearer {v}"',
    "machine api.example.com login deploy password {v}", 'new ConstantTokenProvider("{v}")',
    "<url>jdbc:mysql://db/app?user=app&amp;pass={v}</url>", 'pwd := "{v}"', "salt = '{v}'", "USER_CREDS={v}",
    'passcode = "{v}"', "aws configure set aws_secret_access_key {v}", "export SESSION_SECRET={v}", "my_jwt = '{v}'",
    'builder.setPassword ("{v}");', 'db_pass = """{v}"""', "db_pass = 'Qv{v}'", "ENV DB_PASS {v}",
    # a key or an auth that is no secret by its name: masked because the value reads as a secret
    "key = '{v}'", "auth_val = '{v}'", "AZURE_STORAGE_KEY={v}", "auth: deploy:{v}", "key: {v}",
)
# read only where they open a line of a data file
DATA_ONLY_LINES = ("requirepass {v}", "ssl_certificate_password {v};", "password {v}", "redis_pass {w}",
                   "requirepass {w}", "  mysql_password {w}", "db.pass {v}", " env DB_PASS {w}")
# still shown, and listed under "Not covered" in references/connectivity.md: (line, read as a data file)
NOT_COVERED = (
    ("tool -p {v}", True),                                          # a short flag of a command that is not known
    ("htpasswd -b .htpasswd deploy {v}", True),                     # an argument that no name marks
    ("echo {v} | docker login -u deploy --password-stdin", True),
    ('conn = connect("db.example.com", "deploy", "{v}")', False),   # a call that is not one of the known ones
    ("value: {v}", True),                                           # a value on a line of its own, read alone
    ("API pass phrase: {v}", False),                                # a name written as several words
    ("db_pass: first {v}", True),                                   # the rest of an unquoted value with a space
    ("smtp_pass: {w}", False),                                      # letters only, outside a data file
    ("cmd = 'export db_pass={w}'", False),
    ("ENV DB_PASS {w}", False),                                     # ENV NAME value, letters only, file kind unknown
    ("db_pass='${v}'", True),                                       # a quoted value that starts like a reference
    ("key = '{w}'", False),                                         # a bare key whose value does not read as a secret
    ("psql -U app -W {v}", True),                                   # a command that is not one of the known ones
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
    'const token = useSecret("deploy-token-name")',
    'TOKEN_CACHE_KEY = "tokens:by-user"',
    "docker login -u deploy -p $PW && docker run -p 127.0.0.1:8080:80 nginx",
    'print("db_pass: " + value)', "ok?q.app_key_id:r.other_field",
)
# no secret: unchanged in a data file and in code
READABLE_ANYWHERE = (
    "SET LOCAL request.jwt.claims.role='authenticated'", 'test.skip(!PASSWORD, "Set TEST_PASSWORD in .env first")',
    'localStorage.setItem(ZOOM_MODE_KEY, "compact")', "localStorage.getItem(SIDEBAR_MODE_KEY) || 'expanded'",
    'sql = `INSERT INTO t ("appKey", "name") VALUES ($1, $2)`', "playwright test --grep auth-token tests/e2e/login",
    'key = "path/to/terraform.tfstate"', 'cache_key = "user:123"', '"key": "created_at"', "pwd: ./build",
    "Basic authentication is required", "docker run -p 8080:80 nginx", "psql -h db -p 5432 app",
    "ssh -i key.pem deploy@host", "<name>app</name>", "<description>the token is rotated daily</description>",
    "name: web value: 3", "the db_pass value comes from the vault", "see the api-key documentation for details",
    '[HttpPost("api/{{sessionId:guid}}/close")]', "storage_key = 'sidebar-mode'", "print('key = ' + key)", "auth: none",
    "auth = None", "key: tier", "wget --user=deploy https://x.example/f", "login(request, user)",
    "mysqli_connect($host, $user, $pass);", "jwt.sign(payload, secret)", "ConvertTo-SecureString $pw -AsPlainText",
    'password "$DB_PASSWORD"', "IDENTIFIED BY '${{password}}'", "getenv('DB_PASS') ?: ''", "process.env.JWT_SECRET || ''",
    'CREATE TABLE auth_token ("created_at" timestamp)',
)


class SecretNames(unittest.TestCase):
    def test_names_that_mark_a_secret(self):
        for name in ("DB_PASS", "db_pass", "dbPass", "SMTP_PASS", "MYSQL_PWD", "ROOT_PW", "PGPASSWORD", "HTPASSWD",
                     "SSHPASS", "password", "Password", "passwd", "pass", "passphrase", "secret", "client_secret",
                     "creds", "USER_CREDS", "passcode", "salt", "pw", "PWD", "requirepass", "masterauth",
                     "CURLOPT_USERPWD", "jwt", "auth_jwt",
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
                     "passThrough", "OLDPWD", "auth", "author", "oauth", "auth_enabled",
                     "request.jwt.claims.role", "SIDEBAR_MODE_KEY", "storage_key", "session_id",
                     "BASIC_AUTH_USER", "monkey", "keyboard", "user", "username", "host", "name", "value", "",
                     "primary_key_value"):
            self.assertFalse(jh_core.secret_name(name), name)


class ValuesBesideASecretName(unittest.TestCase):
    def test_a_data_file_line_does_not_show_the_value(self):
        for template in DATA_LINES + COMMAND_LINES + KEYWORD_AND_CALL_LINES + DATA_ONLY_LINES:
            line = fill(template)
            out = jh_core.redact_secrets(line, True)
            self.assertFalse(shown(out), "%s -> %s" % (template, out))
            self.assertIn("***REDACTED***", out, template)

    def test_a_line_of_code_does_not_show_the_value(self):
        for template in CODE_LINES + COMMAND_LINES + KEYWORD_AND_CALL_LINES:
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
                ("TOKEN_ROUNDS: 12000", True, "TOKEN_ROUNDS: 12000"),
                # a quoted value is a string however short; in a data file the right-hand side is the value
                ("db_pass = 'Qv'", False, "db_pass = '***REDACTED***'"),
                ("db_pass: mode = local", True, "db_pass: ***REDACTED*** = local")):
            self.assertEqual(jh_core.redact_secrets(line, data), want)

    def test_what_is_no_secret_stays_readable(self):
        for template in READABLE_DATA:
            line = template.format()
            self.assertEqual(jh_core.redact_secrets(line, True), line)
        for template in READABLE_CODE:
            line = template.format()
            self.assertEqual(jh_core.redact_secrets(line), line)
        for template in READABLE_ANYWHERE:
            line = template.format()
            self.assertEqual(jh_core.redact_secrets(line), line)
            self.assertEqual(jh_core.redact_secrets(line, True), line)

    def test_a_name_inside_a_value_read_too_far_is_still_read(self):
        """password="a\\" token="-x": the first value is read as far as the quote that opens the second, so the
        second name lies inside it. Its own value begins where the first ended, and is still found."""
        for line in ('a_pass="x\\" token="-%s"' % PW, 'smtp_pass="x\\" db_pass="-%s" more' % PW,
                     'password="a\\" token="-%s"' % PW):
            self.assertNotIn(PW, jh_core.redact_secrets(line), line)
        text = 'password="a\\" token="-%s"' % PW
        for spans in (jh_core._secret_assignment_spans(text), jh_core._named_value_spans(text, False)):
            self.assertIn("-" + PW, [text[start:end] for start, end in spans])

    def test_code_written_without_spaces(self):
        for line in ("x={apikey:env.SUPA_KEY,token:t}", "fetch(u,{headers:{apikey:cfg.key,token:t}})"):
            self.assertEqual(jh_core.redact_secrets(line), line)
        self.assertEqual(jh_core.redact_secrets("f(app_key=abc123def456,other=1)"), "f(app_key=***REDACTED***,other=1)")
        self.assertEqual(jh_core.redact_secrets("{db_pass:%s,user:1}" % PW), "{db_pass:***REDACTED***,user:1}")

    def test_a_folder_is_no_password(self):
        for line in ("pwd: ./build", "pwd: /srv/app", "PWD: ~/work"):
            self.assertEqual(jh_core.redact_secrets(line, True), line)
        self.assertNotIn(PW, jh_core.redact_secrets("pwd: %s" % PW, True))

    def test_a_value_line_is_read_with_the_name_line_above_it(self):
        """A Kubernetes container's environment: `- name: DB_PASSWORD` and, on the next line, `value: ...`."""
        for value_line, name_line, want in (
                ("            value: %s" % PW, "          - name: DB_PASSWORD", "            value: ***REDACTED***"),
                ('  value: "%s"' % WORD, "- name: API_TOKEN", '  value: "***REDACTED***"'),
                ("  value: 3000", "- name: TOKEN_TTL", "  value: 3000"),
                ("  value: %s" % WORD, "- name: LOG_LEVEL", "  value: %s" % WORD),
                ("  value: $(DB_PASS)", "- name: DB_PASS", "  value: $(DB_PASS)"),
                ("  value: ***REDACTED-TOKEN***", "- name: DB_PASS", "  value: ***REDACTED-TOKEN***"),
                ("  image: %s" % WORD, "- name: DB_PASS", "  image: %s" % WORD),
                ("  value: %s  \n" % PW, "- name: DB_PASS", "  value: ***REDACTED***  \n"),
                ("  value: %s\n  other: 1" % PW, "- name: DB_PASS", "  value: %s\n  other: 1" % PW),
                ("  -   value:   %s" % PW, "  -   name:   DB_PASS  ", "  -   value:   ***REDACTED***")):
            self.assertEqual(jh_core.mask_value_under_name(value_line, name_line), want)
        text = "kind: Deployment\nspec:\n  containers:\n    - env:\n        - name: DB_PASSWORD\n          value: %s\n" % WORD
        sf = jh_core.source_from_text("k8s/deploy.yaml", "/nonexistent/deploy.yaml", text)
        self.assertEqual(jh_core._evidence_of(sf, 6, sf.raw[5].strip(), True), "value: ***REDACTED***")
        # evidence a rule wrote itself is not the source line: the line above says nothing about it
        self.assertEqual(jh_core._evidence_of(sf, 6, "value: %s" % WORD, False), "value: %s" % WORD)
        code = jh_core.source_from_text("app.py", "/nonexistent/app.py", "name: DB_PASSWORD\nvalue: %s\n" % WORD)
        self.assertIn(WORD, jh_core._evidence_of(code, 2, code.raw[1], True))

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
                         "sshpass -p {v} ssh deploy@host", 'dataSource.setPassword("{v}");',
                         "<password>{v}</password>", "CREATE USER 'app' IDENTIFIED BY '{v}';",
                         "mysqli_connect('localhost', 'root', '{v}');", "getenv('DB_PASS') ?: '{v}';"):
            self.assertFalse(shown(G.sanitize_text(fill(template), 200, True)), template)
        # in a data file a snippet is read as one too
        self.assertNotIn(WORD, G.sanitize_text("POSTGRES_PASSWORD: %s" % WORD, 200, True, True))

    def test_a_map_snippet_is_read_as_a_source_line(self):
        import jh_graph
        graph = jh_graph.Graph()
        for path, snippet in (("deploy.sh", "DB_PASS=%s psql -h db.example.internal app" % WORD),
                              ("app.py", 'DB_PASS = "%s"  # db.example.internal' % PW)):
            ref = graph.add_evidence(path, 1, "test", snippet, "observed")
            self.assertFalse(shown(json.dumps(graph.evidence[ref])), snippet)

    def test_a_label_the_tool_wrote_keeps_its_name(self):
        """A node's label and a target's name are composed by the tool ("credential: deploy-key-2"): the text after
        the colon is what the thing is called, and is not masked as a value beside a secret-looking name."""
        for label in ("credential: deploy-key-2", "credential:github-actions-oidc-1", "db_pass: orders-db-2",
                      "postgresql db.example.internal:5432/app"):
            self.assertEqual(G.sanitize_text(label, 120), label)
        self.assertEqual(jh_core.redact_secrets("credential: deploy-key-2", False, False), "credential: deploy-key-2")
        self.assertNotIn("deploy-key-2", jh_core.redact_secrets("credential: deploy-key-2"))

    def test_a_default_in_a_reference_ends_at_its_brace(self):
        """${NAME:-default} and ${NAME:=default} (a shell script, a Compose file): the default is masked, and nothing
        after the closing brace. ${NAME:?message} and ${NAME:+other} hold no value of the name's."""
        for line, want in (
                ("POSTGRES_PASSWORD: ${POSTGRES_PASSWORD:-%s}" % PW, "POSTGRES_PASSWORD: ${POSTGRES_PASSWORD:-***REDACTED***}"),
                ("POSTGRES_PASSWORD: ${POSTGRES_PASSWORD:-%s}" % WORD, "POSTGRES_PASSWORD: ${POSTGRES_PASSWORD:-***REDACTED***}"),
                ("command: run --init ${ADMIN_TOKEN:=%s} now" % PW, "command: run --init ${ADMIN_TOKEN:=***REDACTED***} now"),
                ("x: ${DB_PASSWORD:-%s}@db y" % PW, "x: ${DB_PASSWORD:-***REDACTED***}@db y"),
                ("x: ${DB_PASSWORD:-abc} ${API_TOKEN:-%s} y" % PW, "x: ${DB_PASSWORD:-abc} ${API_TOKEN:-***REDACTED***} y"),
                # a default that is itself a reference is read at the inner name
                ("x: ${DB_PASSWORD:-${FALLBACK_PASSWORD:-%s}} y" % PW,
                 "x: ${DB_PASSWORD:-${FALLBACK_PASSWORD:-***REDACTED***}} y"),
                # braces inside the default belong to it
                ("x: ${DB_PASSWORD:-%s{b}%s} y" % (PW, PW), "x: ${DB_PASSWORD:-***REDACTED***} y"),
                # a reference that never closes on its line is read as any other value
                ("x: ${DB_PASSWORD:-%s y" % PW, "x: ${DB_PASSWORD:-***REDACTED*** y")):
            self.assertEqual(jh_core.redact_secrets(line, True), want)
        for line in ("POSTGRES_PASSWORD: ${POSTGRES_PASSWORD:?set it in .env}", "x: ${DB_PASSWORD:-${OTHER}} y",
                     "command: run ${API_TOKEN:+--token-file /run/secrets/x} now", "x: ${DB_PASSWORD:0:8} y",
                     "x: ${CACHE_KEY:-%s} y" % WORD, "x: ${DB_PASSWORD:-} y", "x: ${DB_PASSWORD:-abc} y"):
            self.assertEqual(jh_core.redact_secrets(line, True), line)
        # in code or prose a default of letters only reads as a word, as any unquoted value there does
        self.assertIn(WORD, jh_core.redact_secrets("POSTGRES_PASSWORD: ${POSTGRES_PASSWORD:-%s}" % WORD))
        self.assertEqual(jh_core.redact_secrets("echo ${POSTGRES_PASSWORD:-%s} now" % PW),
                         "echo ${POSTGRES_PASSWORD:-***REDACTED***} now")

    def test_a_url_keeps_its_host_when_its_password_is_a_reference(self):
        """user:${DB_PASSWORD:-default}@host: the password is masked whole and the mask ends at the '@', so evidence
        keeps the host and a map snippet shows the host and never the user name."""
        for line in ("DATABASE_URL: postgresql://app_user:${DB_PASSWORD:-%s}@db-main:5432/app" % PW,
                     "DATABASE_URL: postgresql://app_user:${DB_PASSWORD:-%s}@db-main:5432/app" % WORD,
                     "DATABASE_URL: postgresql://app_user:${DB_PASSWORD:?set it}@db-main:5432/app",
                     "DATABASE_URL: postgresql://app_user:${DB_PASSWORD:-${OTHER} x}@db-main:5432/app",
                     "- DATABASE_URL=postgresql://app_user:${DB_PASSWORD:-%s}@db-main:5432/app" % PW,
                     'psql "postgresql://app_user:${DB_PASSWORD:-%s}@db-main:5432/app" -c "select 1"' % PW):
            evidence = jh_core.redact_secrets(line, True)
            self.assertFalse(shown(evidence), line)
            self.assertIn("postgresql://app_user:***REDACTED***@db-main:5432/app", evidence, line)
            snippet = G.sanitize_text(line, 200, True, True)
            self.assertNotIn("app_user", snippet, line)
            self.assertIn("postgresql://db-main:5432/…", snippet, line)
        # the user name of a URL is no setting: what follows its colon is the URL's password, as far as the '@'
        line = "GIT_URL: https://token:%s@git.example.com/org/repo.git" % PW
        self.assertEqual(jh_core.redact_secrets(line, True),
                         "GIT_URL: https://token:***REDACTED***@git.example.com/org/repo.git")
        self.assertEqual(G.sanitize_text(line, 200, True, True), "GIT_URL: https://git.example.com/…")
        # Go's DSN and Oracle's thin URL are read the same way
        self.assertEqual(G.sanitize_text("DB_DSN: app_user:${DB_PASS:-%s}@tcp(db:3306)/app" % PW, 200, True, True),
                         "DB_DSN: <redacted>:***REDACTED***@tcp(db:3306)/app")
        self.assertEqual(jh_core.redact_secrets("jdbc: jdbc:oracle:thin:app_user/${ORA_PASS:?set it}@db-main:1521/x", True),
                         "jdbc: jdbc:oracle:thin:app_user/***REDACTED***@db-main:1521/x")
        # white space outside a reference still ends the URL, and so does a reference that never closes
        for line in ("url: postgresql://app_user:${DB_PASSWORD} now@db-main:5432/app",
                     "url: postgresql://app_user:${DB_PASSWORD now@db-main:5432/app"):
            self.assertNotIn("***REDACTED***@db-main", jh_core.redact_secrets(line, True), line)

    def test_a_url_whose_authority_ends_in_a_mask_shows_no_host(self):
        """When a mask has taken the rest of a URL's authority, its '@' included, what stands before the mask may
        be a user name as well as a host: a snippet shows neither."""
        self.assertEqual(G.sanitize_text("DATABASE_URL: postgresql://app_user:***REDACTED***", 200),
                         "DATABASE_URL: postgresql://<redacted>")
        self.assertEqual(G.sanitize_text("u: redis://cache:***REDACTED***/0", 200), "u: redis://<redacted>")
        # user information that still has its '@', and a mask after the authority, are read as before
        self.assertEqual(G.sanitize_text("u: redis://***REDACTED***@cache:6379/0", 200), "u: redis://cache:6379/…")
        self.assertEqual(G.sanitize_text("x = https://api.example.com?key=***REDACTED***", 200),
                         "x = https://api.example.com?<redacted>")

    def test_an_email_address_in_a_snippet_is_masked_as_before(self):
        """Addresses are found from their '@' now, with the same result as the pattern that read them forwards."""
        for text in ("mail ops@db.example.com now", "a.b+c%d@x-y.example.org", "a@b@c.example.com", "x@y", "@example.com",
                     "to: first.last@example.com, second@sub.example.org;", "user@host.example.com:5432/app",
                     ".." + "@" + "a.example.org"):
            self.assertEqual(G._mask_emails(text), G._EMAIL_RE.sub("<redacted-email>", text), text)
        self.assertEqual(G._mask_emails("mail ops@db.example.com now"), "mail <redacted-email> now")

    def test_a_credential_in_a_query_is_read_once(self):
        line = "https://files.example.net/get?token=%s?token=%s&x=1" % (PW, PW)
        self.assertEqual(jh_core.redact_secrets(line), "https://files.example.net/get?token=***REDACTED***&x=1")

    def test_a_setting_is_read_where_it_opens_any_line_of_the_text(self):
        """password VALUE is read where it opens a line of a data file, on the first line and on a later one."""
        text = "port 6379\n  password %s\nsay the password %s here\n" % (WORD, WORD)
        self.assertEqual(jh_core.redact_secrets(text, True),
                         "port 6379\n  password ***REDACTED***\nsay the password %s here\n" % WORD)
        self.assertEqual(jh_core.redact_secrets("\tpassword %s" % WORD, True), "\tpassword ***REDACTED***")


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
