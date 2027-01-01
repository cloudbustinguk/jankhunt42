"""JH101: a credential given as the fallback of an environment read is a literal in the source, used wherever the
variable is not set. A line that reads the environment is otherwise skipped (os.environ, getenv, process.env, ENV[...],
${...}); on such a line the fallback alone is read, so the read itself, a comment beside it and the variable's name are
not. A placeholder word keeps it quiet only as a part of the fallback itself.

Every token below is invented and assembled at run time, so this file holds none of them whole."""
import json
import os
import shutil
import tempfile
import unittest

from _util import run_cli

GITHUB = "ghp_" + "Kq8Zt3Lm9Xw2Rb7N" + "c4Vf6Hj1Pd5Sg0Ty2Ua4"
STRIPE = "sk_live_" + "4eC39HqLyjWD" + "arjtT1zdp7dc"
DSN_PASSWORD = "Rt7mQ2vX" + "9kLp"
DSN = "postgres://app:" + DSN_PASSWORD + "@db.internal:5432/app"

FOUND = {
    "settings.py": 'STRIPE_KEY = os.environ.get("STRIPE_KEY", "%s")\n' % STRIPE,
    "called_example.py": 'STRIPE_KEY = os.environ.get("STRIPE_KEY", "%s")  # example\n' % STRIPE,       # (the word excuses nothing)
    "config/github.py": 'TOKEN = os.getenv("GH_TOKEN", default="%s")\n' % GITHUB,
    "boot.py": 'os.environ.setdefault("GH_TOKEN", "%s")\n' % GITHUB,
    "keys.py": 'STRIPE_KEY = os.environ.get("STRIPE_KEY") or "%s"\n' % STRIPE,
    "db.py": 'DATABASE_URL = os.environ.get("DATABASE_URL", "%s")\n' % DSN,
    "server/pay.js": 'const key = process.env.STRIPE_KEY || "%s";\n' % STRIPE,
    "server/gh.ts": "const token = process.env['GH_TOKEN'] ?? '%s';\n" % GITHUB,
    "server/env.js": 'const { PORT = "3000", STRIPE_KEY = "%s" } = process.env;\n' % STRIPE,
    "web/pay.php": "<?php\n$key = getenv('STRIPE_KEY') ?: '%s';\n" % STRIPE,
    "lib/github.rb": "TOKEN = ENV['GH_TOKEN'] || '%s'\n" % GITHUB,
    "src/Github.cs": 'var token = Environment.GetEnvironmentVariable("GH_TOKEN") ?? "%s";\n' % GITHUB,
    "cmd/pay.go": 'package main\n\nvar key = getEnv("STRIPE_KEY", "%s")\n' % STRIPE,
    "src/Pay.java": 'String key = System.getenv().getOrDefault("STRIPE_KEY", "%s");\n' % STRIPE,
    "deploy.sh": "TOKEN=${GH_TOKEN:-%s}\n" % GITHUB,
}
EXPECTED = {("settings.py", 1), ("config/github.py", 1), ("boot.py", 1), ("keys.py", 1), ("db.py", 1),
            ("server/pay.js", 1), ("server/gh.ts", 1), ("server/env.js", 1), ("web/pay.php", 2),
            ("lib/github.rb", 1), ("called_example.py", 1), ("src/Github.cs", 1), ("cmd/pay.go", 3), ("src/Pay.java", 1), ("deploy.sh", 1)}

# a fallback in commented-out code: still in the repository, but it does not run
COMMENTED = {
    "old/settings.py": '#     STRIPE_KEY = os.getenv("STRIPE_KEY", "%s")\n' % STRIPE,
    "old/pay.js": '// const key = process.env.STRIPE_KEY || "%s";\n' % STRIPE,
}

# reads of the environment with no credential as their fallback, or with a placeholder as it
QUIET = {
    "quiet/placeholder.py": 'STRIPE_KEY = os.environ.get("STRIPE_KEY", "your-stripe-key")\n',
    "quiet/changeme.py": 'STRIPE_KEY = os.environ.get("STRIPE_KEY", "sk_live_changeme")\n',
    "quiet/local_db.py": 'URL = os.environ.get("DATABASE_URL", "postgres://postgres:postgres@localhost/app")\n',
    "quiet/empty.js": 'const key = process.env.STRIPE_KEY || "";\n',
    "quiet/compose.yml": "services:\n  db:\n    environment:\n      POSTGRES_PASSWORD: ${POSTGRES_PASSWORD:-postgres}\n",
    "quiet/shell_name.sh": "echo ${%s}\n" % "GH_TOKEN",
}

# a whole key beside the read, in a comment, an argument or the variable's name: it is in the repository all the same, and is no fallback
BESIDE = {
    "beside/name.py": 'STRIPE_KEY = os.environ.get("%s")\n' % STRIPE,
    "beside/comment.py": 'STRIPE_KEY = os.environ["STRIPE_KEY"]  # was %s\n' % STRIPE,
    "beside/comment_after_fallback.py": 'STRIPE_KEY = os.environ.get("STRIPE_KEY", "dev")  # was %s\n' % STRIPE,
    "beside/argument.js": 'log(process.env.STRIPE_KEY, "%s");\n' % STRIPE,
    "beside/destructure_name.js": 'const { STRIPE_KEY: stripe = "dev" } = process.env; // %s\n' % STRIPE,
}


def write(root, files):
    for rel, text in files.items():
        path = os.path.join(root, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)


class EnvironmentFallbacks(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root = tempfile.mkdtemp(prefix="jh-env-fallback-")
        write(cls.root, dict(FOUND, **QUIET, **COMMENTED, **BESIDE))
        cls.out = run_cli("scan", cls.root, "--json", "--min-severity", "info", "--no-progress", "--rule", "JH101").stdout
        cls.found = json.loads(cls.out)["findings"]

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.root, ignore_errors=True)

    def test_a_credential_fallback_is_found_in_each_language(self):
        got = {(f["path"], f["line"]) for f in self.found if f["rule"] == "JH101"}
        self.assertEqual(EXPECTED - got, set())
        for f in self.found:
            if (f["path"], f["line"]) in EXPECTED:
                self.assertEqual(f["severity"], "critical", f)

    def test_the_finding_says_it_is_a_fallback(self):
        for f in self.found:
            if (f["path"], f["line"]) in EXPECTED:
                self.assertIn("It is the fallback of an environment read, so it is the value wherever the variable is "
                              "not set.", f["message"], f)

    def test_a_fallback_in_a_comment_is_found_and_said_not_to_run(self):
        got = {f["path"]: f for f in self.found if f["path"].startswith("old/")}
        self.assertEqual(set(got), set(COMMENTED))
        for f in got.values():
            self.assertIn("It is the fallback of an environment read in a comment: it does not run, but anyone with "
                          "repository access has it.", f["message"], f)
            self.assertNotIn("wherever the variable is not set", f["message"], f)

    def test_the_column_is_the_fallbacks(self):
        line = {f["path"]: f for f in self.found}["settings.py"]
        self.assertEqual(line["column"], FOUND["settings.py"].index(STRIPE) + 1)

    def test_a_key_beside_the_read_is_found_and_no_fallback(self):
        got = {f["path"]: f for f in self.found if f["path"].startswith("beside/")}
        self.assertEqual(set(got), set(BESIDE))
        for f in got.values():
            self.assertNotIn("fallback", f["message"], f)

    def test_the_read_and_placeholders_stay_quiet(self):
        self.assertEqual([(f["path"], f["line"]) for f in self.found if f["path"].startswith("quiet/")], [])

    def test_no_token_reaches_the_report(self):
        for token in (GITHUB, STRIPE, DSN_PASSWORD):
            self.assertNotIn(token, self.out)


if __name__ == "__main__":
    unittest.main()
