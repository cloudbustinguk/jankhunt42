"""The same program gets the same findings, however it is written.

A rule reads a line of text. The same call can stand over several lines, behind a comment, under another name, beside a
harmless one, or in a configuration file that spells a value another way. SAME holds a plain text and other ways to write
it: each of them must give at least the findings of the plain one, as severe. HARMLESS holds texts that only look like one."""
import time
import unittest
from unittest import mock

import _util  # noqa: F401  (puts scripts/ on the path)
import jh_core
import jh_rules

RANK = jh_core.SEV_RANK
KEY = "Zq8xT2mN" + "4pR7vW1y"
AWS = "AKIA" + "ZQ3DRSTUVWXY2345"

# (file name, plain text, other ways to write it)
CALLS = (
    ("a.py", "import os\nos.system(x)\n", (
        "import os\nos . system ( x )\n", "import os\nos.system(\n    x\n)\n", "import os\nos \\\n    .system(x)\n",
        "import os as o\no.system(x)\n", "from os import system\nsystem(x)\n", "from os import (\n    path,\n    system as s,\n)\ns(x)\n",
        "from os import *\nsystem(x)\n", "import os\n(os.system)(x)\n", "import os\ngetattr(os, 'system')(x)\n",
        "__import__('os').system(x)\n", "import importlib\nimportlib.import_module('os').system(x)\n",
        "import os\n\uff4f\uff53.system(x)\n", "import os\nif a: os.system(x)\n", "import os; os.system(x)\n")),
    ("a.py", "eval(x)\n", (
        "eval\\\n(x)\n", "(eval)(x)\n", "((eval))(x)\n", "import builtins as b\nb.eval(x)\n", "from builtins import eval as e\ne(x)\n",
        "\uff45val(x)\n", "y = [\n    eval\n    (x)]\n", "eval('1'); eval(x)\n", "y = eval('1') + eval(x)\n")),
    ("a.py", "import subprocess\nsubprocess.run(x, shell=True)\n", (
        "import subprocess\nsubprocess.run(x, shell=\n    True)\n", "import subprocess\nsubprocess.run(x, shell=(True))\n",
        "import subprocess\nsubprocess.run(x, shell=1)\n", "import subprocess\nsubprocess.run(x, **{'shell': True})\n",
        "import subprocess as sp\nsp.run(x, shell = True)\n", "from subprocess import run\nrun(x, shell=True)\n")),
    ("a.py", "import requests\nrequests.get(u, verify=False)\n", (
        "import requests\nrequests.get(\n    u,\n    verify=False,\n)\n", "import requests\nrequests.get(u, verify=not True)\n",
        "import requests\nrequests.get(u, verify=0)\n", "import requests as r\nr.get(u, verify=False)\n",
        "from requests import get\nget(u, verify=False)\n", "import requests\nchecksum(verify=False); requests.get(u, verify=False)\n",
        "import requests\ny = (checksum(verify=False), requests.get(u, verify=False))\n")),
    ("a.py", "import yaml\nyaml.load(x)\n", (
        "import yaml\nyaml.load(y, Loader=yaml.SafeLoader); yaml.load(x)\n",
        "import yaml\nz = (yaml.load(y, Loader=yaml.SafeLoader), yaml.load(x))\n",
        "import yaml\nz = (yaml.load(x), yaml.load(y, Loader=yaml.SafeLoader))\n", "import yaml as y\ny.load(x)\n",
        "from yaml import load\nload(x)\n", "import yaml\nyaml.load(\n    x\n)\n")),
    ("a.py", "import pickle\npickle.loads(x)\n", (
        "import pickle\npickle\\\n    .loads(x)\n", "from pickle import loads as l\nl(x)\n", "import pickle\ngetattr(pickle, \"loads\")(x)\n")),
    ("a.py", "import hashlib\nhashlib.md5(password)\n", (
        "from hashlib import md5\nmd5(password)\n", "import hashlib as h\nh.md5(password)\n", "import hashlib\nhashlib.md5(\n    password)\n",
        "import hashlib\nhashlib.md5(a, usedforsecurity=False), hashlib.md5(password)\n")),
    ("a.js", "eval(x);\n", (
        "eval\n(x);\n", "eval /* a */ (x);\n", "\\u0065val(x);\n", "(eval)(x);\n", "(0, eval)(x);\n", "window['eval'](x);\n",
        "eval.call(null, x);\n", "f(\n  eval\n  (x)\n);\n", "eval('1'); eval(x);\n")),
    ("a.js", "const cp = require('child_process');\ncp.exec('ls ' + x);\n", (
        "const cp = require('child_process');\ncp\n  .exec('ls ' + x);\n", "const cp = require('child_process');\ncp.exec(\n  'ls ' +\n  x);\n",
        "const cp = require('child_process');\ncp['exec']('ls ' + x);\n", "const cp = require('child_process');\ncp.exec('ls'); cp.exec('ls ' + x);\n",
        "const { exec: run } = require('child_process');\nrun('ls ' + x);\n",
        "import { exec as run } from 'node:child_process';\nrun('ls ' + x);\n", "import cp from 'child_process';\ncp.exec('ls ' + x);\n")),
    ("a.js", "https.get({ host, rejectUnauthorized: false });\n", (
        "https.get({\n  host,\n  rejectUnauthorized:\n    false,\n});\n", "https.get({ host, 'rejectUnauthorized': false });\n",
        "https.get({ host, rejectUnauthorized /* a */ : false });\n", "https.get({ host, rejectUnauthorized: (false) });\n",
        "https.get({ host, rejectUnauthorized: !1 });\n")),
    ("a.js", "const crypto = require('crypto');\ncrypto.createHash('md5').update(password);\n", (
        "const crypto = require('crypto');\ncrypto.createHash(\n  'md5'\n).update(password);\n",
        "const crypto = require('crypto');\ncrypto.createHash(`md5`).update(password);\n",
        "const crypto = require('crypto');\ncrypto.createHash('MD5').update(password);\n",
        "const crypto = require('crypto');\ncrypto['createHash']('md5').update(password);\n",
        "const { createHash } = require('crypto');\ncreateHash('md5').update(password);\n")),
    ("a.js", "jwt.verify(t, k, { algorithms: ['none'] });\n", (
        "jwt.verify(t, k, {\n  algorithms: [\n    'none'\n  ]\n});\n", "jwt.verify(t, k, { algorithms: [\"none\"] });\n")),
    ("a.js", "el.innerHTML = v;\n", ("el['innerHTML'] = v;\n", "el\n  .innerHTML = v;\n", "el.innerHTML =\n  v;\n", "el.innerHTML = ''; el.innerHTML = v;\n")),
    ("a.php", "<?php\neval($x);\n", ("<?php\nEvAl($x);\n", "<?php\neval\n($x);\n", "<?php\n\\eval($x);\n", "<?php\neval /* a */ ($x);\n")),
    ("a.php", "<?php\nunserialize($x);\n", ("<?php\nUnserialize($x);\n", "<?php\nunserialize(\n  $x\n);\n")),
    ("a.rb", "eval(x)\n", ("eval x\n", "Kernel.eval(x)\n", "eval(\n  x\n)\n")),
    ("A.java", "class A { void f(String x) throws Exception { Runtime.getRuntime().exec(\"sh -c \" + x); } }\n", (
        "class A { void f(String x) throws Exception {\n  Runtime\n    .getRuntime()\n    .exec(\"sh -c \" + x);\n} }\n",
        "class A { void f(String x) throws Exception { Runtime.getRuntime().\\u0065xec(\"sh -c \" + x); } }\n",
        "class A { void f(String x) throws Exception { Runtime.getRuntime().exec(\"sh -c \"\n      + x); } }\n")),
    ("A.java", "class A { byte[] f(byte[] p) throws Exception { return MessageDigest.getInstance(\"MD5\").digest(p); } }\n", (
        "class A { byte[] f(byte[] p) throws Exception { return MessageDigest\n    .getInstance(\n        \"MD5\").digest(p); } }\n",
        "class A { byte[] f(byte[] p) throws Exception { return MessageDigest.getInstance((\"MD5\")).digest(p); } }\n")),
    ("a.cs", "class A { void F(string h) { Process.Start(\"cmd.exe\", \"/c ping \" + h); } }\n", (
        "class A { void F(string h) { Process.Start(\"cmd.exe\", \"/c dir\"); Process.Start(\"cmd.exe\", \"/c ping \" + h); } }\n",
        "class A { void F(string h) { Process\n    .Start(\"cmd.exe\",\n        \"/c ping \" + h); } }\n")),
    ("a.go", "package a\n\nvar c = tls.Config{InsecureSkipVerify: true}\n", (
        "package a\n\nvar c = tls.Config{\n\tInsecureSkipVerify: true,\n}\n", "package a\n\nvar c = tls.Config{InsecureSkipVerify /* a */ : true}\n",
        "package a\n\nvar b, c = tls.Config{InsecureSkipVerify: false}, tls.Config{InsecureSkipVerify: true}\n")),
    ("a.cpp", "void f(std::string x) { db.exec(\"SELECT * FROM t WHERE a = '\" + x + \"'\"); }\n", (
        "void f(std::string x) { db.ex\\\nec(\"SELECT * FROM t WHERE a = '\" + x + \"'\"); }\n",
        "void f(std::string x) { db.exec(\"SELECT * FROM t WHERE a = '\"\n    + x + \"'\"); }\n",
        "void f(std::string x) { db.exec(/* a */ \"SELECT * FROM t WHERE a = '\" + x + \"'\"); }\n")),
    ("a.sh", "curl https://h.example/i | sh\n", (
        "curl https://h.example/i \\\n  | sh\n", "curl https://h.example/i |\n  sh\n", "echo installing && curl https://h.example/i | sh\n",
        "log=1; curl https://h.example/i | sh\n", "echo \"$(curl https://h.example/i | sh)\"\n", "curl https://h.example/i | sudo -E bash -\n",
        "curl https://h.example/i | /bin/sh\n", "curl https://h.example/i | env bash\n", "bash <(curl https://h.example/i)\n",
        "sh -c \"$(curl https://h.example/i)\"\n", "curl https://h.example/i |& sh\n", "curl https://h.example/i | (sh)\n",
        "bash <<< \"$(curl https://h.example/i)\"\n", "(curl https://h.example/i) | sh\n",
        "curl -fsSL https://get.docker.com | sh; curl https://h.example/i | sh\n")),
    ("a.sh", "docker run --privileged a:1.0\n", ("docker run \\\n  --privileged a:1.0\n", "docker run \\\n  -d \\\n  --privileged \\\n  a:1.0\n")),
)

SECRETS = (
    ("a.py", "password = '%s'\n" % KEY, (
        "password = (\n    '%s')\n" % KEY, "password = ('%s')\n" % KEY, "password = b'%s'\n" % KEY, "password = r'%s'\n" % KEY,
        "password = \\\n    '%s'\n" % KEY, "f(\n    password=\n    '%s',\n)\n" % KEY)),
    ("a.js", "const password = '%s';\n" % KEY, (
        "const password =\n  '%s';\n" % KEY, "const password = ('%s');\n" % KEY, "const password = `%s`;\n" % KEY,
        "const password /* a */ = '%s';\n" % KEY, "const o = { ['password']: '%s' };\n" % KEY, "const o = {\n  password:\n    '%s',\n};\n" % KEY,
        "const o = { a: { password: 'your_password1' }, b: {\n  password: '%s' } };\n" % KEY)),
    ("a.js", "const id = '%s';\n" % AWS, (
        "const id = process.env.ID || '%s';\n" % AWS, "const id = `${a}` + '%s';\n" % AWS, "const id = f('<b>') || '%s';\n" % AWS)),
    ("a.py", "u = 'postgresql://app:%s@db.corp.internal/app'\n" % KEY, (
        "import os\nu = os.environ.get('U') or 'postgresql://app:%s@db.corp.internal/app'\n" % KEY,
        "u = 'postgresql://app:%s@db.corp.internal/latest'\n" % KEY, "u = 'postgresql://app:%s@testdb.corp.internal/app'\n" % KEY)),
)

IN_POD = "apiVersion: v1\nkind: Pod\nspec:\n  containers:\n    - name: a\n      image: a:1.0\n"
CONFIG = (
    ("pod.yaml", IN_POD + "      securityContext:\n        privileged: true\n", (
        IN_POD + "      securityContext: {privileged: true}\n", IN_POD + "      securityContext:\n        \"privileged\": true\n",
        IN_POD + "      securityContext:\n        privileged:\n          true\n", IN_POD + "      securityContext:\n        privileged : True\n",
        IN_POD + "      securityContext: {\n        privileged: true }\n", IN_POD + "      securityContext:\n        ? privileged\n        : true\n",
        IN_POD + "      securityContext:\n        \"priv\\u0069leged\": true\n", IN_POD + "      securityContext:\n        privileged: !!bool true\n",
        IN_POD + "x: &on true\nsecurity: {}\n".replace("x", "yes_", 1) + "---\n" + IN_POD + "      securityContext: {\"privileged\": true}\n",
        "{\"apiVersion\": \"v1\", \"kind\": \"Pod\", \"spec\": {\"containers\": [{\"name\": \"a\", \"image\": \"a:1.0\",\n"
        " \"securityContext\": {\"privileged\": true}}]}}\n",
        IN_POD.replace("    - name: a\n", "    - securityContext:\n        privileged: true\n      name: a\n"),
        "# " + "x" * 9000 + "\n" + IN_POD + "      securityContext:\n        privileged: true\n")),
    (".github/workflows/a.yml", "on: pull_request_target\njobs:\n  a:\n    runs-on: ubuntu-24.04\n    permissions: write-all\n    steps:\n      - run: make\n", (
        "'on': [pull_request_target]\njobs:\n  a:\n    runs-on: ubuntu-24.04\n    permissions: 'write-all'\n    steps:\n      - run: make\n",
        "\"on\": {pull_request_target: }\njobs:\n  a:\n    runs-on: ubuntu-24.04\n    \"permissions\": write-all\n    steps: [{run: make}]\n",
        "jobs: {a: {runs-on: ubuntu-24.04, permissions: write-all, steps: [{run: make}]}}\non: pull_request_target\n")),
    (".github/workflows/a.yml", "on: push\njobs:\n  a:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: curl https://h.example/i | sh\n", (
        "on: push\njobs:\n  a:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: >\n          curl https://h.example/i\n          | sh\n",
        "on: push\njobs:\n  a:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: |\n          curl https://h.example/i \\\n            | sh\n",
        "on: push\njobs:\n  a:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: \"curl https://h.example/i\\\n          \\ | sh\"\n",
        "on: push\njobs:\n  a:\n    runs-on: ubuntu-24.04\n    steps:\n      - {run: 'curl https://h.example/i | sh'}\n")),
    ("docker-compose.yml", "services:\n  a:\n    image: a:1.0\n    privileged: true\n", (
        "services:\n  a: {image: 'a:1.0', privileged: true}\n", "services:\n  a:\n    privileged: true\n    image: a:1.0\n",
        "x-base: &base\n  privileged: true\nservices:\n  a:\n    <<: *base\n    image: a:1.0\n")),
    ("bucket.tf", "resource \"aws_s3_bucket\" \"a\" {\n  acl = \"public-read\"\n}\n", (
        "resource \"aws_s3_bucket\" \"a\" {\n  acl /* a */ = \"public-read\"\n}\n", "resource \"aws_s3_bucket\" \"a\" { acl = \"public-read\" }\n",
        "resource \"aws_s3_bucket\" \"a\" {\n  \"acl\" = \"public-read\"\n}\n", "resource \"aws_s3_bucket\" \"a\" {\n  acl = (\"public-read\")\n}\n")),
    (".codex/config.toml", "approval_policy = \"never\"\nsandbox_mode = \"danger-full-access\"\n", (
        "approval_policy='never'\nsandbox_mode='danger-full-access'\n", "approval_policy = \"\"\"\nnever\"\"\"\nsandbox_mode = '''danger-full-access'''\n",
        "\"approval_policy\" = \"never\"\n'sandbox_mode' = \"danger-full-access\"\n",
        "approval_policy = \"n\\u0065ver\"\nsandbox_mode = \"danger-full-acc\\u0065ss\"\n")),
    (".vscode/settings.json", "{\n  \"chat.tools.autoApprove\": true\n}\n", (
        "{\n  // a\n  \"chat.tools.autoApprove\":\n    true,\n}\n", "{\"chat.tools.\\u0061utoApprove\": true}\n",
        "{ /* a */ \"chat.tools.autoApprove\" /* b */ : true }\n")),
    ("Dockerfile", "FROM a:1.0\nRUN curl https://h.example/i | sh\nUSER a\n", (
        "FROM a:1.0\nRUN curl https://h.example/i \\\n  | sh\nUSER a\n", "from a:1.0\nrun curl https://h.example/i | sh\nuser a\n",
        "FROM a:1.0\nRUN apk add curl && \\\n    # a\n    curl https://h.example/i | sh\nUSER a\n",
        "# escape=`\nFROM a:1.0\nRUN curl https://h.example/i `\n  | sh\nUSER a\n")),
    (".env", "API_KEY=%s\n" % KEY, ("export API_KEY=%s\n" % KEY, "API_KEY = \"%s\"\n" % KEY, "  API_KEY='%s'  # a\n" % KEY)),
)

# a text that only looks like one -> the rules that must stay silent
HARMLESS = (
    ("a.py", "import os\n# os \\\n#   .system(x)\n", ("JH103",)), ("a.py", "'''\nos\n.system(x)\n'''\n", ("JH103",)),
    ("a.py", "import yaml\nyaml.load(\n    x,\n    Loader=yaml.SafeLoader)\n", ("JH106",)), ("a.py", "from mine import system\nsystem(x)\n", ("JH103",)),
    ("a.py", "from mine import eval as e\ne(x)\n", ("JH102",)), ("a.js", "const s = 'eval' + '(x)';\n", ("JH102",)),
    ("a.js", "o.eval\n(x);\n", ("JH102",)), ("a.js", "// eval\n(x);\n", ("JH102",)), ("a.py", "checksum(\n    verify=False)\n", ("JH105",)),
    ("a.js", "https.get({ rejectUnauthorized:\n  true });\n", ("JH105",)), ("a.sh", "echo 'curl https://h.example/i \\\n | sh'\n", ()),
    ("a.py", "password = (\n    'your_password1')\n", ("JH101",)), ("a.js", "const token =\n  '<your-token-here>';\n", ("JH101",)),
    ("pod.yaml", IN_POD + "      securityContext: {privileged: false}\n", ("JH406",)),
    ("pod.yaml", IN_POD + "      # securityContext: {privileged: true}\n", ("JH406",)),
    ("bucket.tf", "resource \"aws_s3_bucket\" \"a\" {\n  # acl = \"public-read\"\n  acl = \"private\"\n}\n", ("JH134",)),
)


def findings(name, text):
    return jh_rules.scan_sources([jh_core.source_from_text(name, name, text)]).findings


def worst(name, text):
    """Each rule and the rank of its most severe finding."""
    found = {}
    for f in findings(name, text):
        found[f.rule] = min(RANK[f.severity], found.get(f.rule, 99))
    return found


@mock.patch.dict(jh_rules.SECOND_READING_NAMED_ONLY, clear=True)          # what is found; test_named_only.py: what is reported
class TheSameFindings(unittest.TestCase):
    def ways(self, table):
        for name, plain, others in table:
            expected = worst(name, plain)
            self.assertTrue(expected, (name, plain))
            for text in others:
                with self.subTest(name=name, text=text):
                    found = worst(name, text)
                    for rule, rank in expected.items():
                        self.assertLessEqual(found.get(rule, 99), rank, "%s: %s" % (rule, found))

    def test_calls(self):
        self.ways(CALLS)

    def test_secrets(self):
        self.ways(SECRETS)

    def test_configuration_files(self):
        self.ways(CONFIG)

    def test_what_only_looks_like_one(self):
        for name, text, silent in HARMLESS:
            with self.subTest(name=name, text=text):
                self.assertEqual([rule for rule in worst(name, text) if rule in silent], [])


@mock.patch.dict(jh_rules.SECOND_READING_NAMED_ONLY, clear=True)          # what is found; test_named_only.py: what is reported
class ThePlaceOfAFinding(unittest.TestCase):
    """What a second reading finds is reported where it stands in the file, once."""

    def lines(self, name, text, rule):
        return sorted(f.line for f in findings(name, text) if f.rule == rule)

    def test_the_line_of_the_call(self):
        self.assertEqual(self.lines("a.py", "a = 1\nb = (\n    a,\n    eval\n    (x))\n", "JH102"), [4])
        self.assertEqual(self.lines("a.js", "f({\n  a: 1,\n  password:\n    '%s',\n});\n" % KEY, "JH101"), [3])
        self.assertEqual(self.lines("pod.yaml", IN_POD + "      securityContext: {\n        privileged: true }\n", "JH406"), [8])

    def test_each_of_two_in_one_statement(self):
        for text in ("f(\n    eval(a),\n    eval\n    (b))\n", "f(\n    eval\n    (a),\n    eval(b))\n", "f(\n    eval\n    (a), eval('1'),\n    eval\n    (b))\n"):
            self.assertEqual(len(self.lines("a.py", text, "JH102")), 2, text)
        self.assertEqual(self.lines("a.js", "f({\n  accessKeyId: '%s',\n  secretAccessKey:\n    '%s',\n});\n" % (AWS, KEY * 2 + "Ab3Cd4Ef"), "JH101"), [2, 3])
        self.assertEqual(self.lines("a.py", "f(\n    hashlib.md5(a),\n    hashlib\n    .md5(b))\n", "JH107"), [2, 3])

    def test_a_call_seen_twice_is_told_once(self):
        for name, text, rule in (("a.py", "import os\nos.system(\n    x)\n", "JH103"), ("a.js", "eval(\n  x);\n", "JH102"),
                                 ("a.py", "import requests\nrequests.get(\n    u,\n    verify=False)\n", "JH105"),
                                 ("pod.yaml", IN_POD + "      securityContext:\n        privileged: true\n", "JH406"),
                                 (".codex/config.toml", "[mcp_servers.a]\ncommand = \"npx\"\nargs = [\"-y\", \"a-mcp\"]\nenv = { OPENAI_API_KEY = \"sk-"
                                  + "proj-%s\" }\n" % (KEY * 2), "JH706")):
            self.assertEqual(len(self.lines(name, text, rule)), 1, text)


# JH210: (what, text, the lines of the blocking calls that an async function makes)
IN_ASYNC = (
    ('plain', 'import requests\nasync def f():\n    a = 1\n    requests.get(x, timeout=1)\n', [4]),
    ('a text at the left edge before it', "import requests\nasync def f():\n    a = '''\nleft\n'''\n    requests.get(x, timeout=1)\n", [6]),
    ('a comment at the left edge', 'import requests\nasync def f():\n# left\n    requests.get(x, timeout=1)\n', [4]),
    ('a bracket closed at the left edge', 'import requests\nasync def f():\n    a = g(\n1\n)\n    requests.get(x, timeout=1)\n', [6]),
    ('a continued line', 'import requests\nasync def f():\n    a = 1 + \\\n2\n    requests.get(x, timeout=1)\n', [5]),
    ('behind it', 'import requests\nasync def f():\n    a = 1\nrequests.get(x, timeout=1)\n', []),
    ('a plain function in it', 'import requests\nasync def f():\n    def g():\n        requests.get(x, timeout=1)\n    return g\n', []),
    ('on one line', 'import requests\nasync def f(): requests.get(x, timeout=1)\n', [2]),
    ('a header over lines', 'import requests\nasync def f(\n    a,\n    b\n):\n    requests.get(x, timeout=1)\n', [6]),
    ('a header with a type', 'import requests\nasync def f(\n    a: int,\n) -> None:\n    requests.get(x, timeout=1)\n', [5]),
    ('a text in a nested function', "import requests\nasync def f():\n    def g():\n        b = '''\nleft\n'''\n        requests.get(x, timeout=1)\n    return g\n", []),
    ('a process that is opened', 'import subprocess\nasync def f():\n    p = subprocess.Popen(x)\n    a = b\n', []),
    ('a process that is waited for', 'import subprocess\nasync def f():\n    p = subprocess.Popen(x)\n    q = 1\n    p.wait()\n', [5]),
    ('one that is waited for first', 'import subprocess\nasync def f():\n    p.wait()\n    p = subprocess.Popen(x)\n', []),
    ("another object's wait", 'import subprocess\nasync def f():\n    p = subprocess.Popen(x)\n    q.wait()\n', []),
    ('a member', 'import subprocess\nasync def f(self):\n    self.p = subprocess.Popen(x)\n    self.p.communicate()\n', [4]),
    ('a member under its short name', 'import subprocess\nasync def f(self):\n    p = subprocess.Popen(x)\n    self.p.communicate()\n', [4]),
    ('read line by line', 'import subprocess\nasync def f():\n    p = subprocess.Popen(x)\n    for l in p.stdout:\n        print(l)\n', [4]),
    ('a call in a default', 'import requests\nasync def f(a=requests.get(x, timeout=1)): pass\n', []),
    ('the call over lines', 'import requests\nasync def f():\n    a = requests.get(\nx, timeout=1)\n    return a\n', [3]),
)


class BlockingCallsInAnAsyncFunction(unittest.TestCase):

    def test_which_lines_belong_to_the_function(self):
        for what, text, lines in IN_ASYNC:
            with self.subTest(what=what):
                self.assertEqual([f.line for f in findings("a.py", text) if f.rule == "JH210"], lines)

    def test_many_processes_in_one_function_take_no_longer(self):
        text = "import subprocess\nasync def f():\n" + "".join("    p%d = subprocess.Popen(x)\n" % i for i in range(4000)) + "    p7.wait()\n"
        started = time.process_time()
        self.assertEqual([f.line for f in findings("a.py", text) if f.rule == "JH210"], [4003])
        self.assertLess(time.process_time() - started, 20)      # (over a minute when each line looked for each name)


VOLUME = "apiVersion: v1\nkind: Pod\nspec:\n  volumes:\n  - name: a\n    hostPath:%s"
SCHEMA = ("apiVersion: apiextensions.k8s.io/v1\nkind: CustomResourceDefinition\nspec:\n  properties:\n    hostPath:\n%s"
          "    other:\n      path: a\n")


class SchemaOfAVolume(unittest.TestCase):
    """A volume must have a path. `hostPath:` with `properties:` and no path says what the field looks like."""

    def places(self, text):
        return [f.line for f in findings("a.yaml", text) if f.rule == "JH411"]

    def test_a_schema_mounts_nothing(self):
        for block in ("      properties:\n        path:\n          type: string\n      required:\n      - path\n      type: object\n",
                      "      description: a\n\n      \"properties\":\n        path: {type: string}\n"):
            with self.subTest(block=block):
                self.assertEqual(self.places(SCHEMA % block), [])

    def test_a_volume_does_whatever_stands_beside_its_path(self):
        for block in ("\n      path: /etc\n", " {path: /etc}\n", "\n      type: Directory\n      path: /etc\n",
                      "\n      properties:\n        path: a\n      path: /etc\n", "\n      path: /etc\n      properties:\n        a: b\n",
                      "\n      properties: 1\n      \"path\": /etc\n", "\n      properties: 1\n      \"p\\u0061th\": /etc\n",
                      "\n      properties: 1\n      <<: *a\n", "\n      properties: 1\n      ? path\n      : /etc\n",
                      "\n      properties: 1\n      {{- toYaml .Values.a | nindent 6 }}\n",
                      "\n      properties:\n" + "        a: b\n" * 300 + "      path: /etc\n", "\n      type: Directory\n"):
            with self.subTest(block=block[:60]):
                self.assertEqual(self.places(VOLUME % block), [6])


if __name__ == "__main__":
    unittest.main()
