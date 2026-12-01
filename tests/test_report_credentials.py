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
        tmp = tempfile.TemporaryDirectory(prefix="jh-report-credentials-")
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


# ---------------------------------------------------------------------------------------------------------------
# MCP server packages in the map and in capability changes
# ---------------------------------------------------------------------------------------------------------------

T1 = "Qz7Lm2" + "Rt9Vb4Kx8Wn3Pd"
T2 = "Hh4Jk8" + "Mn2Pq6Rs1Tv5"
T3 = "Ww93Yy" + "71Zz55"
T4 = "Tt77vK" + "c8Md4Ze"
T5 = "Pp31aB" + "c9Xy7" + AT + "xx"
MCP_SECRETS = (T1, T2, T3, T4, "Pp31aB")


def mcp_config():
    return json.dumps({"mcpServers": {
        "a": {"command": "uvx", "args": ["--from", "git+https://oauth2:" + T1 + AT + "gitlab.example.com/platform/mcp-tools.git",
                                         "mcp-tools"]},
        "b": {"command": "npx", "args": ["-y", "git+https://x-access-token:" + T2 + AT + "gitlab.example.com/o/r.git"]},
        "c": {"command": "docker", "args": ["run", "-i", "https://user:" + T3 + AT + "registry.example.net/img:1"]},
        "d": {"command": "API_KEY=" + T4 + " node", "args": ["server.js"]},
        "e": {"command": "npx", "args": ["-y", "https://deploy:" + T5 + AT + "npm.example.com/x.tgz"]},
        "f": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-github"]},
        "g": {"command": "uvx", "args": ["--from", "git+https://github.com/o/r.git", "srv"]},
        "h": {"command": "cmd", "args": ["/c", "npx", "-y", "git+ssh://git" + AT + "github.com/o/tools.git"]},
    }}, indent=1)


class McpPackages(Folder):
    """Up to 4.23.2 the map stored an MCP server's package as read from its arguments, and npx cuts a package at its
    last '@', so for a URL with user information the part kept was scheme://user:TOKEN; the map also showed an
    environment assignment in the command whole."""

    def test_map_shows_no_credential(self):
        root = self.folder({".mcp.json": mcp_config()})
        out = self.cli("map", root, "--json")
        for secret in MCP_SECRETS:
            self.assertNotIn(secret, out)
            self.assertNotIn(secret, self.cli("map", root, "--html"))
        rep = json.loads(out)
        attrs = {n["attributes"].get("mcp_server"): n["attributes"] for n in rep["graph"]["nodes"]
                 if n["attributes"].get("platform") == "mcp"}
        self.assertEqual(attrs["a"]["package"], "git+https://gitlab.example.com/platform/mcp-tools.git")
        self.assertEqual(attrs["b"]["package"], "git+https://gitlab.example.com/o/r.git")
        self.assertEqual(attrs["c"]["package"], "https://registry.example.net/img:1")
        self.assertTrue(attrs["c"]["pinned"])
        self.assertEqual(attrs["d"]["command"], "API_KEY=***REDACTED*** node")
        self.assertEqual(attrs["e"]["package"], "https://npm.example.com/x.tgz")
        # ordinary values come back as written
        self.assertEqual(attrs["f"]["package"], "@modelcontextprotocol/server-github")
        self.assertEqual(attrs["g"]["package"], "git+https://github.com/o/r.git")
        self.assertEqual(attrs["g"]["command"], "uvx")
        assumptions = [a for e in rep["graph"]["edges"] for a in e["assumptions"] if a.startswith("unpinned")]
        self.assertIn("unpinned: every start runs the newest release of git+https://gitlab.example.com/o/r.git", assumptions)

    def test_user_information_reader(self):
        f = jh_map._without_url_user_info
        self.assertEqual(f("--from=git+https://oauth2:" + T1 + AT + "gitlab.example.com/o/r.git"),
                         "--from=git+https://gitlab.example.com/o/r.git")
        self.assertEqual(f("https://user:" + "p/q" + AT + "reg.example.net/img:1"), "https://reg.example.net/img:1")
        self.assertEqual(f("https://h.example/r?u=https://u:" + T3 + AT + "x.example/p"), "https://h.example/r?u=https://x.example/p")
        self.assertEqual(f("https://" + "ab12" * 5 + AT + "x.example/p"), "https://x.example/p")
        for plain in ("ssh://git" + AT + "github.com/o/r.git", "@modelcontextprotocol/server-github@1.2.3",
                      "https://example.com:8080/@scope", "postgres://db:5432/app?user=a" + AT + "b", "-y"):
            self.assertEqual(f(plain), plain)

    def test_user_information_reader_time(self):
        for text in ("a://" * 250000, "a://b:" * 160000, "https://" + "a" * 1000000):
            start = time.process_time()
            jh_map._without_url_user_info(text)
            self.assertLess(time.process_time() - start, 5.0)


def _report(root):
    _, col = jh_map.collect_worktree(root, [], [], 1000, 1000000)
    return jh_map.build_report(col, root, "x", "git:" + "0" * 40, "0" * 40), col


class CapabilityLaunch(Folder):
    """Up to 4.23.2 a capability change kept the MCP launch package as read, so a URL password in an npx or uvx
    package was written into capability_delta in passport JSON and HTML."""

    G_TOK = "gh" + "p_" + "a1B2" * 9
    L_TOK = "glpat-" + "Qx7Vb2Nm" + "9Lk4Jh6Gf3Ds"

    def delta(self, base_cfg, head_cfg):
        base = self.folder({"app.py": "value = 1\n", **({".mcp.json": json.dumps(base_cfg)} if base_cfg else {})})
        head = self.folder({"app.py": "value = 1\n", ".mcp.json": json.dumps(head_cfg)})
        (rb, cb), (rh, ch) = _report(base), _report(head)
        return C.compare(rb, rh, cb.items, ch.items, None, {})

    def test_no_password_in_delta(self):
        d = self.delta(None, {"mcpServers": {
            "a": {"command": "npx", "args": ["-y", "https://deploy:" + self.G_TOK + AT + "gitlab.example.com/x.tgz"]},
            "b": {"command": "uvx", "args": ["--from", "git+https://oauth2:" + self.L_TOK + AT + "gitlab.example.com/o/r.git", "srv"]},
            "c": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-github"]}}})
        text = json.dumps(d)
        html = jh_explorer.render_passport({"capability_delta": d, "subject": {"name": "x"}})
        for secret in (self.G_TOK, self.L_TOK):
            self.assertNotIn(secret, text)
            self.assertNotIn(secret, html)
        packages = sorted(r["target"]["launch"]["package"] for r in d["requests"] if (r["target"].get("launch") or {}))
        self.assertEqual(packages, ["@modelcontextprotocol/server-github", "git+https://gitlab.example.com/o/r.git",
                                    "https://gitlab.example.com/x.tgz"])

    def test_mask_changes_no_request(self):
        # the id is computed from the package as written, as in 4.23.2: a server whose password changes is still a
        # new request, although both packages are shown the same
        other = "Zy98Xw76" + "Vu54Ts32"
        server = lambda tok: {"mcpServers": {"s": {"command": "uvx", "args": [
            "--from", "git+https://oauth2:" + tok + AT + "gitlab.example.com/o/r.git", "srv"]}}}
        d = self.delta(server(self.L_TOK), server(other))
        text = json.dumps(d)
        self.assertNotIn(self.L_TOK, text)
        self.assertNotIn(other, text)
        self.assertEqual(d["counts"]["total"], 1)
        self.assertEqual([r["target"]["launch"]["package"] for r in d["requests"]],
                         ["git+https://gitlab.example.com/o/r.git"])

    def test_distinct_paths_stay_distinct(self):
        good = {"mcpServers": {"s": {"command": "uvx", "args": ["--from", "git+https://github.com/good/r.git", "srv"]}}}
        evil = {"mcpServers": {"s": {"command": "uvx", "args": ["--from", "git+https://github.com/evil/r.git", "srv"]}}}
        d = self.delta(good, evil)
        self.assertEqual(d["counts"]["total"], 1)
        self.assertEqual([r["target"]["launch"]["package"] for r in d["requests"]], ["git+https://github.com/evil/r.git"])


# ---------------------------------------------------------------------------------------------------------------
# OpenAPI path keys
# ---------------------------------------------------------------------------------------------------------------

GH_PATH_TOK = "gh" + "p_" + "A1b2C3d4E5f6G7h8I9j0" + "K1l2M3n4O5p6Q7r8"
SK_PATH_TOK = "sk_" + "live_" + "Zx81kQpLm29VbTr05NcYd3Wf"
PATH_PW = "Hunter2-" + "Sup3rS3cret!"


class OpenApiPaths(Folder):
    """Up to 4.23.2 an OpenAPI path key was stored with control characters removed only, so a token in a known
    format or a password= value in a path was shown whole in map JSON and HTML."""

    def spec(self):
        return ("openapi: 3.0.0\ninfo: {title: t, version: '1'}\nservers:\n  - url: https://api.partner.example/v1\npaths:\n"
                "  /pets:\n    get: {}\n"
                "  /users/{userId}/token:\n    get: {}\n"
                "  /api/v1/organizations/members/invitations/accept-all:\n    post: {}\n"
                "  /v1/items/" + GH_PATH_TOK + ":\n    get: {}\n"
                '  "/hook?api_key=' + SK_PATH_TOK + '":\n    post: {}\n'
                '  "/login?password=' + PATH_PW + '":\n    get: {}\n')

    def operations(self, rep):
        return [op for n in rep["graph"]["nodes"] for key in ("exposes", "openapi_operations")
                for op in n["attributes"].get(key) or [] if isinstance(op, str)]

    def check(self, root):
        out = self.cli("map", root, "--json")
        html = self.cli("map", root, "--html")
        for secret in (GH_PATH_TOK, SK_PATH_TOK, PATH_PW):
            self.assertNotIn(secret, out)
            self.assertNotIn(secret, html)
        ops = self.operations(json.loads(out))
        for want in ("GET /pets", "GET /users/{userId}/token", "POST /api/v1/organizations/members/invitations/accept-all",
                     "GET /v1/items/***REDACTED-TOKEN***", "POST /hook?api_key=***REDACTED***",
                     "GET /login?password=***REDACTED***"):
            self.assertIn(want, ops)

    def test_application_operations(self):
        self.check(self.folder({"openapi.yaml": self.spec()}))

    def test_upstream_operations(self):
        self.check(self.folder({"openapi.yaml": self.spec(),
                                "app.js": "fetch('https://api.partner.example/v1/items').then(r => r.json());\n"}))


if __name__ == "__main__":
    unittest.main()
