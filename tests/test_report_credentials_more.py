"""Registry URLs and MCP server commands: the cases the first masking of them left open, and the organisation name it
hid by mistake.

Every value here is invented and assembled from pieces, so no file in the repository holds anything that looks like a
real credential. Each test also keeps ordinary values that must come back unchanged."""
import json
import os
import tempfile
import unittest

import _util  # noqa: F401  (puts scripts/ on the path)
from _util import run_cli
import jh_map
import jh_registry

AT = "@"
CS_TOK = "Kk4dE5fG" + "7hJ9kL1mN3pW"         # a Cloudsmith entitlement token in the path
CS_TOK2 = "Jj4dE5fG" + "7hJ9kL1mN3pW"
LOW_TOK = "a1b2c3d4" + "e5f6a7b8c9d0"        # a token in lower-case letters and digits only
Q_TOK1 = "Vv8Secret" + "QueryTok"
Q_TOK2 = "Uu8Secret" + "QueryTok"
CMD_TOK1 = "Sg5Token" + "Value99"
CMD_TOK2 = "Vg7Token" + "Value99"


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

    def policy(self, root, allowed):
        path = os.path.join(os.path.dirname(root), "policy.json")
        with open(path, "w", encoding="utf-8") as fh:
            json.dump({"allowed_registries": allowed}, fh)
        return path

    def cli(self, *args):
        proc = run_cli(*args, env={"SOURCE_DATE_EPOCH": "1700000000"})
        self.assertIn(proc.returncode, (0, 1), proc.stderr[-2000:])
        return proc.stdout


def rule(passport, rid):
    return next(r for r in passport["assessment"]["decision"]["rules"] if r["rule"] == rid)


class FuryOrganisation(Folder):
    """In the first masking of registry path tokens, the first path segment on a Gemfury host was masked whenever more
    segments followed. Every lockfile tarball URL has more segments, so the organisation name was hidden, and with a
    policy that allows https://npm.fury.io/acme/ the package source was reported outside the allowed registries."""

    def test_organisation_name_is_kept(self):
        n = jh_registry.normalize
        self.assertEqual(n("https://npm.fury.io/acme/left-pad/-/left-pad-1.3.0.tgz"),
                         "https://npm.fury.io/acme/left-pad/-/left-pad-1.3.0.tgz/")
        self.assertEqual(n("https://pypi.fury.io/acme-builds-2024/simple/"), "https://pypi.fury.io/acme-builds-2024/simple/")
        self.assertEqual(n("https://dl.cloudsmith.io/public/acme-2024/python-internal/simple/"),
                         "https://dl.cloudsmith.io/public/acme-2024/python-internal/simple/")

    def test_lockfile_under_allowed_registry_passes(self):
        root = self.folder({
            "package.json": '{"name": "x", "dependencies": {"left-pad": "1.3.0"}}\n',
            "package-lock.json": json.dumps({"name": "x", "lockfileVersion": 3, "packages": {
                "": {"name": "x", "dependencies": {"left-pad": "1.3.0"}},
                "node_modules/left-pad": {"version": "1.3.0",
                                          "resolved": "https://npm.fury.io/acme/left-pad/-/left-pad-1.3.0.tgz",
                                          "integrity": "sha512-AAAA"}}}, indent=1),
            ".npmrc": "registry=https://npm.fury.io/acme/\n"})
        policy = self.policy(root, ["https://npm.fury.io/acme/"])
        p = json.loads(self.cli("passport", root, "--json", "--policy", policy))
        self.assertEqual(rule(p, "P-SUP-001")["outcome"], "pass")
        urls = {s["url"] for s in p["package_sources"]["ecosystems"]["npm"]["sources"]}
        self.assertEqual(urls, {"https://npm.fury.io/acme/"})


class PathTokenPlaces(Folder):
    """In the first masking of registry path tokens, a trailing dot on the host (dl.cloudsmith.io.), an empty first
    segment (dl.cloudsmith.io//TOKEN/) or a dot segment left the token whole in the P-SUP-001 message and the package
    sources."""

    def test_token_masked_wherever_it_stands(self):
        n = jh_registry.normalize
        want = "/***REDACTED***/acme/python/simple/"
        self.assertEqual(n("https://dl.cloudsmith.io./" + CS_TOK + "/acme/python/simple/"), "https://dl.cloudsmith.io." + want)
        self.assertEqual(n("https://dl.cloudsmith.io//" + CS_TOK + "/acme/python/simple/"), "https://dl.cloudsmith.io/" + want)
        self.assertEqual(n("https://dl.cloudsmith.io/./" + CS_TOK + "/acme/python/simple/"), "https://dl.cloudsmith.io/." + want)
        self.assertEqual(n("https://DL.Cloudsmith.IO:443/" + CS_TOK + "/acme/python/simple"), "https://dl.cloudsmith.io:443" + want)
        self.assertEqual(n("https://pypi.fury.io/" + LOW_TOK + "/acme/"), "https://pypi.fury.io/***REDACTED***/acme/")
        self.assertEqual(n("https://pypi.fury.io/" + CS_TOK + "/"), "https://pypi.fury.io/***REDACTED***/")

    def test_ordinary_paths_unchanged(self):
        n = jh_registry.normalize
        for url in ("https://dl.cloudsmith.io/basic/my-org-123/deb-repo-2/", "https://npm.fury.io/acme/@acme/sdk-v2/-/sdk-v2-2.0.0.tgz/",
                    "https://pypi.fury.io/acme/-/ver_X1yZ2w/pkg-1.0.tar.gz/", "https://example.com/" + CS_TOK + "/simple/"):
            self.assertEqual(n(url), url)

    def test_policy_message_and_sources(self):
        root = self.folder({"requirements.txt": "requests==2.0\n"
                            "--index-url https://dl.cloudsmith.io./" + CS_TOK + "/acme/python/simple/\n"
                            "--extra-index-url https://dl.cloudsmith.io//" + CS_TOK2 + "/acme/python/simple/\n"
                            "--extra-index-url https:///simple/?token=" + Q_TOK1 + "\n"
                            "--extra-index-url https://?token=" + Q_TOK2 + "\n"})
        policy = self.policy(root, ["https://pypi.org/simple/"])
        outs = [self.cli("passport", root, *fmt, "--policy", policy) for fmt in ((), ("--md",), ("--json",), ("--html",))]
        for out in outs:
            for secret in (CS_TOK, CS_TOK2, Q_TOK1, Q_TOK2):
                self.assertNotIn(secret, out)
        p = json.loads(outs[2])
        self.assertEqual(rule(p, "P-SUP-001")["outcome"], "review")
        self.assertIn("4 package source(s)", rule(p, "P-SUP-001")["message"])


class EmptyHost(unittest.TestCase):
    """In the first fix of registry URLs, a URL with an empty host matched no host and was returned whole, so its query
    token was shown."""

    def test_query_dropped(self):
        n = jh_registry.normalize
        self.assertEqual(n("https://?token=" + Q_TOK1), "https:///")
        self.assertEqual(n("https:///simple/?token=" + Q_TOK2), "https:///simple/")
        self.assertEqual(n("HTTPS://#" + Q_TOK1), "https:///")

    def test_ordinary_values_unchanged(self):
        n = jh_registry.normalize
        self.assertEqual(n("https://pypi.org/simple"), "https://pypi.org/simple/")
        self.assertEqual(n("file:///srv/wheels"), "file:///srv/wheels")
        self.assertEqual(n("./vendor/wheels"), "./vendor/wheels")


class McpCommand(Folder):
    """In the first masking of the MCP server command attribute, the last path part was taken before the command was
    masked. That cut off 'https://', so a URL password in an environment assignment or a whole command line was no
    longer read as one and was shown in map JSON and HTML."""

    def test_url_password_in_command(self):
        root = self.folder({".mcp.json": json.dumps({"mcpServers": {
            "s": {"command": "env NPM_CONFIG_REGISTRY=https://deploy:" + CMD_TOK1 + AT + "npm.example.com npx",
                  "args": ["-y", "@acme/mcp-server"]},
            "v": {"command": "uvx --from git+https://oauth2:" + CMD_TOK2 + AT + "gitlab.example.com", "args": []},
            "o": {"command": "/usr/local/bin/node", "args": ["server.js"]}}})})
        out = self.cli("map", root, "--json")
        html = self.cli("map", root, "--html")
        for secret in (CMD_TOK1, CMD_TOK2):
            self.assertNotIn(secret, out)
            self.assertNotIn(secret, html)
        attrs = {n["attributes"].get("mcp_server"): n["attributes"] for n in json.loads(out)["graph"]["nodes"]
                 if n["attributes"].get("platform") == "mcp"}
        self.assertEqual(attrs["o"]["command"], "node")
        self.assertIn("***REDACTED***", attrs["s"]["command"])

    def test_ordinary_commands_unchanged(self):
        f = jh_map._command_name
        self.assertEqual(f("/usr/local/bin/node"), "node")
        self.assertEqual(f("C:\\Program Files\\nodejs\\npx.cmd"), "npx.cmd")
        self.assertEqual(f("python3 -m my_server --port 8080"), "python3 -m my_server --port 8080")
        self.assertEqual(f("env HOME=/srv/x node"), "x node")


if __name__ == "__main__":
    unittest.main()
