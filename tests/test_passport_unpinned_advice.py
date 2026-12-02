"""An MCP server fetched without a fixed version (JH705, minor) is advice in the passport, never a reason.

P-AGT-001 gates on agent-guardrail leads at major and above. The passport also says how many MCP servers load a
package without a fixed version, and where, in the rule's message and evidence, in governance.unpinned_mcp_servers,
in a Markdown section and in a line of the citizen brief, whether P-AGT-001 passes or not. Under the citizen profile
the repository's own config and inline pragmas cannot remove it, as they cannot remove leads."""
import json
import os
import shutil
import tempfile
import unittest

from _util import run_cli

ADVICE = "Advice, which does not change this outcome"
BRIEF = "Worth knowing, blocks nothing"


def servers(fixed=False):
    """One server on each line: files on line 3, notes on line 4, fixed on line 5."""
    version = "@1.2.3" if fixed else ""
    rows = [("files", "@example/files-server" + version), ("notes", "@example/notes-server" + version),
            ("fixed", "@example/fixed-server@2.0.1")]
    return '{\n  "mcpServers": {\n%s\n  }\n}\n' % ",\n".join(
        '    "%s": {"command": "npx", "args": ["-y", "%s"]}' % row for row in rows)


class UnpinnedAdvice(unittest.TestCase):
    def setUp(self):
        self.app = tempfile.mkdtemp(prefix="jh-advice-")
        with open(os.path.join(self.app, "main.py"), "w") as fh:
            fh.write("print('hello')\n")

    def tearDown(self):
        shutil.rmtree(self.app, ignore_errors=True)

    def write(self, rel, text):
        path = os.path.join(self.app, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as fh:
            fh.write(text)

    def passport(self, *extra):
        r = run_cli("passport", self.app, "--json", *extra)
        return json.loads(r.stdout)

    @staticmethod
    def agt(p):
        return next(r for r in p["assessment"]["decision"]["rules"] if r["rule"] == "P-AGT-001")

    def test_json_names_each_server_and_the_rule_still_passes(self):
        self.write(".mcp.json", servers())
        for profile in ("standard", "citizen"):
            with self.subTest(profile=profile):
                p = self.passport("--profile", profile)
                advice = p["governance"]["unpinned_mcp_servers"]
                self.assertEqual(advice["count"], 2)
                self.assertFalse(advice["affects_decision"])
                self.assertEqual([(r["rule"], r["path"], r["line"], r["severity"], r["server"]) for r in advice["rows"]],
                                 [("JH705", ".mcp.json", 3, "minor", "files"), ("JH705", ".mcp.json", 4, "minor", "notes")])
                self.assertIn("without a fixed version", advice["note"])
                rule = self.agt(p)
                self.assertEqual(rule["outcome"], "pass")
                self.assertTrue(rule["message"].startswith("0 agent guardrail leads. " + ADVICE), rule["message"])
                self.assertIn("2 MCP server(s) load a package without a fixed version", rule["message"])
                self.assertIn(".mcp.json:3; .mcp.json:4", rule["message"])
                self.assertEqual(rule["evidence_refs"], ["finding:JH705:.mcp.json:3", "finding:JH705:.mcp.json:4"])
                self.assertNotIn("P-AGT-001", [r["rule"] for r in p["assessment"]["decision"]["reasons"]])
                self.assertEqual(p["governance"]["agent_leads"], [])

    def test_beside_a_lead_the_outcome_is_the_leads_alone(self):
        self.write(".vscode/settings.json", '{\n  "chat.tools.autoApprove": true\n}\n')
        self.write(".mcp.json", servers(fixed=True))
        without = self.agt(self.passport())
        self.write(".mcp.json", servers())
        with_advice = self.agt(self.passport())
        self.assertEqual(without["outcome"], "review")
        self.assertEqual(with_advice["outcome"], without["outcome"])
        self.assertNotIn(ADVICE, without["message"])
        self.assertTrue(with_advice["message"].startswith(without["message"] + ". " + ADVICE), with_advice["message"])
        self.assertLessEqual(set(without["evidence_refs"]), set(with_advice["evidence_refs"]))

    def test_markdown_html_and_the_citizen_brief(self):
        self.write(".mcp.json", servers())
        md = run_cli("passport", self.app, "--md").stdout
        section = md.split("## Advice (does not change the decision)\n", 1)[1].split("\n## ", 1)[0]
        self.assertIn("2 MCP server(s) are fetched without a fixed version", section)
        self.assertIn("gets no fixes until you do", section)
        self.assertIn("files at .mcp.json:3", section)
        self.assertIn("notes at .mcp.json:4", section)
        html = run_cli("passport", self.app, "--html").stdout
        self.assertIn(ADVICE, html)
        brief = self.passport("--profile", "citizen")["governance"]["brief"]
        self.assertIn(BRIEF + ": 2 AI tool server(s) are fetched without a fixed version", "\n".join(brief))
        self.assertIn(BRIEF, run_cli("passport", self.app, "--profile", "citizen", "--md").stdout)
        self.assertIn(BRIEF, run_cli("passport", self.app, "--profile", "citizen", "--html").stdout)

    def test_absent_when_every_server_has_a_fixed_version(self):
        self.write(".mcp.json", servers(fixed=True))
        p = self.passport("--profile", "citizen")
        self.assertEqual(p["governance"]["unpinned_mcp_servers"]["count"], 0)
        self.assertEqual(p["governance"]["unpinned_mcp_servers"]["rows"], [])
        self.assertEqual((self.agt(p)["outcome"], self.agt(p)["message"], self.agt(p)["evidence_refs"]),
                         ("pass", "0 agent guardrail leads", []))
        self.assertNotIn(BRIEF, "\n".join(p["governance"]["brief"]))
        self.assertNotIn("## Advice", run_cli("passport", self.app, "--md").stdout)

    def test_repository_config_cannot_hide_it_under_the_citizen_profile(self):
        text = servers().replace('    "notes": {', '    // jankhunt42: ignore JH705 (reviewed)\n    "notes": {')
        self.write(".mcp.json", text)
        self.write(".jankhunt42.json", json.dumps({"rules": {"JH705": {"enabled": False}}}))
        std = self.passport()["governance"]["unpinned_mcp_servers"]
        cit = self.passport("--profile", "citizen")["governance"]["unpinned_mcp_servers"]
        self.assertEqual((std["count"], std["repository_suppressed"]), (0, 2))   # the standard profile honours it
        self.assertEqual((cit["count"], cit["repository_suppressed"]), (2, 2))
        self.assertEqual([r["server"] for r in cit["rows"]], ["files", "notes"])

    def test_the_shareable_copy_names_no_server_or_file(self):
        self.write(".mcp.json", servers())
        p = self.passport("--redact")
        self.assertEqual([(r["path"], r["server"]) for r in p["governance"]["unpinned_mcp_servers"]["rows"]],
                         [("file", "server-1"), ("file", "server-2")])
        self.assertEqual(self.agt(p)["message"], "0 agent guardrail leads. " + ADVICE + " (details redacted)")


if __name__ == "__main__":
    unittest.main()
