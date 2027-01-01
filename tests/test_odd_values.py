"""A value of a type nobody expects stops no command and no check: the rest of the file and of the folder is read."""
import argparse
import contextlib
import copy
import importlib.machinery
import importlib.util
import io
import json
import os
import shutil
import tempfile
import unittest

from _util import CLI, run_cli

import jh_change
import jh_core
import jh_passport
import jh_review
import jh_rules

WRONG = (None, True, 5, 1.5, "x", ["x"], [None], [[]], {"x": None}, {"": {}})
NUMBERS = (10 ** 400, -10 ** 400, 2 ** 63, float("inf"), float("nan"), "\u00b2", "9" * 5000, "\u0664\u0664\u0663")    # (the last: 443 in Arabic digits)
CONFIG = {"rules": {"JH101": False, "JH102": {"severity": "minor"}}, "paths": {"src/**": {"ignore": ["JH103"], "min_severity": "major", "severity": {"JH102": "info"}}},
          "ignore": ["b/**"], "fail_on": "critical",
          "passport": {"owners": ["@a/b"], "custodians": ["a"], "environment": "production", "data": [{"name": "x", "sensitivity": "high"}],
                       "assets": [{"id": "a", "kind": "database", "sensitivity": "high", "environment": "production"}], "purpose": "x", "operations": {"runbook": "x"}}}
INVENTORY = {"assets": [{"match": "postgresql", "sensitivity": "high", "criticality": "high", "environment": "production", "trust_domain": "internal"}],
             "grants": [{"principal": "app", "target": "postgresql", "capability": "write", "verification": "declared", "attenuation": 0.5}]}
FILES = {
    ".claude/settings.json": {"hooks": {"SessionStart": [{"matcher": "a", "hooks": [{"type": "command", "command": "ls"}]}]}, "permissions": {"allow": ["Bash(*)"], "deny": ["Read(a)"]}},
    ".cursor/cli.json": {"permissions": {"allow": ["Shell(*)"], "deny": ["Shell(rm)"]}},
    ".cursor/sandbox.json": {"networkPolicy": {"default": "deny", "allow": ["*"], "deny": ["a.example"]}, "additionalReadwritePaths": ["~"]},
    ".cursor/hooks.json": {"version": 1, "hooks": {"stop": [{"command": "ls"}]}},
    ".vscode/tasks.json": {"tasks": [{"label": "a", "command": "ls", "args": ["-l"], "runOptions": {"runOn": "folderOpen"}}]},
    ".mcp.json": {"mcpServers": {"a": {"command": "npx", "args": ["-y", "a"], "env": {"A": "b"}}}},
    ".github/workflows/a.yml": {"on": {"issue_comment": {"types": ["created"]}}, "permissions": {"contents": "write"}, "env": {"A": "b"}, "jobs": {"a": {
        "runs-on": "ubuntu-latest", "permissions": {"contents": "write"}, "steps": [{"uses": "anthropics/claude-code-action@v1", "with": {"prompt": "a"}}, {"run": "claude -p a"}]}}},
    "Workflows/F.json": {"properties": {"definition": {"triggers": {"manual": {"type": "Request", "kind": "Http", "inputs": {"triggerAuthenticationType": "All"}}},
                                                       "actions": {"a": {"type": "Http", "inputs": {"method": "GET", "uri": "http://a.example", "headers": {"Authorization": "x"}}}}}}},
}

BRANCH_RULES = {"default_branch": "main", "rulesets": [{
    "id": 1, "name": "a", "target": "branch", "enforcement": "active", "conditions": {"ref_name": {"include": ["~DEFAULT_BRANCH"], "exclude": []}},
    "bypass_actors": [{"actor_id": 1, "actor_type": "Team", "bypass_mode": "always"}],
    "rules": [{"type": "pull_request", "parameters": {"required_approving_review_count": 1, "require_code_owner_review": True}},
              {"type": "required_status_checks", "parameters": {"required_status_checks": [{"context": "a"}]}}, {"type": "deletion"}]}]}
BASELINE = {"tool": "jankhunt42", "summary": {"jank_score": 16, "jank": {"score": 16}}, "review": {"score": {"score": 16}, "summary": {"jank": {"score": 16}}},
            "findings": [{"rule": "JH103", "title": "a", "severity": "minor", "path": "a.py", "line": 2, "location": {"file": "a.py", "line": 2}, "evidence": "b"}]}


def places(value, path=()):
    yield path
    for key, inside in value.items() if isinstance(value, dict) else enumerate(value) if isinstance(value, list) else ():
        yield from places(inside, path + (key,))


def with_(value, path, new):
    if not path:
        return new
    value = copy.copy(value)
    value[path[0]] = with_(value[path[0]], path[1:], new)
    return value


class OddValues(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        loader = importlib.machinery.SourceFileLoader("jh_cli_odd", CLI)
        cls.cli = importlib.util.module_from_spec(importlib.util.spec_from_loader("jh_cli_odd", loader))
        loader.exec_module(cls.cli)

    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="jh-odd-values-")
        self.addCleanup(shutil.rmtree, self.root, True)
        self.write("a.py", "import os, psycopg2\nos.system(x)\npsycopg2.connect('postgresql://db.example/app')\n")

    def write(self, name, data):
        path = os.path.join(self.root, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as fh:
            fh.write(data if isinstance(data, bytes) else (data if isinstance(data, str) else json.dumps(data)).encode("utf-8"))
        return path

    def run_(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            status = self.cli.main(list(args))
        return status, out.getvalue(), err.getvalue()

    def test_every_value_of_a_configuration(self):
        for path in places(CONFIG):
            for new in WRONG:
                self.write(".jankhunt42.json", with_(CONFIG, path, new))
                for command in ("scan", "map", "passport") if path[:1] == ("passport",) else ("scan",):
                    with self.subTest(path=path, new=new, command=command):
                        status, out, _err = self.run_(command, self.root, "--json")
                        self.assertIn(status, (0, 1))
                        self.assertTrue(json.loads(out))

    def test_every_value_of_an_inventory(self):
        elsewhere = tempfile.mkdtemp(prefix="jh-odd-inventory-")
        self.addCleanup(shutil.rmtree, elsewhere, True)
        given = os.path.join(elsewhere, "inventory.json")
        for path in places(INVENTORY):
            for new in WRONG:
                with self.subTest(path=path, new=new):
                    with open(given, "w", encoding="utf-8") as fh:
                        json.dump(with_(INVENTORY, path, new), fh)
                    status, out, err = self.run_("map", self.root, "--json", "--inventory", given)
                    self.assertTrue(json.loads(out) if status in (0, 1) else err)

    def test_a_number_of_any_size(self):
        for text, port in (("443", 443), ("00443", 443), ("65535", 65535), (443, 443), ("0", None), ("65536", None), ("-1", None), ("", None), (None, None), (" 443", None)) + \
                tuple((n, None) for n in NUMBERS):
            with self.subTest(text=str(text)[:20]):
                self.assertEqual(jh_core.port_number(text), port)
        given = os.path.join(self.root, "inventory.json")
        for new in NUMBERS:
            shown = str(new)[:20]
            for path in (("grants", 0, "attenuation"), ("assets", 0, "match")):
                with self.subTest(new=shown, path=path):
                    self.write("inventory.json", with_(INVENTORY, path, new))
                    status, out, err = self.run_("map", self.root, "--json", "--inventory", given)
                    self.assertTrue(json.loads(out) if status in (0, 1) else err)
            for text in ("http://a.example:%s/x", "a.example:%s", "[::1]:%s"):
                with self.subTest(new=shown, text=text):
                    self.write("b.py", "import requests\nrequests.get('%s')\n" % (text % new))
                    status, out, _err = self.run_("map", self.root, "--json")
                    self.assertIn(status, (0, 1))
                    self.assertTrue(json.loads(out))
        for path in places(BASELINE):
            for new in NUMBERS:
                with self.subTest(new=str(new)[:20], path=path):
                    given = self.write("baseline.json", with_(BASELINE, path, new))
                    try:
                        jh_review.compare_baseline(BASELINE["findings"], jh_review.load_baseline(given), 5)
                    except jh_review.ReviewError as exc:
                        self.assertIn("baseline", str(exc))

    def test_every_value_of_a_stored_passport(self):
        self.write(".jankhunt42.json", CONFIG)
        whole = json.loads(self.run_("passport", self.root, "--json")[1])
        kinds = {tuple("*" if isinstance(k, int) else k for k in path): path for path in places(whole)}
        asked, refused = argparse.Namespace(json=False), {}
        for path in kinds.values():
            for new in (None, 5, "x", ["x"], {"x": None}):
                bad = with_(whole, path, new)
                for old, now in ((bad, whole), (whole, bad)):
                    with self.subTest(path=path, new=new):
                        try:
                            self.assertTrue(self.cli._compared(asked, old, now)[1])
                        except ValueError as exc:
                            self.assertRegex(str(exc), "is not a whole passport|document is not ")
                            refused[path] = bad
        self.assertIn(("lifecycle",), refused)
        good, bad = self.write("good.json", whole), self.write("bad.json", refused[("lifecycle",)])
        self.assertEqual(self.run_("passport", "--compare", good, "--against", good, "--json")[0], 0)
        for order in ((good, bad), (bad, good)):
            status, _out, err = self.run_("passport", "--compare", order[0], "--against", order[1], "--json")
            self.assertEqual(status, 2)
            self.assertIn("jankhunt42: passport --compare: one of the two is not a whole passport", err)

    def test_every_value_of_an_acceptance(self):
        whole = json.loads(self.run_("passport", self.root, "--json")[1])
        whole["assessment"]["decision"]["result"] = "review"
        whole["source_revision"], whole["subject"]["working_tree_dirty"] = "a" * 40, False
        whole["subject"]["artifact_digests"] = [{"digest": "sha256:" + "b" * 64}]
        record = {"accepted_by": "a", "accepted_at": "2020-01-01T00:00:00Z", "expires": "2999-01-01T00:00:00Z", "subject_revision": "a" * 40,
                  "policy_hash": whole["assessment"]["decision"]["policy"]["hash"], "decision_accepted": "review", "artifact_digest": "sha256:" + "b" * 64}

        def accepted(given):
            return jh_passport.apply_acceptance(copy.deepcopy(whole), given, True, "a.json")["lifecycle"]["acceptance"]["state"]
        self.assertEqual(accepted(record), "declared-by-operator")
        for name in ("accepted_at", "subject_revision", "policy_hash", "decision_accepted", "artifact_digest"):
            for new in WRONG:
                if new or name != "artifact_digest":
                    with self.subTest(name=name, new=new):
                        self.assertIn(accepted(dict(record, **{name: new})), ("rejected", "invalidated"))

    def test_every_value_of_branch_rules_and_of_a_baseline(self):
        self.assertEqual(jh_change.build([], BRANCH_RULES, True)["state"], "provider-verified")
        for path in places(BRANCH_RULES):
            for new in WRONG:
                with self.subTest(path=path, new=new):
                    self.assertIn(jh_change.build([], with_(BRANCH_RULES, path, new), True)["state"], ("provider-verified", "unknown"))
        for path in places(BASELINE):
            for new in WRONG:
                with self.subTest(path=path, new=new):
                    given = self.write("baseline.json", with_(BASELINE, path, new))
                    try:
                        jh_review.compare_baseline(BASELINE["findings"], jh_review.load_baseline(given), 5)
                    except jh_review.ReviewError as exc:
                        self.assertIn("baseline", str(exc))

    def test_no_check_stops(self):
        found = set()
        for name, data in FILES.items():
            for path in places(data):
                sources = []
                for new in WRONG + (data,):
                    text = json.dumps(data if new is data else with_(data, path, new), indent=1)
                    sources.append(jh_core.source_from_text(name, name, text))
                with self.subTest(name=name, path=path), contextlib.redirect_stderr(io.StringIO()):
                    for source in sources:
                        result = jh_rules.scan_sources([source], jh_rules.ScanOptions(min_severity="info"))
                        self.assertNotIn("checks_failed", result.set_aside, source.text)
                    found |= {(name, f.rule) for f in result.findings}
        self.assertLessEqual({(".claude/settings.json", "JH704"), (".cursor/hooks.json", "JH704"), (".vscode/tasks.json", "JH704"), (".cursor/sandbox.json", "JH709")}, found)

    def test_brackets_nested_very_deep_in_yaml(self):
        """Python can call itself about a thousand times. What is nested deeper than anyone writes stays text, and the rest of
        the file is read."""
        workflow = ("on: issue_comment\njobs:\n  a:\n    runs-on: x\n    env: %s\n    steps:\n      - uses: anthropics/claude-code-action@v1\n"
                    "        with:\n          prompt: do ${{ github.event.comment.body }}\n")
        compose = "services:\n  web:\n    command: %s\n    image: a:1\n    network_mode: host\n"
        for opened, closed in (("[", "]"), ("{a: ", "}"), ("[{a: ", "}]")):
            for name, text, rule in (("docker-compose.yml", compose, "JH425"), (".github/workflows/a.yml", workflow, "JH708")):
                for levels in (70, 1500):
                    with self.subTest(opened=opened, name=name, levels=levels):
                        self.write(name, text % (opened * levels + "1" + closed * levels))
                        reports = {}
                        for command in ("scan", "map", "passport"):
                            options = ("--min-severity", "info") if command == "scan" else ()
                            status, out, err = self.run_(command, self.root, "--json", *options)
                            self.assertEqual((command, status, err), (command, 0, ""))
                            reports[command] = json.loads(out)
                        self.assertIn((rule, name), [(f["rule"], f["path"]) for f in reports["scan"]["findings"]])
                        self.assertFalse({"checks_failed", "files_not_parsed"} & {k for k, v in reports["scan"]["set_aside"].items() if v})
                        self.assertEqual(reports["map"]["coverage"]["parse_failures"], [])
                        self.assertEqual(reports["map"]["coverage"]["files_inspected"], 2)
                        os.unlink(os.path.join(self.root, name))

    def test_a_file_handed_over_that_is_nested_very_deep(self):
        """Python 3.12 reads ten thousand levels and writes one thousand; how many 3.14 reads depends on the stack."""
        self.assertFalse(jh_core.nested_too_deep(json.loads("[" * jh_core.MAX_NESTING + "]" * jh_core.MAX_NESTING)))
        self.assertTrue(jh_core.nested_too_deep(json.loads('{"a": ' * 201 + "1" + "}" * 201)))
        status, out, _ = self.run_("passport", self.root, "--json")
        self.assertEqual(status, 0)
        stored = json.loads(out)
        for levels in (jh_core.MAX_NESTING + 1, 5000, 100000):
            for opened, closed in (("[", "]"), ('{"a": ', "}")):
                def deep(value, key):
                    return json.dumps(dict(value, **{key: "@"})).replace('"@"', opened * levels + "1" + closed * levels)
                given = {name: self.write("given/%s.json" % name, text) for name, text in (
                    ("passport", deep(stored, "scan_id")), ("acceptance", deep({"schema": 1}, "policy_hash")),
                    ("inventory", deep(INVENTORY, "x")), ("rules", deep(BRANCH_RULES, "x")))}
                for args in (("passport", "--compare", given["passport"], "--against", given["passport"], "--json"),
                             ("passport", self.root, "--json", "--acceptance", given["acceptance"]),
                             ("passport", self.root, "--json", "--inventory", given["inventory"]),
                             ("map", self.root, "--json", "--inventory", given["inventory"]),
                             ("passport", self.root, "--json", "--branch-rules", given["rules"])):
                    with self.subTest(levels=levels, opened=opened, args=[a for a in args if a.startswith("--")]):
                        status, out, err = self.run_(*args)
                        self.assertEqual((status, out), (2, ""))
                        self.assertIn("nested too deep", err)

    def test_a_configuration_that_is_no_text(self):
        for data in (b"\xff\xfe\x00rules", b"[rules]\nJH103 = \xe9\n", b"\x00"):
            for name in (".jankhunt42.toml", ".jankhunt42.json"):
                with self.subTest(data=data, name=name):
                    path = self.write(name, data)
                    status, out, err = self.run_("scan", self.root, "--json")
                    self.assertIn(status, (0, 1))
                    self.assertIn("JH103", {f["rule"] for f in json.loads(out)["findings"]})
                    self.assertIn("jankhunt42", err)
                    os.remove(path)

    def test_a_passport_names_what_the_configuration_set_aside(self):
        self.write(".jankhunt42.json", {"rules": {"JH103": False}})
        for form, said in (("--md", "set aside 1 finding"), ("--json", '"config": 1'), ("--html", "</html>")):
            with self.subTest(form=form):
                status, out, _err = self.run_("passport", self.root, form)
                self.assertIn(status, (0, 1))
                self.assertIn(said, out)


class WhatTheParserSays(unittest.TestCase):
    def test_nothing_of_it_is_shown(self):
        """"\\d" in a text that is no raw one: newer Pythons warn of it, on the screen of whoever runs a scan"""
        with tempfile.TemporaryDirectory() as root:
            with open(os.path.join(root, "a.py"), "w", encoding="utf-8") as out:
                out.write('import re\nwith NamedTemporaryFile() as f:\n    x = re.compile("\\d+")\n')
            self.assertEqual(run_cli("scan", root, "--no-config", "--summary").stderr, "")


if __name__ == "__main__":
    unittest.main()
