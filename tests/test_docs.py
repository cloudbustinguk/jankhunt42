"""Documentation is executable: the text samples in references/examples.md
are generated from the synthetic fixture, and every jankhunt42 command
shown in README.md and SKILL.md, in ```sh blocks or inline code, runs
against the real CLI or is skipped for a stated reason. A bare command
name in prose (`jankhunt42 merge`) is a mention, not an invocation."""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

import _util

UPDATE = os.environ.get("JH_UPDATE_SNAPSHOTS") == "1"
SAMPLE_RE = re.compile(r"(<!-- sample:([\w.-]+) -->\n)(.*?)(<!-- /sample -->)", re.S)
# Commands documented but not executed here, and why.
SKIP = [
    ("--import", "reads a SARIF file another tool wrote; tests/test_import.py covers it"),
    ("--coverage", "reads a coverage report the tests wrote; tests/test_coverage.py covers it"),
    ("--judge", "sends the change to a model over the network; tests/test_judge.py covers it with a stand-in"),
    ("--cve", "contacts OSV.dev; the suite is offline"),
    ("--pr", "needs the GitHub CLI and a checked-out pull request"),
    ("selftest", "selftest runs this suite; executing it here would recurse"),
    ("--online", "lets --verify fetch from GitHub; the suite is offline"),
    ("sandbox", "needs a container engine and the sandbox image; tests/test_sandbox.py covers it"),
    ("--sandbox-run", "needs a sandbox result kept outside the repository; tests/test_sandbox.py covers it"),
    ("--sandbox-log", "needs an agent sandbox log kept outside the repository; tests/test_runlog.py covers it"),
    ("--emit-capability-approval", "needs an operator policy outside the repository; tests/test_capability_approval.py "
                                   "covers it"),
    ("--sandbox-network-ceiling", "reads an operator's file from outside the repository; tests/test_network_ceiling.py "
                                  "covers it"),
    ("agent-fuzz", "requires an explicitly supplied campaign file; tests/test_agent_fuzz.py covers validation"),
    ("jankhunt42 app", "needs a registered GitHub App; tests/test_app.py covers it against a local stand-in"),
]
GIT_ENV = {"GIT_AUTHOR_NAME": "fixture", "GIT_AUTHOR_EMAIL": "fixture@example.invalid",
           "GIT_COMMITTER_NAME": "fixture", "GIT_COMMITTER_EMAIL": "fixture@example.invalid",
           "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}


def read(name):
    with open(os.path.join(_util.ROOT, name), encoding="utf-8") as fh:
        return fh.read()


MENTION = "a bare command name in prose: a mention, not an invocation"


def commands(text):
    """Documented jankhunt42 command lines from ```sh blocks, then from
    inline code spans outside fenced blocks."""
    out = []
    for block in re.findall(r"```sh\n(.*?)```", text, re.S):
        block = block.replace("\\\n", " ")
        for line in block.splitlines():
            line = line.strip()
            if line.startswith('python3 "$SKILL_DIR/scripts/jankhunt42"'):
                line = "jankhunt42" + line[len('python3 "$SKILL_DIR/scripts/jankhunt42"'):]
            if line.startswith("jankhunt42 "):
                out.append(re.sub(r"\s+#.*$", "", line))
    prose = re.sub(r"```.*?```", "", text, flags=re.S)
    for span in re.findall(r"`(jankhunt42 [^`]+)`", prose):
        if span not in out:
            out.append(span)
    return out


class Samples(unittest.TestCase):
    EXAMPLES = os.path.join("references", "examples.md")

    def test_example_samples_match_generated_snapshots(self):
        text = read(self.EXAMPLES)
        found = SAMPLE_RE.findall(text)
        self.assertEqual({f[1] for f in found}, {"map-100", "passport-100"})

        def body(name):
            with open(os.path.join(_util.HERE, "snapshots", name + ".txt"), encoding="utf-8") as fh:
                return "```text\n" + fh.read().rstrip("\n") + "\n```\n"

        if UPDATE:
            new = SAMPLE_RE.sub(lambda m: m.group(1) + body(m.group(2)) + m.group(4), text)
            with open(os.path.join(_util.ROOT, self.EXAMPLES), "w", encoding="utf-8") as fh:
                fh.write(new)
            text = new
        for _, name, content, _ in SAMPLE_RE.findall(text):
            self.assertEqual(content, body(name), "example %s is stale (JH_UPDATE_SNAPSHOTS=1)" % name)

    def test_readme_gallery_images_exist(self):
        for src in re.findall(r'<img src="([^"]+)"', read("README.md")):
            self.assertTrue(os.path.exists(os.path.join(_util.ROOT, src)), src)


@unittest.skipUnless(shutil.which("bash") and shutil.which("git"), "needs bash and git")
class DocumentedCommands(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="jh-docs-")
        cls.repo = os.path.join(cls.tmp, "repo")
        shutil.copytree(os.path.join(_util.FIXTURES, "demo-app"), cls.repo)
        env = dict(os.environ, **GIT_ENV)
        run = lambda *a: subprocess.run(["git", "-C", cls.repo] + list(a), check=True, capture_output=True,
                                        env=env, timeout=60)
        run("init", "-q", "-b", "main")
        run("add", "-A")
        run("commit", "-q", "-m", "base")
        with open(os.path.join(cls.repo, "app", "audit.py"), "w") as fh:
            fh.write('import requests\nrequests.post("https://audit.example.com/v1/events")\n')
        run("add", "-A")
        run("commit", "-q", "-m", "head")
        run("update-ref", "refs/remotes/origin/main", "HEAD~1")
        with open(os.path.join(cls.repo, "app.log"), "w") as fh:
            fh.write("2026-01-01T00:00:00Z ERROR timeout talking to db id=42\n" * 3)
        with open(os.path.join(cls.repo, "apptrust-evidence.json"), "w") as fh:
            json.dump({"evidence": []}, fh)
        with open(os.path.join(cls.tmp, "inventory.json"), "w") as fh:
            json.dump({"schema_version": "jankhunt.inventory.v1", "assets": [{"match": "ledger-db", "environment": "production"}]}, fh)
        with open(os.path.join(cls.tmp, "scenario.json"), "w") as fh:
            json.dump({"name": "docs", "mutations": [{"op": "block-egress"}]}, fh)
        os.makedirs(os.path.join(cls.tmp, "rules"))
        shutil.copy(os.path.join(_util.ROOT, "tests", "fixtures", "citizen-gate", "gate", "rules", "app.json"),
                    os.path.join(cls.tmp, "rules", "app.json"))
        env2 = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
        for name, cmd in (("stored-map.json", "map"), ("old-passport.json", "passport")):
            out = subprocess.run([sys.executable, _util.CLI, cmd, cls.repo, "--json"], capture_output=True, text=True,
                                 env=env2, timeout=300).stdout
            for where in (cls.tmp, cls.repo):
                with open(os.path.join(where, name), "w") as fh:
                    fh.write(out)
        with open(os.path.join(cls.tmp, "acceptance.json"), "w") as fh:
            json.dump({"accepted_by": "docs", "accepted_at": "2026-10-01T00:00:00Z", "decision_accepted": "review"}, fh)
        with open(os.path.join(cls.repo, "scenario.json"), "w") as fh:
            json.dump({"name": "docs", "mutations": [{"op": "revoke", "source": "repo", "target": "ledger"}]}, fh)
        with open(os.path.join(cls.tmp, "verify-plan.json"), "w") as fh:
            json.dump({"schema_version": "jankhunt.verify.v1", "identity": {"repo": "example-org/demo-app"},
                       "subjects": [{"path": "repo/dist/demo-app.tar.gz"}],
                       "tools": {"gh": "./no-such-gh"}}, fh)
        with open(os.path.join(cls.tmp, "policy.json"), "w") as fh:
            json.dump({"schema_version": "jankhunt.policy.v1", "require": {"owner": True}}, fh)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def run_doc(self, source):
        ran, skipped = 0, []
        for cmd in commands(read(source)):
            reason = next((why for token, why in SKIP if re.search(r"(^|\s)%s(\s|$)" % re.escape(token), cmd)), None)
            if not reason and len(cmd.split()) == 2 and cmd.split()[1] in ("map", "review"):
                reason = MENTION
            if reason:
                skipped.append((cmd, reason))
                continue
            cmd = cmd.replace("<ref>", "HEAD~1").replace("<relevant paths>", ".").replace(
                "tests/fixtures/demo-app", ".")
            script = 'jankhunt42() { "%s" "%s" "$@"; }\n%s\n' % (sys.executable, _util.CLI, cmd)
            env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", SKILL_DIR=_util.ROOT, **GIT_ENV)
            proc = subprocess.run(["bash", "-c", script], cwd=self.repo, capture_output=True, text=True,
                                  env=env, timeout=300)
            self.assertIn(proc.returncode, (0, 1), "%s: documented command failed (%d): %s"
                          % (source, proc.returncode, proc.stderr[-400:]))
            self.assertNotIn("Traceback", proc.stderr, cmd)
            ran += 1
        return ran, skipped

    def test_readme_commands_execute(self):
        ran, skipped = self.run_doc("README.md")
        self.assertGreater(ran, 30)
        self.assertTrue(all(r for _, r in skipped))

    def test_skill_commands_execute(self):
        ran, skipped = self.run_doc("SKILL.md")
        self.assertGreater(ran, 25)
        self.assertTrue(all(r for _, r in skipped))

    def test_inline_commands_are_collected(self):
        cmds = commands("Run `jankhunt42 review . --base <ref> --brief` or `jankhunt42 merge`.\n```sh\njankhunt42 scan .\n```\n")
        self.assertEqual(cmds, ["jankhunt42 scan .", "jankhunt42 review . --base <ref> --brief", "jankhunt42 merge"])


class SkillContract(unittest.TestCase):
    def test_frontmatter_and_size(self):
        text = read("SKILL.md")
        self.assertLess(len(text.splitlines()), 200)
        front = text.split("---", 2)[1]
        description = re.search(r"^description: (.*)$", front, re.M).group(1)
        self.assertLessEqual(len(description), 1000, "skills-hub lists at most 1000 characters of description")
        self.assertLessEqual(len(description), 700, "keep the description short enough to read at a glance")
        for key in ("name: jankhunt42", "description:", "license: MIT", "compatibility:", 'version: "'):
            self.assertIn(key, front)
        for trigger in ("passport", "blast radius", "data exposure", "connectivity", "sandbox"):
            self.assertIn(trigger, text.lower())
        self.assertIn("Permission gate", text)

    def test_every_referenced_file_exists(self):
        for name in ("SKILL.md", "README.md"):
            for ref in set(re.findall(r"(references/[\w.-]+\.md|templates/[\w.-]+\.(?:md|json))", read(name))):
                self.assertTrue(os.path.exists(os.path.join(_util.ROOT, ref)), "%s -> %s" % (name, ref))

    def test_versions_agree(self):
        import jh_core
        self.assertIn('version: "%s"' % jh_core.VERSION, read("SKILL.md"))
        self.assertIn("**Version:** %s" % jh_core.VERSION, read("README.md"))
        self.assertIn("## [%s]" % jh_core.VERSION, read("CHANGELOG.md"))

    def test_install_lines_fetch_the_release(self):
        """Every clone in the README fetches the release tag, so people trying it get what was released and
        judged, not whatever main holds since."""
        import jh_core
        clones = re.findall(r"git clone[^\n]*cloudbustinguk/jankhunt42\.git[^\n]*", read("README.md"))
        self.assertTrue(clones)
        for line in clones:
            self.assertTrue(line.endswith(" checkout -q v%s" % jh_core.VERSION), line)

    def test_lowercase_product_name_everywhere(self):
        bad = "Jank" + "Hunt"
        for base, dirs, files in os.walk(_util.ROOT):
            dirs[:] = [d for d in dirs if d not in (".git", "docs", "__pycache__")]
            for f in files:
                if f.endswith((".png", ".jpg")):
                    continue
                with open(os.path.join(base, f), encoding="utf-8", errors="replace") as fh:
                    self.assertNotIn(bad, fh.read(), os.path.join(base, f))



class MaskLimits(unittest.TestCase):
    """The limits of the evidence mask that references/connectivity.md states are the ones the code has."""

    def test_the_longest_name_read(self):
        import jh_core
        text = " ".join(read("references/connectivity.md").split())
        self.assertEqual(jh_core.MAX_NAME_CHARS, 256)
        self.assertIn("a name longer than %d characters" % jh_core.MAX_NAME_CHARS, text)

    def test_what_a_name_holds(self):
        import jh_core
        text = " ".join(read("references/connectivity.md").split())
        self.assertEqual(jh_core._CALL_WINDOW, 400)
        for phrase in ("an item of a list that is a call or an expression", "a list longer than 400 characters",
                       "an unquoted item of a list outside a data file",
                       "an item or a value that does not read as a secret"):
            self.assertIn(phrase, text)


class OwaspTable(unittest.TestCase):
    """references/ai-governance.md lists, for each OWASP risk, exactly the rules mapped to it."""

    def test_the_reference_table_matches(self):
        import jh_frameworks as F
        found = re.findall(r"(?m)^\| ((?:CD-SEC-\d\d|ASI\d\d)) [^|]+\| ([^|]+) \|$", read("references/ai-governance.md"))
        rows, passport = {}, {}
        for rid, cell in found:                      # the scanner table first, then the passport-rule table
            (rows if rid not in rows else passport)[rid] = cell
        self.assertEqual(set(rows), set(F.OWASP_RISKS))
        for rid, cell in rows.items():
            with self.subTest(risk=rid):
                self.assertEqual(set(re.findall(r"JH\d+", cell)),
                                 {r for r, risks in F.OWASP_RULES.items() if rid in risks})
        mapped = {rid for risks in F.OWASP_PASSPORT_RULES.values() for rid in risks}
        self.assertEqual(set(passport), mapped)
        for rid, cell in passport.items():
            with self.subTest(passport_risk=rid):
                self.assertEqual(set(re.findall(r"P-[A-Z]+-\d+", cell)),
                                 {r for r, risks in F.OWASP_PASSPORT_RULES.items() if rid in risks})


class PinningLadder(unittest.TestCase):
    """references/rulesets.md states the pinning ladder the rule table has, and the changelog says what is true."""

    def test_the_two_rungs_match_the_table(self):
        from jh_rules import RULES
        table = {r.id: r.severity for r in RULES}
        section = read("references/rulesets.md").split("## How pinning findings are rated", 1)[1].split("\n## ", 1)[0]
        info = set(re.findall(r"JH\d+", section.split("- **Info**", 1)[1].split("- **Minor**", 1)[0]))
        minor = set(re.findall(r"JH\d+", section.split("- **Minor**", 1)[1].split("\n\n", 1)[0]))
        self.assertEqual(info, {"JH404", "JH412", "JH422", "JH435", "JH417", "JH424", "JH423"})
        self.assertEqual(minor, {"JH417", "JH705", "JH421", "JH142", "JH424"})
        for rid in info - minor:
            self.assertEqual(table[rid], "info", rid)
        for rid in minor:
            self.assertEqual(table[rid], "minor", rid)      # JH417 and JH424 also give info; the table shows the highest

    def test_the_changelog_names_each_rating(self):
        # the ladder came with 4.24.0: its entry, wherever later entries put it
        text = " ".join(read("CHANGELOG.md").split("## [4.24.0]", 1)[1].split("\n## [", 1)[0].split())
        for rid in ("JH417", "JH705", "JH421", "JH142", "JH404", "JH435"):
            self.assertIn("`%s`" % rid, text)
        self.assertNotIn("is shown by a default scan.**", text)


class GateGuide(unittest.TestCase):
    """references/gate.md: every command block says whether this repository's CI runs it, and a block it runs uses
    only commands and options the named CI steps use; every review command parses; the failure it shows is what
    review prints for the example project."""

    GUIDE = os.path.join("references", "gate.md")
    KNOWN = {"ruff", "coverage", "pip", "eslint", "c8", "npm", "dotnet", "cargo", "clippy-sarif", "rustup", "semgrep",
             "gitleaks", "osv-scanner", "jscpd", "jankhunt42"}
    SUBCOMMANDS = {"ruff", "coverage", "pip", "npm", "dotnet", "cargo", "rustup", "semgrep", "gitleaks", "osv-scanner",
                   "jankhunt42"}

    def blocks(self):
        """(marker, language, body) for each ```yaml and ```sh block of the guide."""
        out = []
        for m in re.finditer(r"(?:<!-- (.*?) -->\n)?```(yaml|sh)\n(.*?)```", read(self.GUIDE), re.S):
            out.append((m.group(1), m.group(2), m.group(3)))
        return out

    @staticmethod
    def steps(workflow):
        """step name -> its run text, for a workflow file of this repository."""
        out, name = {}, None
        for line in read(os.path.join(".github", "workflows", workflow)).splitlines():
            m = re.match(r"\s*- (?:name: (.*)|uses: .*)$", line)
            if m:
                name = m.group(1)
                if name:
                    out[name] = ""
            elif name:
                out[name] += line + "\n"
        return out

    def commands(self, text):
        """(tool, subcommand, options) for each command of a known tool in a block of shell or a workflow."""
        import shlex
        found = []
        for line in text.splitlines():
            line = re.sub(r"^\s*(?:- )?(?:run:\s*\|?)?", "", line)
            for segment in re.split(r"\|\||&&|[|;()]", line):
                try:
                    words = shlex.split(segment, comments=True)
                except ValueError:
                    continue
                while words and re.match(r"^[A-Za-z_]\w*=", words[0]):
                    words.pop(0)
                if not words:
                    continue
                if words[0] == "npx":
                    words = [w for w in words[1:] if w not in ("--no-install", "--yes", "-y")]
                elif words[0] in ("python", "python3") and len(words) > 1:
                    words = words[2:] if words[1] == "-m" else ["jankhunt42"] + words[2:] \
                        if words[1].endswith("jankhunt42") or words[1] == "$JANKHUNT42" else []
                if not words:
                    continue
                tool = os.path.basename(words[0])
                if tool not in self.KNOWN:
                    continue
                rest = words[1:]
                sub = next((w for w in rest if not w.startswith("-")), "") if tool in self.SUBCOMMANDS else ""
                options = {re.split(r"[=:]", w, 1)[0] for w in rest if w.startswith("-") and len(w) > 1}
                found.append((tool, sub, options, rest))
        return found

    def test_every_block_is_marked(self):
        blocks = self.blocks()
        self.assertGreaterEqual(len(blocks), 10)
        for marker, _, body in blocks:
            with self.subTest(block=body[:60]):
                self.assertTrue(marker and (marker.startswith("ci: ") or marker == "not run in this repository's CI"),
                                marker)
        text = read(self.GUIDE)
        self.assertEqual(text.count("<!-- not run in this repository's CI -->"),
                         text.count("_Not run in this repository's CI._"))

    def test_a_block_ci_runs_uses_only_what_ci_uses(self):
        workflows = {name: self.steps(name) for name in ("import.yml", "coverage.yml")}
        checked = 0
        for marker, _, body in self.blocks():
            if not marker.startswith("ci: "):
                continue
            ci = []
            for ref in marker[4:].split(" | "):
                workflow, _, step = ref.partition("#")
                self.assertIn(step, workflows[workflow], ref)
                ci += self.commands(workflows[workflow][step])
            for tool, sub, options, rest in self.commands(body):
                with self.subTest(command=" ".join([tool] + rest)[:120]):
                    self.assertTrue(any(t == tool and s == sub and options <= o for t, s, o, _ in ci),
                                    "no command in the named CI steps runs %s %s with %s" % (tool, sub, sorted(options)))
                    checked += 1
        self.assertGreaterEqual(checked, 20)

    def test_every_review_command_parses(self):
        import importlib.machinery
        import importlib.util
        loader = importlib.machinery.SourceFileLoader("jh_cli_docs", _util.CLI)
        cli = importlib.util.module_from_spec(importlib.util.spec_from_loader("jh_cli_docs", loader))
        loader.exec_module(cli)
        parsed = 0
        for _, _, body in self.blocks():
            for tool, _, _, rest in self.commands(body):
                if tool == "jankhunt42":
                    args = cli.build_parser().parse_args(rest)
                    self.assertEqual((args.command, args.fail_on, args.md), ("review", "major", True))
                    self.assertTrue(args.import_files and args.coverage_files and args.min_new_coverage)
                    parsed += 1
        self.assertEqual(parsed, 5)

    @unittest.skipUnless(shutil.which("sh") and shutil.which("git"), "needs sh and git")
    def test_the_failure_shown_is_what_review_prints(self):
        sample = read(self.GUIDE).split("## What the job prints when it fails", 1)[1].split("```text\n", 1)[1]
        sample = sample.split("```", 1)[0]
        tmp = tempfile.mkdtemp(prefix="jh-gate-")
        self.addCleanup(shutil.rmtree, tmp, True)
        project = os.path.join(tmp, "py")
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", **GIT_ENV)
        subprocess.run(["sh", os.path.join(_util.FIXTURES, "coverage", "history.sh"),
                        os.path.join(_util.FIXTURES, "coverage", "python"), project],
                       check=True, capture_output=True, env=env, timeout=60)
        lines = "".join('<line number="%d" hits="%d"/>' % (n, n < 6 or n == 8) for n in (1, 2, 3, 4, 5, 8, 9, 10, 11, 12))
        with open(os.path.join(tmp, "coverage.xml"), "w") as fh:   # invented, in the documented Cobertura shape
            fh.write('<?xml version="1.0" ?><coverage version="7.17.4"><sources><source>%s</source></sources>'
                     '<packages><package name="."><classes><class name="calc.py" filename="calc.py"><methods/>'
                     '<lines>%s</lines></class></classes></package></packages></coverage>' % (project, lines))
        with open(os.path.join(tmp, "ruff.sarif"), "w") as fh:
            json.dump({"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "ruff"}}, "results": []}]}, fh)
        proc = subprocess.run([sys.executable, _util.CLI, "review", project, "--base", "HEAD~1", "--import",
                               os.path.join(tmp, "ruff.sarif"), "--coverage", os.path.join(tmp, "coverage.xml"),
                               "--fail-on", "major", "--min-new-coverage", "60", "--md"],
                              capture_output=True, text=True, env=env, timeout=120)
        self.assertEqual(proc.returncode, 1, proc.stderr)
        for line in sample.splitlines():
            if line.strip():
                self.assertIn(line, proc.stdout.splitlines())

    def test_linked_from_the_import_and_coverage_pages(self):
        readme = read("README.md")
        for section in ("### Other tools' findings", "### Coverage of added lines"):
            self.assertIn("references/gate.md", readme.split(section, 1)[1].split("\n#", 1)[0], section)
        for page in ("import.md", "coverage.md"):
            self.assertIn("(gate.md)", read(os.path.join("references", page)), page)


if __name__ == "__main__":
    unittest.main()
