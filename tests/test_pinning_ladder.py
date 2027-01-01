"""Pinning findings sit on one ladder with two rungs, and none is rated above minor.

A pinning finding is a reference to someone else's code or image that can be moved under the project. Info (below
what a default scan shows): every container image whatever its tag (JH404, JH412, JH422, JH435), an official CI
action on a tag (JH417), an open npm peer range (JH424) and a missing lockfile (JH423). Some ways of running
containers at scale call for `latest` on purpose. Minor (shown by a default scan): a third-party CI action not pinned
to a commit (JH417), an MCP server from an unpinned package (JH705), a GitLab remote include (JH421), a floating NuGet
version (JH142) and an npm dependency on `*` or `latest` (JH424). There a third party's code runs with the project's
credentials, or on the developer's machine, through a reference that can be moved."""
import argparse
import importlib.machinery
import importlib.util
import json
import os
import shutil
import tempfile
import unittest
from unittest import mock

# the user part of an ssh remote, written apart from its host so that this file holds nothing shaped like an e-mail
# address
SSH_USER = "git" + "@"

import _util  # noqa: F401  (puts scripts/ on the path)
from _util import run_cli
from jh_core import source_from_text
from jh_rules import RULES, ScanOptions, scan_sources

INFO_RUNG = ("JH404", "JH412", "JH422", "JH423", "JH435")
MINOR_RUNG = ("JH142", "JH417", "JH421", "JH424", "JH705")
SHA = "0123456789abcdef0123456789abcdef01234567"


def findings(files, rule):
    sources = [source_from_text(p, "/fixture/" + p, t) for p, t in files.items()]
    return [(f.line, f.severity, f.message) for f in
            scan_sources([s for s in sources if s], ScanOptions(rule_ids={rule})).findings if f.rule == rule]


def compose(text, name="docker-compose.yml"):
    return findings({name: text}, "JH435")


class TheTable(unittest.TestCase):
    """The rule table shows the highest rating a rule gives."""

    def test_each_rung(self):
        table = {r.id: r.severity for r in RULES}
        self.assertEqual({rid: table[rid] for rid in INFO_RUNG}, {rid: "info" for rid in INFO_RUNG})
        self.assertEqual({rid: table[rid] for rid in MINOR_RUNG}, {rid: "minor" for rid in MINOR_RUNG})

    def test_the_compose_rule(self):
        rule = next(r for r in RULES if r.id == "JH435")
        self.assertEqual((rule.title, rule.severity, rule.category, rule.kinds),
                         ("Compose image on latest", "info", "supply-chain", ("compose",)))


NO_GITHUB_ENV = {"GITHUB_REPOSITORY_OWNER": "", "GITHUB_REPOSITORY": ""}
WORKFLOW_HEAD = "on: push\njobs:\n  b:\n    runs-on: x\n    steps:\n"


def workflow_findings(refs, root=None, own=None):
    """JH417 on one workflow whose steps use refs (steps start on line 6). With root, the file is under that real
    folder, so the repository's .git is read from it; otherwise it is under a folder that does not exist."""
    text = WORKFLOW_HEAD + "".join("      - uses: %s\n" % r for r in refs)
    rel = ".github/workflows/ci.yml"
    sf = source_from_text(rel, os.path.join(root or "/fixture", rel), text)
    return sorted((f for f in scan_sources([sf], ScanOptions(rule_ids={"JH417"}, own_organisations=own)).findings
                   if f.rule == "JH417"), key=lambda f: f.line)


class CiActions(unittest.TestCase):
    """JH417 tells an official action (under actions/ or github/) from one of the repository's own organisation and
    from anyone else's. The owner here comes from GITHUB_REPOSITORY_OWNER, set to an invented organisation, so this
    machine's environment (or the project's own CI, which sets it) changes nothing."""

    def setUp(self):
        patcher = mock.patch.dict(os.environ, {"GITHUB_REPOSITORY_OWNER": "example-org", "GITHUB_REPOSITORY": ""})
        patcher.start()
        self.addCleanup(patcher.stop)

    def workflow(self, *refs):
        return [(f.line, f.severity, f.message) for f in workflow_findings(refs)]

    def test_a_third_party_action_on_a_tag_is_minor(self):
        for ref in ("azure/login@v2", "some-owner/deploy-action@main", "docker/build-push-action@v6.1.0",
                    "actionsx/tool@v1", "example-orgx/tool@v1"):
            with self.subTest(ref=ref):
                found = self.workflow(ref)
                self.assertEqual([s for _, s, _ in found], ["minor"])
                self.assertIn("Third-party action", found[0][2])

    def test_an_official_action_on_a_tag_is_info(self):
        for ref in ("actions/checkout@v4", "actions/setup-node@main", "github/codeql-action/init@v3"):
            with self.subTest(ref=ref):
                found = self.workflow(ref)
                self.assertEqual([s for _, s, _ in found], ["info"])
                self.assertIn("Official action", found[0][2])

    def test_the_own_organisation_is_info(self):
        found = workflow_findings(["example-org/platform/.github/workflows/build.yml@main",
                                   "Example-Org/setup-tool@v2"])
        self.assertEqual([(f.line, f.severity) for f in sorted(found, key=lambda f: f.line)], [(6, "info"), (7, "info")])
        by_line = {f.line: f for f in found}
        self.assertEqual(by_line[6].message, "Reusable workflow 'example-org/platform/.github/workflows/build.yml' from "
                         "this repository's own organisation uses the mutable ref 'main': it changes when that "
                         "repository changes.")
        self.assertEqual(by_line[7].message, "Action 'Example-Org/setup-tool' from this repository's own organisation "
                         "uses the mutable ref 'v2': it changes when that repository changes.")
        self.assertEqual({k: by_line[6].extra[k] for k in ("official", "own", "reusable_workflow")},
                         {"official": False, "own": True, "reusable_workflow": True})
        self.assertEqual({k: by_line[7].extra[k] for k in ("official", "own", "reusable_workflow")},
                         {"official": False, "own": True, "reusable_workflow": False})

    def test_a_reusable_workflow_from_another_organisation_is_minor(self):
        for ref in ("other-org/platform/.github/workflows/build.yml@main",
                    "other-org/platform/.github/workflows/deploy.yaml@v1"):
            with self.subTest(ref=ref):
                found = workflow_findings([ref])
                self.assertEqual([f.severity for f in found], ["minor"])
                self.assertIn("Reusable workflow 'other-org/platform/.github/workflows/", found[0].message)
                self.assertIn("from another organisation uses the mutable ref", found[0].message)
                self.assertEqual((found[0].extra["own"], found[0].extra["reusable_workflow"]), (False, True))

    def test_the_owner_from_github_repository(self):
        with mock.patch.dict(os.environ, {"GITHUB_REPOSITORY_OWNER": "", "GITHUB_REPOSITORY": "Team-Two/app"}):
            self.assertEqual([f.severity for f in workflow_findings(["team-two/tool@v1", "example-org/tool@v1"])],
                             ["info", "minor"])

    def test_a_commit_a_local_action_and_a_docker_image_are_not_reported(self):
        self.assertEqual(self.workflow("azure/login@" + SHA, "actions/checkout@" + SHA, "./local-action",
                                       "./.github/workflows/x.yml", "docker://alpine:3.20",
                                       "example-org/platform/.github/workflows/build.yml@" + SHA,
                                       "example-org/setup-tool@" + SHA), [])

    def test_both_in_one_workflow(self):
        found = self.workflow("actions/checkout@v4", "azure/login@v2")
        self.assertEqual(sorted((n, s) for n, s, _ in found), [(6, "info"), (7, "minor")])


class OwnerFromTheGitRemote(unittest.TestCase):
    """With neither variable set, the owner is the origin remote's in the repository's own .git/config, read as text.
    Anything that cannot be read that way leaves the owner unknown: the reference is minor, worded neutrally."""

    def setUp(self):
        patcher = mock.patch.dict(os.environ, NO_GITHUB_ENV)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.root = tempfile.mkdtemp(prefix="jh-owner-")
        self.addCleanup(shutil.rmtree, self.root, True)

    def config(self, text, root=None):
        git = os.path.join(root or self.root, ".git")
        os.makedirs(git, exist_ok=True)
        with open(os.path.join(git, "config"), "w") as fh:
            fh.write(text)

    @staticmethod
    def origin(url, name="origin"):
        return ('[core]\n\trepositoryformatversion = 0\n[remote "upstream"]\n\turl = https://github.com/someone/fork\n'
                '[remote "%s"]\n\turl = %s\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n' % (name, url))

    def ratings(self, refs=("acme/tool@v1", "other/tool@v1"), root=None):
        return [(f.severity, f.extra["own"]) for f in workflow_findings(refs, root or self.root)]

    def test_each_remote_form(self):
        for url in ("https://github.com/acme/app.git", "https://github.com/acme/app", "http://github.com/ACME/app/",
                    SSH_USER + "github.com:acme/app.git", SSH_USER + "github.com:Acme/app",
                    "ssh://" + SSH_USER + "github.com/acme/app.git",
                    "ssh://git@github.example.invalid:2222/acme/app", "https://ci-user@ghe.example.invalid/acme/app.git"):
            with self.subTest(url=url):
                self.config(self.origin(url))
                self.assertEqual(self.ratings(), [("info", True), ("minor", False)])

    def test_the_variable_comes_before_the_remote(self):
        self.config(self.origin("https://github.com/acme/app.git"))
        with mock.patch.dict(os.environ, {"GITHUB_REPOSITORY_OWNER": "other"}):
            self.assertEqual(self.ratings(), [("minor", False), ("info", True)])

    def assert_unknown(self, root=None):
        found = workflow_findings(["acme/tool@v1", "acme/platform/.github/workflows/b.yml@main"], root or self.root)
        self.assertEqual([(f.severity, f.extra["own"]) for f in found], [("minor", False), ("minor", False)])
        self.assertEqual(found[0].message, "Action 'acme/tool' from another repository uses the mutable ref 'v1'; pin "
                         "it to a full commit SHA.")
        self.assertIn("Reusable workflow 'acme/platform/.github/workflows/b.yml' from another repository", found[1].message)

    def test_no_repository_is_unknown(self):
        self.assert_unknown()

    def test_no_origin_is_unknown(self):
        self.config(self.origin("https://github.com/acme/app.git", name="mirror"))
        self.assert_unknown()

    def test_dot_git_as_a_file_is_unknown(self):
        with open(os.path.join(self.root, ".git"), "w") as fh:
            fh.write("gitdir: /elsewhere/.git/worktrees/app\n")
        self.assert_unknown()

    def test_a_linked_config_or_dot_git_is_unknown(self):
        real = tempfile.mkdtemp(prefix="jh-owner-real-")
        self.addCleanup(shutil.rmtree, real, True)
        self.config(self.origin("https://github.com/acme/app.git"), root=real)
        os.makedirs(os.path.join(self.root, ".git"))
        os.symlink(os.path.join(real, ".git", "config"), os.path.join(self.root, ".git", "config"))
        self.assert_unknown()
        other = tempfile.mkdtemp(prefix="jh-owner-link-")
        self.addCleanup(shutil.rmtree, other, True)
        os.symlink(os.path.join(real, ".git"), os.path.join(other, ".git"))
        self.assert_unknown(other)

    def test_an_oversized_config_is_unknown(self):
        self.config(self.origin("https://github.com/acme/app.git") + "# padding\n" * 7000)
        self.assert_unknown()

    def test_an_unreadable_or_odd_config_is_unknown(self):
        for text in ("\x00\xff garbage", '[remote "origin"]\n\turl = not a url\n', '[remote "origin"]\n\turl = https://github.com/-bad-/app\n',
                     '[remote "origin"]\n\turl =\n', "[remote \"origin\"]\n\turl = " + "a" * 5000 + "\n"):
            with self.subTest(text=text[:40]):
                self.config(text)
                self.assert_unknown()
        shutil.rmtree(os.path.join(self.root, ".git"))
        os.makedirs(os.path.join(self.root, ".git", "config"))       # a folder where the file should be
        self.assert_unknown()

    def test_a_repository_above_the_scan_root_is_not_read(self):
        self.config(self.origin("https://github.com/acme/app.git"))
        inner = os.path.join(self.root, "service")
        os.makedirs(inner)
        self.assert_unknown(inner)

    def test_a_file_in_a_subfolder_finds_the_repository_at_the_scan_root(self):
        self.config(self.origin(SSH_USER + "github.com:acme/app.git"))
        rel = ".github/actions/setup/action.yml"
        sf = source_from_text(rel, os.path.join(self.root, rel),
                              "name: setup\nruns:\n  using: composite\n  steps:\n    - uses: acme/tool@v1\n")
        found = [f for f in scan_sources([sf], ScanOptions(rule_ids={"JH417"})).findings if f.rule == "JH417"]
        self.assertEqual([f.severity for f in found], ["info"])


class OwnOrganisations(unittest.TestCase):
    """A site ruleset's own_organisations: owners that count as the organisation's own, as the repository's owner does."""

    def setUp(self):
        patcher = mock.patch.dict(os.environ, NO_GITHUB_ENV)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.root = tempfile.mkdtemp(prefix="jh-own-repo-")
        self.outside = tempfile.mkdtemp(prefix="jh-own-ops-")
        self.addCleanup(shutil.rmtree, self.root, True)
        self.addCleanup(shutil.rmtree, self.outside, True)

    def ruleset(self, where, own, name="site.json"):
        path = os.path.join(where, name)
        with open(path, "w") as fh:
            json.dump({"schema_version": "jankhunt.ruleset.v1", "name": "site", "own_organisations": own}, fh)
        return path

    def test_an_owner_listed_by_the_ruleset_is_own(self):
        found = workflow_findings(["platform-org/ci/.github/workflows/build.yml@main", "other/tool@v1"],
                                  own={"platform-org"})
        self.assertEqual([(f.severity, f.extra["own"]) for f in found], [("info", True), ("minor", False)])
        self.assertIn("from an organisation the site ruleset lists as its own", found[0].message)
        self.assertIn("from another repository", found[1].message)       # the repository's own owner is still unknown

    def test_through_the_command_line(self):
        os.makedirs(os.path.join(self.root, ".github", "workflows"))
        with open(os.path.join(self.root, ".github", "workflows", "ci.yml"), "w") as fh:
            fh.write(WORKFLOW_HEAD + "      - uses: Platform-Org/ci/.github/workflows/build.yml@main\n")
        def scan(*extra):
            r = run_cli("scan", self.root, "--json", "--min-severity", "info", "--rule", "JH417", *extra, env=NO_GITHUB_ENV)
            self.assertEqual(r.returncode, 0, r.stderr)
            return json.loads(r.stdout)
        self.assertEqual([f["severity"] for f in scan()["findings"]], ["minor"])
        d = scan("--ruleset", self.ruleset(self.outside, ["platform-org"]))
        self.assertEqual([f["severity"] for f in d["findings"]], ["info"])
        self.assertEqual(d["rulesets"][0]["own_organisations"], ["platform-org"])

    def cli(self):
        loader = importlib.machinery.SourceFileLoader("jh_cli_own", _util.CLI)
        module = importlib.util.module_from_spec(importlib.util.spec_from_loader("jh_cli_own", loader))
        loader.exec_module(module)
        return module

    def test_a_ruleset_inside_the_repository_does_not_reach_the_governance_scans(self):
        cli = self.cli()
        args = argparse.Namespace(paths=[self.root], ruleset=[self.ruleset(self.outside, ["ops-org"]),
                                                              self.ruleset(self.root, ["repo-org"], "inside.json")])
        self.assertIsNone(cli.prepare_rules(args))
        self.assertEqual(args.own_organisations, {"ops-org", "repo-org"})
        self.assertEqual(args.governance_own_organisations, {"ops-org"})

    def test_a_bad_list_is_refused(self):
        for own in ("platform-org", ["-bad"], ["bad-"], ["a--b"], ["x" * 40], [""], [1], ["org"] * 51):
            with self.subTest(own=str(own)[:30]):
                r = run_cli("scan", self.root, "--ruleset", self.ruleset(self.outside, own))
                self.assertEqual(r.returncode, 2)
                self.assertIn("own_organisations", r.stderr)


class OtherMinorRungRules(unittest.TestCase):
    def test_an_unpinned_mcp_server_is_minor(self):
        for args in (["-y", "@example/files-server"], ["-y", "@example/files-server@latest"]):
            with self.subTest(args=args):
                text = json.dumps({"mcpServers": {"files": {"command": "npx", "args": args}}})
                self.assertEqual([s for _, s, _ in findings({".cursor/mcp.json": text}, "JH705")], ["minor"])
        pinned = json.dumps({"mcpServers": {"files": {"command": "npx", "args": ["-y", "@example/files-server@1.2.3"]}}})
        self.assertEqual(findings({".cursor/mcp.json": pinned}, "JH705"), [])

    def test_a_gitlab_remote_include_is_minor(self):
        text = "include:\n  - remote: https://ci.example.invalid/templates/build.yml\nbuild:\n  script: make\n"
        self.assertEqual([(n, s) for n, s, _ in findings({".gitlab-ci.yml": text}, "JH421")], [(2, "minor")])
        local = "include:\n  - local: templates/build.yml\n"
        self.assertEqual(findings({".gitlab-ci.yml": local}, "JH421"), [])

    def test_a_floating_nuget_version_is_minor(self):
        text = '<Project><ItemGroup><PackageReference Include="Example.Lib" Version="2.*"/></ItemGroup></Project>'
        self.assertEqual([s for _, s, _ in findings({"app.csproj": text}, "JH142")], ["minor"])
        self.assertEqual(findings({"app.csproj": text.replace("2.*", "2.1.0")}, "JH142"), [])

    def test_npm_ranges_are_unchanged(self):
        text = json.dumps({"dependencies": {"left-pad": "*", "right-pad": "1.0.0"},
                           "peerDependencies": {"host-lib": "latest"}}, indent=2)
        self.assertEqual(sorted(s for _, s, _ in findings({"package.json": text}, "JH424")), ["info", "minor"])


class ContainerImagesAreInfo(unittest.TestCase):
    def test_kubernetes_and_gitlab_images_on_latest(self):
        k8s = ("apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\nspec:\n  containers:\n    - name: a\n"
               "      image: nginx:latest\n")
        self.assertEqual([s for _, s, _ in findings({"pod.yaml": k8s}, "JH412")], ["info"])
        self.assertEqual([s for _, s, _ in findings({".gitlab-ci.yml": "image: node:latest\n"}, "JH422")], ["info"])

    def test_every_base_image_finding(self):
        text = ("ARG TAG=latest\nARG FREE\nFROM node:${TAG} AS a\nFROM ubuntu\nFROM python:3.12\nFROM app:${FREE}\n"
                "FROM nginx:latest\n")
        self.assertEqual([(n, s) for n, s, _ in findings({"Dockerfile": text}, "JH404")],
                         [(3, "info"), (4, "info"), (5, "info"), (6, "info"), (7, "info")])


class ComposeImages(unittest.TestCase):
    """JH435: a service's image in a Compose file on the latest tag or with no tag."""

    def test_latest(self):
        for value in ("nginx:latest", "nginx:LATEST", "docker.io/library/nginx:latest"):
            with self.subTest(value=value):
                found = compose("services:\n  web:\n    image: %s\n" % value)
                self.assertEqual([(n, s) for n, s, _ in found], [(3, "info")])
                self.assertIn("uses the latest tag", found[0][2])
                self.assertIn(value, found[0][2])

    def test_no_tag(self):
        found = compose("services:\n  db:\n    image: postgres\n")
        self.assertEqual([(n, s) for n, s, _ in found], [(3, "info")])
        self.assertEqual(found[0][2], "Compose image 'postgres' has no tag, so every pull takes whatever is newest.")

    def test_a_version_tag_or_a_digest_is_not_reported(self):
        for value in ("redis:7.2", "redis:7", "node:20.11.1-alpine", "alpine@sha256:" + "0" * 64,
                      "alpine:3.20@sha256:" + "0" * 64, "registry.example.invalid:5000/team/app:1.4.2"):
            with self.subTest(value=value):
                self.assertEqual(compose("services:\n  s:\n    image: %s\n" % value), [])

    def test_a_registry_with_a_port_is_not_a_tag(self):
        found = compose("services:\n  s:\n    image: registry.example.invalid:5000/team/app\n")
        self.assertEqual([s for _, s, _ in found], ["info"])
        self.assertIn("has no tag", found[0][2])
        found = compose("services:\n  s:\n    image: registry.example.invalid:5000/team/app:latest\n")
        self.assertIn("uses the latest tag", found[0][2])

    def test_a_variable_with_a_default_is_read_as_its_default(self):
        for value, what in (("app:${TAG:-latest}", "uses the latest tag"), ("${IMAGE:-busybox}", "has no tag"),
                            ("${REGISTRY:-registry.example.invalid:5000}/app", "has no tag")):
            with self.subTest(value=value):
                found = compose("services:\n  s:\n    image: %s\n" % value)
                self.assertEqual([s for _, s, _ in found], ["info"])
                self.assertIn("%s by the default of its variable" % what, found[0][2])
        self.assertEqual(compose("services:\n  s:\n    image: app:${TAG:-1.4.2}\n"), [])

    def test_a_variable_with_no_default_is_not_guessed(self):
        for value in ("app:${TAG}", "${IMAGE}", "app:$TAG", "${REGISTRY}/app"):
            with self.subTest(value=value):
                self.assertEqual(compose("services:\n  s:\n    image: %s\n" % value), [])

    def test_a_quoted_value(self):
        for value in ('"nginx:latest"', "'nginx:latest'", '"nginx:latest"  # the web front'):
            with self.subTest(value=value):
                found = compose("services:\n  web:\n    image: %s\n" % value)
                self.assertEqual([s for _, s, _ in found], ["info"])
                self.assertIn("Compose image 'nginx:latest' uses the latest tag", found[0][2])
        found = compose("services:\n  web:\n    image: 'nginx'\n")
        self.assertEqual(len(found), 1)
        self.assertIn("Compose image 'nginx' has no tag", found[0][2])
        self.assertEqual(compose("services:\n  web:\n    image: \"nginx:1.27\"\n"), [])

    def test_an_image_under_a_service_among_other_keys(self):
        text = ("name: shop\nservices:\n  api:\n    build: .\n    environment:\n      MODE: prod\n  cache:\n"
                "    ports:\n      - \"6379:6379\"\n    image: redis\n    restart: always\n  web:\n"
                "    image: nginx:1.27\n    depends_on: [api]\nvolumes:\n  data: {}\n")
        self.assertEqual([(n, s) for n, s, _ in compose(text)], [(10, "info")])

    def test_a_value_that_is_not_an_image_reference(self):
        for value in ("*default-image", ">-", "|", "{}", "[]", "nginx latest"):
            with self.subTest(value=value):
                self.assertEqual(compose("services:\n  s:\n    image: %s\n" % value), [])

    def test_an_image_with_an_anchor_in_front_is_that_image(self):
        plain, anchored = (compose("services:\n  s:\n    image: %snginx:latest\n" % mark) for mark in ("", "&img "))
        self.assertEqual(len(plain), 1)
        self.assertEqual(anchored, plain)

    def test_a_build_only_service_has_no_image(self):
        self.assertEqual(compose("services:\n  api:\n    build:\n      context: .\n      dockerfile: Dockerfile\n"),
                         [])

    def test_a_commented_out_line(self):
        text = "services:\n  web:\n    # image: nginx:latest\n    image: nginx:1.27\n#  old:\n#    image: busybox\n"
        self.assertEqual(compose(text), [])

    def test_compose_file_names(self):
        for name in ("compose.yaml", "compose.yml", "docker-compose.yaml", "docker-compose.override.yml",
                     "deploy/docker-compose.prod.yml"):
            with self.subTest(name=name):
                self.assertEqual([s for _, s, _ in compose("services:\n  s:\n    image: busybox\n", name)], ["info"])

    def test_a_file_that_is_not_a_compose_file(self):
        text = "services:\n  web:\n    image: nginx:latest\n"
        for name in ("app.yml", "config/services.yaml", "docker-compose.md", ".github/workflows/ci.yml"):
            with self.subTest(name=name):
                self.assertEqual(compose(text, name), [])

    def test_a_long_line_is_read_in_bounded_time(self):
        import time
        for value in (" " * 200000 + "x", "a" * 200000, "${" * 50000, "$" * 200000 + ":latest"):
            start = time.process_time()
            compose("services:\n  s:\n    image: %s\n" % value)
            self.assertLess(time.process_time() - start, 2.0)


if __name__ == "__main__":
    unittest.main()
