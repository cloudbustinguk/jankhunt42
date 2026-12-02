"""Pinning findings sit on one ladder with two rungs, and none is rated above minor.

A pinning finding is a reference to someone else's code or image that can be moved under the project. Info (below
what a default scan shows): every container image whatever its tag (JH404, JH412, JH422, JH435), an official CI
action on a tag (JH417), an open npm peer range (JH424) and a missing lockfile (JH423). Some ways of running
containers at scale call for `latest` on purpose. Minor (shown by a default scan): a third-party CI action not pinned
to a commit (JH417), an MCP server from an unpinned package (JH705), a GitLab remote include (JH421), a floating NuGet
version (JH142) and an npm dependency on `*` or `latest` (JH424). There a third party's code runs with the project's
credentials, or on the developer's machine, through a reference that can be moved."""
import json
import unittest

import _util  # noqa: F401  (puts scripts/ on the path)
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


class CiActions(unittest.TestCase):
    """JH417 tells an official action (under actions/ or github/) from a third-party one by its owner."""

    def workflow(self, *refs):
        steps = "".join("      - uses: %s\n" % r for r in refs)
        return findings({".github/workflows/ci.yml": "on: push\njobs:\n  b:\n    runs-on: x\n    steps:\n" + steps},
                        "JH417")

    def test_a_third_party_action_on_a_tag_is_minor(self):
        for ref in ("azure/login@v2", "some-owner/deploy-action@main", "docker/build-push-action@v6.1.0",
                    "actionsx/tool@v1"):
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

    def test_a_commit_a_local_action_and_a_docker_image_are_not_reported(self):
        self.assertEqual(self.workflow("azure/login@" + SHA, "actions/checkout@" + SHA, "./local-action",
                                       "docker://alpine:3.20"), [])

    def test_both_in_one_workflow(self):
        found = self.workflow("actions/checkout@v4", "azure/login@v2")
        self.assertEqual(sorted((n, s) for n, s, _ in found), [(6, "info"), (7, "minor")])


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
        self.assertEqual(compose("services:\n  web:\n    image: \"nginx:1.27\"\n"), [])

    def test_an_image_under_a_service_among_other_keys(self):
        text = ("name: shop\nservices:\n  api:\n    build: .\n    environment:\n      MODE: prod\n  cache:\n"
                "    ports:\n      - \"6379:6379\"\n    image: redis\n    restart: always\n  web:\n"
                "    image: nginx:1.27\n    depends_on: [api]\nvolumes:\n  data: {}\n")
        self.assertEqual([(n, s) for n, s, _ in compose(text)], [(10, "info")])

    def test_a_value_that_is_not_an_image_reference(self):
        for value in ("*default-image", "&img nginx:latest", ">-", "|", "{}", "[]", "nginx latest"):
            with self.subTest(value=value):
                self.assertEqual(compose("services:\n  s:\n    image: %s\n" % value), [])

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
            start = time.monotonic()
            compose("services:\n  s:\n    image: %s\n" % value)
            self.assertLess(time.monotonic() - start, 2.0)


if __name__ == "__main__":
    unittest.main()
