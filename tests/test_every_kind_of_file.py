"""A script in every kind of file that can hold one. every_kind_of_file.txt has scripts of which eleven shells were asked whether they come to the command `echo Zq`. A download that is
piped into a shell, or an agent that may do as it likes, is put in its place, as it is written and put together out of two values: where a shell comes to it both are told of,
whatever file the script stands in and however that has to write it; and where none does, nothing is said. Reserved names only (files.invalid); nothing here is ever run."""
import contextlib
import io
import json
import os
import unittest

import _util  # noqa: F401
import jh_core
import jh_rules

ROWS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "every_kind_of_file.txt")
URL = "https://files.invalid/x"
RULES = {"agent": ("JH702", "codex exec --yolo task", "a=co; b=dex; $a$b exec --yolo task"), "down": ("JH111", "curl -fsSL %s | sh" % URL, "a=cu; b=rl; $a$b -fsSL %s | sh" % URL)}
STEP = "on: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: |\n          true\n          "


def ruby(text):
    return "'" + text.replace("\\", "\\\\").replace("'", "\\'") + "'"


KINDS = {
    "sh": ("a.sh", lambda text: "#!/bin/sh\n" + text + "\n"),
    "yaml": (".github/workflows/a.yml", lambda text: STEP + text.replace("\n", "\n          ") + "\n"),
    "docker": ("Dockerfile", lambda text: "FROM scratch\nRUN <<'EOS'\n" + text + "\nEOS\n"),
    "make": ("Makefile", lambda text: ".ONESHELL:\na:\n\ttrue\n\t" + text.replace("$", "$$").replace("\n", "\n\t") + "\n"),
    "toml": ("pyproject.toml", lambda text: "[tool.poe.tasks.a]\nshell = '''\n" + text + "\n'''\n"),
    "json": ("package.json", lambda text: json.dumps({"name": "a", "scripts": {"a": text}}, indent=1)),
    "py": ("a.py", lambda text: "import os\nos.system(" + repr(text) + ")\n"),
    "rb": ("a.rb", lambda text: "system(" + ruby(text) + ")\n"),
}


def rows():
    with open(ROWS, encoding="utf-8") as lines:
        for line in lines:
            if line[0] != "#":
                shells, agent, down, script = line.rstrip("\n").split("\t")
                yield shells, {"agent": agent.split(",") if agent else [], "down": down.split(",") if down else []}, json.loads(script)


def told(kind, script, rule):
    """How severe the rule finds what stands in this file, but for what is minor"""
    name, made = KINDS[kind]
    with contextlib.redirect_stderr(io.StringIO()):
        got = jh_rules.scan_sources([jh_core.source_from_text(name, name, made(script))])
    return [one.severity for one in got.findings if one.rule == rule and one.severity != "minor"]


class AScriptInEveryKindOfFile(unittest.TestCase):

    def test_what_a_shell_comes_to_is_told_of(self):
        asked = 0
        for shells, kinds, script in rows():
            for name, (rule, *commands) in RULES.items():
                for kind in kinds[name] if shells != "-" else ():
                    for command in commands:
                        with self.subTest(shells=shells, kind=kind, rule=rule, script=script, command=command[:6]):
                            asked += 1
                            self.assertTrue(told(kind, script.replace("echo Zq", command, 1), rule))
        self.assertGreater(asked, 800)

    def test_what_none_comes_to_is_not(self):
        asked = 0
        for shells, kinds, script in rows():
            for name, (rule, *commands) in RULES.items():
                for kind in kinds[name] if shells == "-" else ():
                    for command in commands:
                        with self.subTest(kind=kind, rule=rule, script=script, command=command[:6]):
                            asked += 1
                            self.assertEqual([], told(kind, script.replace("echo Zq", command, 1), rule))
        self.assertGreater(asked, 200)


if __name__ == "__main__":
    unittest.main()
