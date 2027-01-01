"""A text in a program that holds a list, a remark of CSS or a table is no script: what a shell would make of its points is said in the report only as
"read in brief", unless the program gives the text to something that runs commands. Then the file is named as not read in full. And a script that names
bash in its first line is named only for what bash does with it."""
import json
import unittest

import _util  # noqa: F401  (puts the scripts on the path)
import jh_core
import jh_rules

BODY = "one ->R>two\nthree >e>X\n%s one two three\necho 'echo a' | bash\nmore words Q"
POINTS = "*", "**", "/*", "/**", "?"
SHOWN = {"a.py": ("t = @T\nprint(t)\n", "t = '\\n'.join([@T, 'x'])\nrender(t)\n", "t = @T\nt += 'x'\nprint(t)\n", "class A:\n    t = @T\nprint(A.t)\n"),
         "a.js": ("const t = @T;\nconsole.log(t);\n", 'const t = [@T, "x"].join("\\n");\nrender(t);\n', "let t = @T;\nt += 'x';\nrender(t);\n", "render({k: @T});\n")}
RUN = {"a.py": ("import subprocess\nt = @T\nsubprocess.run(t, shell=True)\n", "import subprocess\nt = @T\nt += 'x'\nsubprocess.run(t, shell=True)\n",
                "import os\nos.system('\\n'.join([@T, 'x']))\n", "import subprocess\nsubprocess.run(['bash'], input=@T)\n",
                "import subprocess\na = {'k': @T}\nsubprocess.run(a['k'], shell=True)\n", "import subprocess\ndef f(x):\n    subprocess.run(x, shell=True)\nf(@T)\n"),
       "a.js": ('const c = require("child_process");\nc.execSync(@T);\n', 'const c = require("child_process");\nlet t = @T;\nt += "x";\nc.execSync(t);\n',
                'const c = require("child_process");\nc.execSync("bash", {input: @T});\n', 'const c = require("child_process");\nc.spawn("bash", ["-c", @T]);\n',
                'const c = require("child_process");\nconst o = {a: {b: @T}};\nc.execSync("bash", o);\n')}
BY_DASH = "a=$(python3 -c 'print(1)')\nif [[ -z \"$b\" || \"$a\" == \"c\" ]]; then echo d; fi\n"
BY_BOTH = "a=$(python3 -c 'print(1)')\n\"$a\" b\n"


def said_of(name, text):
    """What the report says of a file: that it was not read in full, that it was read in brief, or nothing"""
    aside = jh_rules.scan_sources([jh_core.source_from_text(name, name, text)]).set_aside
    return "named" if "not_read_in_full" in json.dumps(aside, default=str) else "brief" if aside.get("files_read_in_brief") else ""


class SamplesTests(unittest.TestCase):
    def test_a_list_that_is_only_shown_does_not_fail_a_build(self):
        for name, forms in SHOWN.items():
            for form in forms:
                for point in POINTS:
                    with self.subTest(name=name, form=form, point=point):
                        self.assertEqual("brief", said_of(name, form.replace("@T", json.dumps(BODY % point), 1)))

    def test_a_list_that_a_shell_is_given_is_named(self):
        for name, forms in RUN.items():
            for form in forms:
                for point in POINTS:
                    with self.subTest(name=name, form=form, point=point):
                        self.assertEqual("named", said_of(name, form.replace("@T", json.dumps(BODY % point), 1)))

    def test_a_program_of_that_name_in_a_script_is_named(self):
        for point in POINTS:
            with self.subTest(point=point):
                self.assertEqual("named", said_of("a.sh", "#!/bin/bash\n" + (BODY % point).replace("one ->R>two\nthree >e>X", "echo a >R\necho b >e") + "\n"))

    def test_what_only_dash_makes_of_a_script_of_bash_is_a_remark(self):
        for top, wanted in (("#!/bin/bash\n", "brief"), ("#!/usr/bin/env bash\n", "brief"), ("#!/bin/sh\n", "named"), ("#!/bin/dash\n", "named"), ("", "named")):
            with self.subTest(top=top):
                self.assertEqual(wanted, said_of("a.sh", top + BY_DASH))
                self.assertEqual("named", said_of("a.sh", top + BY_BOTH))
                self.assertEqual("", said_of("a.sh", top + "a=b\nif [[ -z \"$b\" || \"$a\" == \"c\" ]]; then echo d; fi\n"))

    def test_the_same_in_a_function_that_nobody_calls(self):
        body = "f() {\n%s\n}\necho done\n"
        for top, wanted in (("#!/bin/bash\n", "brief"), ("#!/bin/sh\n", "named")):
            with self.subTest(top=top):
                self.assertEqual(wanted, said_of("a.sh", top + body % BY_DASH.strip("\n")))
                self.assertEqual("named", said_of("a.sh", top + body % BY_BOTH.strip("\n")))


if __name__ == "__main__":
    unittest.main()
