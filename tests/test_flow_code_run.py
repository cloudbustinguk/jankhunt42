"""Code the request writes ends the proofs of the file it runs in.

The scan says of a JH103 finding that its text is fixed, and with --set-aside-fixed-text leaves it out, only when the
reading proves it. The tests scan with the switch, so that a proof is seen by what is gone. A command built from a
module constant is fixed only while nothing can bind that name again, and text run by eval or exec can: it may say
`global K0`, or import the module and store into it. Text the reading does not know already ended such proofs; text
that comes from the request must as well, wherever in the file it runs. Fixed text that binds nothing, and text
checked to be a number, change nothing."""
import json
import os
import shutil
import tempfile
import unittest

from _util import run_cli

HEAD = "import os\nfrom flask import Flask, request\napp = Flask(__name__)\nK0 = 'ls'\n\n\n"
HANDLER = "@app.route('/run')\ndef run():\n"
COMMAND = "    os.system(K0 + ' -l')\n    return 'ok'\n"
OTHER = "@app.route('/other')\ndef other():\n    %s\n    return 'ok'\n\n\n"

# name -> (file text, is the command's finding kept, lines of the JH102 findings)
CASES = {
    "no_code_run": (HEAD + HANDLER + COMMAND, False, []),
    "exec_of_request_text": (HEAD + HANDLER + "    exec(request.args.get('a', ''))\n" + COMMAND, True, [9]),
    "eval_of_request_text": (HEAD + HANDLER + "    eval(request.args.get('a', ''))\n" + COMMAND, True, [9]),
    "request_text_through_a_name": (HEAD + HANDLER + "    text = request.args.get('a', '')\n    exec(text)\n" + COMMAND,
                                    True, [10]),
    "request_text_in_names_of_its_own": (HEAD + HANDLER + "    exec(request.args.get('a', ''), {})\n" + COMMAND,
                                         True, [9]),
    "request_text_in_another_handler": (HEAD + OTHER % "exec(request.args.get('a', ''))" + HANDLER + COMMAND,
                                        True, [9]),
    "request_text_in_a_helper": (HEAD + "def helper(text):\n    exec(text)\n\n\n" + HANDLER +
                                 "    helper(request.args.get('a', ''))\n" + COMMAND, True, [8]),
    "text_not_known": (HEAD + HANDLER + "    exec(os.environ['X'])\n" + COMMAND, True, [9]),
    "fixed_text_that_binds_nothing_of_the_file": (HEAD + HANDLER + "    exec('x = 1')\n" + COMMAND, False, []),
    "a_number_from_the_request": (HEAD + HANDLER + "    n = int(request.args.get('a', '0'))\n    eval(str(n))\n" +
                                  COMMAND, False, [10]),
}


class CodeTheRequestWrites(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root = tempfile.mkdtemp(prefix="jh-coderun-")
        for name, (text, _, _) in CASES.items():
            os.mkdir(os.path.join(cls.root, name))
            with open(os.path.join(cls.root, name, "app.py"), "w", encoding="utf-8") as fh:
                fh.write(text)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.root, True)

    def scan(self, name, *more):
        r = run_cli("scan", os.path.join(self.root, name), "--json", "--min-severity", "info", "--no-progress",
                    "--no-config", *(more or ("--set-aside-fixed-text",)))
        self.assertEqual(r.returncode, 0, r.stderr)
        return json.loads(r.stdout)

    def test_the_command_is_kept_whenever_request_or_unknown_text_runs_in_the_file(self):
        for name, (text, kept, code_lines) in CASES.items():
            with self.subTest(case=name):
                rep = self.scan(name)
                command_line = text[:text.index("os.system(")].count("\n") + 1
                commands = [f["line"] for f in rep["findings"] if f["rule"] == "JH103"]
                self.assertEqual(commands, [command_line] if kept else [])
                self.assertEqual(rep["set_aside"].get("flow_fixed") or {}, {} if kept else {"JH103": 1})
                # the call that runs the text is reported either way
                self.assertEqual(sorted(f["line"] for f in rep["findings"] if f["rule"] == "JH102"), code_lines)

    def test_a_kept_command_is_rated_as_without_the_reading(self):
        for name in ("exec_of_request_text", "request_text_in_another_handler", "request_text_in_a_helper"):
            with self.subTest(case=name):
                with_reading = [(f["rule"], f["line"], f["severity"]) for f in self.scan(name)["findings"]
                                if f["rule"] == "JH103"]
                listed = [(f["rule"], f["line"], f["severity"])
                          for f in self.scan(name, "--no-progress")["findings"] if f["rule"] == "JH103"]
                self.assertEqual(with_reading, listed)
                self.assertEqual(len(with_reading), 1)


if __name__ == "__main__":
    unittest.main()
