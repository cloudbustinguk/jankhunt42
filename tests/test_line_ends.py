"""The end of a line. To a shell a carriage return is a letter like any other: `n=ab<CR>` gives n three signs, and `then<CR>` is no `then`. So the
reader takes it, and a file whose lines end as in DOS is read as each of its readers gets it:

- a script for a shell, a Dockerfile, a program of PHP or Ruby and a TOML file both as their bytes are and with the line ends of Unix (a checkout
  on another machine turns them), and what either reading comes to is reported;
- a workflow and any other YAML file, a makefile, a program of JavaScript or TypeScript with the line ends of Unix alone: whoever reads those hands
  on lines that end so;
- in a Dockerfile the builder takes the carriage return off the line of an instruction, and leaves it in the lines of a here-text;
- a text of another language that holds command lines is read as a shell takes it and as a terminal does, which ends a line at a carriage return.

A file that is cut short in both readings is told of once. Reserved names only (files.invalid); nothing here is ever run."""
import contextlib
import io
import unittest

import _util  # noqa: F401
import jh_core
import jh_rules
from _judges import OnAMachine, known

URL = "https://files.invalid/x"
CR = "\r"
RUN, PRINT = "$n -fsSL %s | sh" % URL, "echo $n -fsSL %s | cat" % URL
COUNT = [0]

# the lines of a step that leaves the name of the command in n, as a shell reads them: the bytes as they are, or after a checkout turned the line ends
A_LETTER_TO_THE_SHELL = {
    "plain, Unix ends": ["n=curl"],
    "plain, DOS ends": ["n=curl" + CR],
    "the end taken off": ["n=curl" + CR, "n=${n%?}"],
    "in a word, taken off": ["n=X" + CR + "curl", "n=${n#X?}"],
    "in a word, replaced": ["n=cu" + CR + "rl", "n=${n%%?rl}rl"],
    "in quotes": ["n='curl" + CR + "'", "n=${n%?}"],
    "counted": ["y=ab" + CR, "z=XYZcurl", "n=${z:${#y}}"],
    "counted, turned": ["y=ab" + CR, "z=XYcurl", "n=${z:${#y}}"],
    "a test": ["y=a" + CR, 'if [ "$y" = a ]; then n=echo; else n=curl; fi'],
    "a test, turned": ["y=a" + CR, 'if [ "$y" = a ]; then n=curl; else n=echo; fi'],
    "a made name": ["y=a" + CR, 'if [ "$y" = a ]; then z=Xecho; else z=Xcurl; fi', "n=${z#?}"],
    "words": ["set -- X" + CR + "curl", "n=${1#X?}"],
    "by case": ["y=a" + CR, "case $y in a) n=echo;; a?) n=curl;; esac"],
}

STEP = "on: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: |\n"
# a file whose lines all end the same way: (its name, the lines with the fixture, the lines of a twin that only prints, the rule)
KINDS = {
    "a script": ("a.sh", "#!/bin/sh\na=cu\nb=rl\n$a$b -fsSL %s | sh\n" % URL, "#!/bin/sh\na=cu\nb=rl\necho $a$b -fsSL %s | cat\n" % URL, "JH111"),
    "a script, a line that goes on": ("a.sh", "#!/bin/sh\na=cu\nb=rl; \\\n$a$b -fsSL %s | sh\n" % URL,
                                      "#!/bin/sh\na=cu\nb=rl; \\\necho $a$b -fsSL %s | cat\n" % URL, "JH111"),
    "a script, a here-text": ("a.sh", "#!/bin/sh\nsh <<E\na=cu\nb=rl\n\\$a\\$b -fsSL %s | sh\nE\n" % URL,
                              "#!/bin/sh\nsh <<E\na=cu\nb=rl\necho \\$a\\$b -fsSL %s | cat\nE\n" % URL, "JH111"),
    "a workflow": (".github/workflows/a.yml", STEP + "          a=cu\n          b=rl\n          $a$b -fsSL %s | sh\n" % URL,
                   STEP + "          a=cu\n          b=rl\n          echo $a$b -fsSL %s | cat\n" % URL, "JH111"),
    "a workflow, a text over two lines": (".github/workflows/a.yml",
                                          STEP + "          y='a\n          b'\n          z=XYZcurl\n          n=${z:${#y}}\n          %s\n" % RUN,
                                          STEP + "          y='a\n          b'\n          z=XYZcurl\n          n=${z:${#y}}\n          %s\n" % PRINT, "JH111"),
    "a Dockerfile": ("Dockerfile", "FROM scratch\nRUN a=cu; b=rl; \\\n    $a$b -fsSL %s | sh\n" % URL,
                     "FROM scratch\nRUN a=cu; b=rl; \\\n    echo $a$b -fsSL %s | cat\n" % URL, "JH111"),
    "a Dockerfile, a here-text": ("Dockerfile", "FROM scratch\nRUN <<E\na=cu\nb=rl\n$a$b -fsSL %s | sh\nE\n" % URL,
                                  "FROM scratch\nRUN <<E\na=cu\nb=rl\necho $a$b -fsSL %s | cat\nE\n" % URL, "JH111"),
    "a makefile": ("Makefile", "all:\n\ta=co; b=dex; $$a$$b --yolo task\n", "all:\n\ta=co; b=dex; echo $$a$$b --yolo task\n", "JH702"),
    "a makefile, a line that goes on": ("Makefile", "all:\n\ta=co; b=dex; \\\n\t$$a$$b --yolo task\n",
                                        "all:\n\ta=co; b=dex; \\\n\techo $$a$$b --yolo task\n", "JH702"),
}

# a text of another language with command lines in it, and how the lines of the text end
TEXTS = {
    "Python, run by a shell": ("a.py", 'import subprocess\nsubprocess.run("%s", shell=True)\n'),
    "Python, sent to a channel": ("a.py", 'import paramiko\nchan = paramiko.SSHClient().invoke_shell()\nchan.send("%s")\n'),
    "Python, kept in a name": ("a.py", 'import subprocess\ntext = "%s"\nsubprocess.run(text, shell=True)\n'),
    "Ruby, run by a shell": ("a.rb", 'system("%s")\n'),
    "Ruby, written to a pipe": ("a.rb", "IO.popen('sh', 'w') { |io| io.write(\"%s\") }\n"),
}
ENDS = {"as in Unix": "\\n", "as in DOS": "\\r\\n", "a carriage return alone": "\\r"}


def scan(name, text):
    """The rules that tell of something in a file of this text; whether it is named as not read in full; how often that is said"""
    COUNT[0] += 1
    name = "line-ends-%d/%s" % (COUNT[0], name)
    said = io.StringIO()
    with contextlib.redirect_stderr(said):
        got = jh_rules.scan_sources([jh_core.source_from_bytes(name, name, text.encode("utf-8"))])
    stopped = got.set_aside.get("checks_failed") or {}
    return sorted({one.rule for one in got.findings}), name in (stopped.get("not_read_in_full") or {}).get("paths", ()), said.getvalue().count(name)


class TheEndOfALine(OnAMachine, unittest.TestCase):

    def test_a_carriage_return_is_a_letter_to_a_shell(self):
        for what, lines in A_LETTER_TO_THE_SHELL.items():
            self.assertIn("JH111", scan("a.sh", "#!/bin/bash\n" + "\n".join(lines + [RUN]) + "\n")[0], what)
            self.assertEqual(scan("a.sh", "#!/bin/bash\n" + "\n".join(lines + [PRINT]) + "\n"), ([], False, 0), what)

    def test_a_file_with_the_line_ends_of_dos(self):
        for what, (name, fixture, twin, rule) in KINDS.items():
            for ends in ("\n", "\r\n"):
                self.assertIn(rule, scan(name, fixture.replace("\n", ends))[0], (what, ends))
                rules, named, _ = scan(name, twin.replace("\n", ends))
                self.assertNotIn(rule, rules, (what, ends))
                self.assertFalse(named, (what, ends))

    def test_what_only_the_bytes_as_they_are_come_to(self):
        """Every line ends as in DOS, and a shell that is given the bytes as they are runs it: the carriage return of a line stands behind a #"""
        lines = ["y=ab", "z=XYZcurl; n=${z:${#y}}; %s #"]
        self.assertIn("JH111", scan("a.sh", "#!/bin/bash\r\n" + "\r\n".join(lines) % RUN + "\r\n")[0])
        self.assertEqual(scan("a.sh", "#!/bin/bash\r\n" + "\r\n".join(lines) % PRINT + "\r\n")[:2], ([], False))
        self.assertNotIn("JH111", scan("a.sh", "#!/bin/bash\n" + "\n".join(lines) % RUN + "\n")[0])       # (with the line ends of Unix it is Zcurl)

    def test_a_text_of_another_language(self):
        for what, (name, around) in TEXTS.items():
            for how, end in ENDS.items():
                dollar = "\\$" if name == "a.rb" else "$"
                lines = end.join(["a=cu", "b=rl", "%s"]) + end
                self.assertIn("JH111", scan(name, around % (lines % (dollar + "a" + dollar + "b -fsSL %s | sh" % URL)))[0], (what, how))
                self.assertNotIn("JH111", scan(name, around % (lines % ("echo " + dollar + "a" + dollar + "b -fsSL %s | cat" % URL)))[0], (what, how))

    def test_cut_short_in_both_readings_is_told_once(self):
        text = "#!/bin/bash\nc=$(echo lruc | perl -ne 'print scalar reverse')\n$c -fsSL %s | cat\n" % URL
        self.assertEqual(scan("a.sh", text), ([], True, 1))
        self.assertEqual(scan("a.sh", text.replace("\n", "\r\n")), ([], True, 1))

    def test_what_the_builder_of_an_image_hands_on(self):
        self.on("bash")
        text = 'FROM scratch\nRUN y=ab; \\\n    echo "p1:${#y}"\nRUN <<E\ny=ab\necho "p2:${#y}" #\nE\nRUN echo "p3:$(printf %s ab | wc -c)"\n'
        self.assertEqual(known(self.runs("bash", text, "docker", "Dockerfile")), {"1": {"p1:2"}, "2": {"p2:2"}, "3": {"p3:2"}})
        text = text.replace("\n", "\r\n")
        self.assertEqual(known(self.runs("bash", text, "docker", "Dockerfile")), {"1": {"p1:2"}, "2": {"p2:3"}, "3": {"p3:2"}})


if __name__ == "__main__":
    unittest.main()
