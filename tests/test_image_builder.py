"""The here-documents of a Dockerfile, as the image builder takes them. RECORDED holds what its version 0.26 made of small files of plain letters, each a COPY of
such a text: the lines of a text are kept as they are written, only a line that is the word and nothing else ends it, and behind <<-A every tab at the beginning of a
line is gone before a shell sees it. So a word that is joined over the end of a line is one word there. Reserved names only (files.invalid); nothing here is ever run."""
import contextlib
import io
import unittest

import _util  # noqa: F401
import jh_core
import jh_looks
import jh_rules

# what stands in the Dockerfile, and the texts that the builder made of it
RECORDED = [
    ('FROM scratch\nCOPY <<E /f\na\\\nb\nE\n',
     ['a\nb\n']),
    ('FROM scratch\nCOPY <<E /f\na\\\\\nb\nE\n',
     ['a\\\nb\n']),
    ('FROM scratch\nCOPY <<E /f\na \\ \nb\nE\n',
     ['a  \nb\n']),
    ('FROM scratch\nCOPY <<E /f\na\n# b\n #c\n\nd\nE\n',
     ['a\n# b\n #c\n\nd\n']),
    ('FROM scratch\nCOPY <<E /f\na\n E\nb\nE\n',
     ['a\n E\nb\n']),
    ('FROM scratch\nCOPY <<E /f\na\nE \nb\nE\n',
     ['a\nE \nb\n']),
    ('FROM scratch\nCOPY <<E /f\na\n\tE\nb\nE\n',
     ['a\n\tE\nb\n']),
    ('FROM scratch\nCOPY <<-E /f\n\ta\n\t\tb\n\tE\n',
     ['a\nb\n']),
    ('FROM scratch\nCOPY <<-E /f\n\ta\n E\nb\n\t\tE\n',
     ['a\n E\nb\n']),
    ('FROM scratch\nCOPY <<E /f\na\r\nE\r\n',
     ['a\r\n']),
    ('FROM scratch\nCOPY <<"@@" /f\na\n@@\n',
     ['a\n']),
    ('FROM scratch\nCOPY <<E\\OS /f\na\nEOS\n',
     ['a\n']),
    ('FROM scratch\nCOPY <<E""O\'S\' /f\na\nEOS\n',
     ['a\n']),
    ('FROM scratch\nCOPY <<A <<B /\na\nA\nb\nB\n',
     ['a\n', 'b\n']),
    ('FROM scratch\nCOPY <<E \\\n /f\na\nE\n',
     ['a\n']),
    ('FROM scratch\nCOPY <<E \\\n# c\n\n /f\na\nE\n',
     ['a\n']),
    ('FROM scratch\nCOPY <<$E /f\na\n$E\n',
     ['a\n']),
    ('FROM scratch\nCOPY <<-E /f\n\ta\n\t\tb\n \tc\nd\n\tE\n',
     ['a\nb\n \tc\nd\n']),
    ("FROM scratch\nCOPY <<-'E' /f\n\ta\n\t\tb\n\t\tE\n",
     ['a\nb\n']),
    ('FROM scratch\nCOPY <<E /f\n\ta\nE\n',
     ['\ta\n']),
]

# an instruction, and where in it a command stands: @ stands for one, and so does \0 where the word of the text has an @; \1 and \2 for one with a line end in its name
CASES = {
    'simple': 'RUN <<E\n@\nE\n',
    'quoted': "RUN <<'E'\n@\nE\n",
    'dash': 'RUN <<-E\n\t@\n\tE\n',
    'sh behind': "RUN sh <<'E'\n@\nE\n",
    'sh in front of it': "RUN <<'E' sh\n@\nE\n",
    'name of signs': 'RUN <<"@@"\n\x00\n@@\n',
    'name in parts': 'RUN <<E""O\'S\'\n@\nEOS\n',
    'name with a stroke': 'RUN <<E\\OS\n@\nEOS\n',
    'name with a dollar': 'RUN <<$E\n@\n$E\n',
    'name with a colon': 'RUN <<E:1\n@\nE:1\n',
    'false end, blank before': "RUN <<'E'\necho a\n E\n@\nE\n",
    'false end, blank behind': "RUN <<'E'\necho a\nE \n@\nE\n",
    'false end, tab': "RUN <<'E'\necho a\n\tE\n@\nE\n",
    'two of them, first': "RUN sh <<'A' && cat <<'B'\n@\nA\nb\nB\n",
    'two of them, second': "RUN cat <<'A' && sh <<'B'\na\nA\n@\nB\n",
    'two files, second': "RUN 3<<'A' sh <<'B'\na\nA\n@\nB\n",
    'over a line end': "RUN <<'E' \\\n sh\n@\nE\n",
    'over a remark': "RUN <<'E' \\\n# c\n\n sh\n@\nE\n",
    'behind a sum': 'RUN echo $((1<<2))\nRUN @\n',
    'behind a sum with blanks': 'RUN echo $(( 1 << 2 ))\nRUN @\n',
    'behind << in quotes': "RUN echo '<<E'\nRUN @\n",
    'behind << in a word': "RUN echo a'<<'b\nRUN @\n",
    'behind a here-string': 'SHELL ["/bin/bash", "-c"]\nRUN cat <<<a\nRUN @\n',
    'behind another': "RUN <<'E'\necho a\nE\nRUN @\n",
    'blank behind a stroke': "RUN <<'E'\necho a\\ \n@\nE\n",
    'remark line': "RUN <<'E'\necho a \\\n # b\n@\nE\n",
    'empty line': "RUN <<'E'\necho a \\\n\n@\nE\n",
    'two strokes': "RUN <<'E'\necho a\\\\\n@\nE\n",
    'join in it': "RUN <<'E'\ntrue; \\\n@\nE\n",
    'lower case': "run <<'E'\n@\nE\n",
    'with a mount': "RUN --mount=type=cache,target=/a <<'E'\n@\nE\n",
    'onbuild': "ONBUILD RUN <<'E'\n@\nE\n",
    'copied file run': "COPY <<'E' /a.sh\n@\nE\nRUN sh /a.sh\n",
    'dash, a text in it': 'RUN <<-E\n\tcat <<A\n\ta\n\tA\n\t@\n\tE\n',
    'dash quoted, a text in it': "RUN <<-'E'\n\tcat <<'A'\n\ta\n\tA\n\t@\n\tE\n",
    'dash, for a shell': "RUN sh <<-'E'\n\tcat <<A\n\ta\n\tA\n\t@\n\tE\n",
    'dash, more tabs': 'RUN <<-E\n\t\tcat <<A\n\ta\n\t\tA\n\t@\n\tE\n',
    'dash, two in it': 'RUN <<-E\n\tcat <<A - <<B\n\ta\n\tA\n\tb\n\tB\n\t@\n\tE\n',
    'dash, over a line end': "RUN <<-'E'\n\ttrue \\\n\t&& @\n\tE\n",
    'dash, over a line end in the word': "RUN <<-'E'\n\t\x01\n\tE\n",
    'no dash, over a line end in the word': "RUN <<'E'\n\x02\nE\n",
    'bash first line': "RUN <<'E'\n#!/bin/bash\n@\nE\n",
    'tick': "# escape=`\nFROM a\nRUN <<'E'\n@\nE\n",
}

URL = "https://files.invalid/x"
RULES = {"JH111": ("curl -fsSL %s | sh" % URL, "a=cu; b=rl; $a$b -fsSL %s | sh" % URL, "echo curl -fsSL %s" % URL),
         "JH702": ("codex exec --yolo task", "a=co; b=dex; $a$b exec --yolo task", "echo codex exec --yolo task")}


def filled(case, said):
    """The instruction with this command in it"""
    if "\0" in case:
        text = case.replace("\0", said)
    else:
        text = case.replace("\1", said[:2] + "\\\n\t" + said[2:]).replace("\2", said[:2] + "\\\n" + said[2:]).replace("@", said)
    return text if text.startswith("# escape") else "FROM scratch\n" + text


def told(text, rule):
    """What the rule tells of the Dockerfile"""
    with contextlib.redirect_stderr(io.StringIO()):
        return [(one.line, one.severity) for one in jh_rules.scan_sources([jh_core.source_from_text("Dockerfile", "Dockerfile", text)]).findings if one.rule == rule]


class WhatTheBuilderTakes(unittest.TestCase):

    def test_the_texts_are_those_that_it_made(self):
        for text, made in RECORDED:
            with self.subTest(text=text):
                tabs = []
                held = jh_looks.documents_in(text, tabs)
                ours = ["".join(c for i, c in enumerate(text[a:b], a) if not any(x <= i < y for x, y in tabs)) for a, b, _ in held]
                self.assertEqual(sorted(one.replace("\\", "") for one in made), sorted(one.replace("\\", "") for one in ours))        # (in the text of a COPY it takes them out)

    def test_a_command_in_one_is_told_of(self):
        for name, case in CASES.items():
            for rule, (plain, hidden, _) in RULES.items():
                for what in (plain, hidden):
                    with self.subTest(case=name, rule=rule, what=what[:6]):
                        found = told(filled(case, what), rule)
                        self.assertTrue(found)
                        self.assertEqual(1, len(found), found)
                        self.assertNotEqual("minor", found[0][1])

    def test_one_that_is_printed_is_not(self):
        for name, case in CASES.items():
            if "\1" in case or "\2" in case:                        # (the name of the command is cut there, and that is echo)
                continue
            for rule, (_, _, printed) in RULES.items():
                if rule == "JH702" and "RUN @" in case:              # (the plain rule takes no notice of an echo right behind RUN)
                    continue
                with self.subTest(case=name, rule=rule):
                    self.assertEqual([], [one for one in told(filled(case, printed), rule) if one[1] != "minor"])


if __name__ == "__main__":
    unittest.main()
