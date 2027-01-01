"""The folder that a file gives a step (working-directory: in a workflow, WORKDIR in a Dockerfile), and what the step reads there. Three files have one
name and stand in three folders: a piece of an invented key is in one of them, a harmless word in the others. The step that reads the first is told of,
as if the key stood there plainly, and the same step in one of the other folders is quiet: so it is known in which folder each step is.

Nothing here is ever run."""
import unittest

import _util  # noqa: F401
from test_too_long import FIRST, REST, told

RULE = "JH101"
FILES = "mkdir -p w v; echo %s >w/f; echo hello >v/f; echo there >f" % FIRST
READS = "tool --token \"$(cat f)\"%s" % REST
BEGINS = "on: push\n%sjobs:\n  a:\n    runs-on: ubuntu-latest\n%s    steps:\n      - working-directory: .\n        run: %s\n"            # (what a job says of its steps holds for the first one too)


def workflow(step, job="", top=""):
    """A workflow that makes the files, and then has this step: @ is what it reads"""
    return "folders.yml", BEGINS % (top, job, FILES) + step.replace("@", READS)


def image(lines):
    """A Dockerfile that makes the files, and then has these lines"""
    return "Dockerfile", "FROM debian:12\nRUN %s\n" % FILES + lines.replace("@", "RUN " + READS) + "\n"


def of_job(folder):
    """What a job says of all of its steps"""
    return "    defaults:\n      run:\n        working-directory: %s\n" % folder


STEP = "      - run: @\n"
IN = "      - working-directory: %s\n        run: @\n"
IN_THE_FOLDER = {
    "plainly": workflow(IN % "w"),
    "in double quotes": workflow(IN % '"w"'),
    "in single quotes": workflow(IN % "'w'"),
    "a remark behind it": workflow(IN % "w   # there"),
    "from the folder it is in": workflow(IN % "./w"),
    "the folder of the checkout": workflow(IN % "${{ github.workspace }}/w"),
    "up and down again": workflow(IN % "v/../w"),
    "said behind the script": workflow("      - run: @\n        working-directory: w\n"),
    "said behind a script of lines": workflow("      - run: |\n          @\n        working-directory: w\n"),
    "said by the job": workflow(STEP, of_job("w")),
    "said by the file": workflow(STEP, top="defaults:\n  run:\n    working-directory: w\n"),
    "said by the job, and otherwise by the file": workflow(STEP, of_job("w"), "defaults:\n  run:\n    working-directory: v\n"),
    "said by the step, and otherwise by the job": workflow(IN % "w", of_job("v")),
    "an image": image("WORKDIR w\n@"),
    "an image, in quotes": image('WORKDIR "w"\n@'),
    "an image, two steps on the way": image("WORKDIR v\nWORKDIR ../w\n@"),
    "an image, over two lines": image("WORKDIR \\\n  w\n@"),
    "an image, by a name": image("ENV D=w\nWORKDIR $D\n@"),
    "an image, by a name in braces": image("ARG D=w\nWORKDIR ./${D}\n@"),
}
ELSEWHERE = {
    "no folder": workflow(STEP),
    "another one": workflow(IN % "v"),
    "that of the step before": workflow("      - working-directory: w\n        run: echo\n" + STEP),
    "that of the job, and otherwise by the step": workflow(IN % "v", of_job("w")),
    "that of the file, and otherwise by the job": workflow(STEP, of_job("v"), "defaults:\n  run:\n    working-directory: w\n"),
    "said in a script, and by no key": workflow("      - run: |\n          echo '\n          working-directory: w'\n          @\n"),
    "an image, no folder": image("@"),
    "an image, another one": image("WORKDIR v\n@"),
    "an image, and out of it again": image("WORKDIR w\nWORKDIR ..\n@"),
    "an image, by a name": image("ENV D=v\nWORKDIR $D\n@"),
}


class FoldersOfSteps(unittest.TestCase):
    """What a step reads is what stands in its folder"""

    def test_in_the_folder(self):
        """There, the key is put together, and told of"""
        self.assertEqual({}, {what: got for what, (name, text) in IN_THE_FOLDER.items() for got in (told(name, text, RULE),) if got != "T"})

    def test_elsewhere(self):
        """In any other folder no key is put together"""
        self.assertEqual({}, {what: got for what, (name, text) in ELSEWHERE.items() for got in (told(name, text, RULE),) if got != "-"})

    def test_a_folder_that_nobody_knows(self):
        """${{ inputs.where }}: it can be that one, and so it is told of"""
        for name, text in (workflow(IN % "${{ inputs.where }}"), image("ARG D\nWORKDIR $D\n@")):
            with self.subTest(name):
                self.assertEqual("T", told(name, text, RULE))


if __name__ == "__main__":
    unittest.main()
