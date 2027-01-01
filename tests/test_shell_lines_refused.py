"""A line that a shell refuses as a whole while it reads it: nothing of that line is run, however deep the fault stands in it. What was printed in front of it on the same line is not
there then: the reader knows that, or the report says that the script was not followed. And the numbers of the files that stand for commands.

The answers are those of bash 5.3, dash 0.5.12 and the sh of busybox 1.37. No shell is started here."""
import unittest

import _util  # noqa: F401  (puts the scripts on the path)
from _judges import OnAMachine, known

FRAMES = ("if echo e; then x=%s; fi; echo \"$x\"", "echo e\nif echo g; then x=%s; fi\necho \"$x\"")
WRAPS = ("%s", "$(echo \"%s\")", "$(echo %s)", "`echo \"%s\"`", "$(echo $(echo \"%s\"))", "$(echo `echo %s`)")
FAULTS = {"$(if)": ("bash", "dash", "ash"), "$(echo a; fi)": ("bash", "dash", "ash"), "$(( f ); echo i)": ("dash", "ash")}
FILES = {                                                           # bash counts down from 63, busybox up from 64, and in there its own is not open
    "echo \"p1:$(echo <(echo a) <(echo b)):Z\"": ("63 62", "64 65"), "x=<(echo c); echo \"p1:$(echo $x):Z\"": ("63", "64"),
    "echo \"p1:$(cat <(echo <(:))):Z\"": ("63", "64"), "echo \"p1:$(cat <(echo a >/dev/null) <(echo <(:))):Z\"": ("62", "65"),
    "f() { echo <(:); }; echo \"p1:$(f; f):Z\"": ("63\n63", "64\n64"),
}


class ARefusedLine(OnAMachine, unittest.TestCase):
    def inner(self, line):
        return "cat > f9 <<'E0'\n%s\nE0\nr=$(sh ./f9 2>/dev/null)\necho \"p1:$r:Z\"\n" % line

    def test_nothing_of_it_is_run(self):
        for kind in ("dash", "ash"):
            self.on(kind)
            for fault, by in FAULTS.items():
                for wrap in WRAPS:
                    for frame, right in zip(FRAMES, ("p1::Z", "p1:e:Z")):
                        script = self.inner(frame % (wrap % fault))
                        with self.subTest(kind=kind, script=script):
                            self.assertIn(kind, by)
                            reader = self.runs(kind, script)
                            self.assertTrue(reader.count[1] or known(reader).get("1") == {right})

    def test_a_sum_that_nobody_closes(self):
        for kind in ("dash", "ash"):
            self.on(kind)
            for wrap in ("%s", "$(echo \"%s\")", "$(echo $(echo \"%s\"))"):
                for frame, right in zip(FRAMES, ("p1::Z", "p1:e:Z")):
                    script = self.inner(frame % (wrap % "$(( f ); echo i)"))
                    with self.subTest(kind=kind, script=script):
                        reader = self.runs(kind, script)
                        self.assertEqual((known(reader).get("1"), reader.count[1]), ({right}, 0))

    def test_a_sound_line_is_followed(self):
        for kind in ("bash", "dash", "ash"):
            self.on(kind)
            for wrap in WRAPS:
                script = self.inner(FRAMES[0] % (wrap % "$(echo q)"))
                with self.subTest(kind=kind, script=script):
                    reader = self.runs(kind, script)
                    self.assertFalse(reader.count[1])
                    self.assertEqual(known(reader).get("1"), {"p1:e\nq:Z"})

    def test_the_numbers_of_the_files(self):
        for kind, at in (("bash", 0), ("ash", 1)):
            self.on(kind)
            for script, numbers in FILES.items():
                with self.subTest(kind=kind, script=script):
                    said = "p1:%s:Z" % numbers[at].replace("6", "/dev/fd/6")
                    self.assertEqual(known(self.runs(kind, script + "\n")).get("1"), {said})


if __name__ == "__main__":
    unittest.main()
