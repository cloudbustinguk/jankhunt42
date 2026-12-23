"""What undoes a proof is noticed: a few programs in which the engine calls a text fixed, changed in every way
tests/flow_attacks.py knows, a fixed set of them. (A CI job runs many more, made of all the programs the tests hold.)"""
import contextlib
import sys
import unittest
from unittest import mock

import _util  # noqa: F401  (finds scripts/)

import flow_attacks
import jh_flowcore as core
import stand_ins

START = "import mylib, os, re, subprocess\nfrom dataclasses import dataclass\nfrom flask import Flask, request\napp = Flask(__name__)\n"
BASES = tuple(START + text for text in (
    # a class, an object of it, a method and a constant read in it
    """

class Job(object):
    host = 'a'

    def go(self):
        os.system('nc ' + self.host)


@app.route('/f')
def f():
    job = Job()
    job.go()
    os.system('ping ' + job.host)
""", """

@dataclass
class Job(object):
    host: str = 'a'
    port: str = '22'


@app.route('/f')
def f():
    job = Job('b')
    print(job.port)
    subprocess.run(f'nc {job.host}', shell=True)
""",
    # a match, a list filled in a loop, a table
    """HOME = '/alpha'


@app.route('/f')
def f():
    m = re.fullmatch('/(alpha|beta)', request.path)
    if m:
        os.system('ls ' + m[1])
""", """

NAMES = ['a', 'b']


@app.route('/f')
def f():
    words = ['ls']
    for name in NAMES:
        words.append(name)
    os.system(' '.join(words))
""", """

TABLE = {'a': 'ls', 'b': 'df'}


def pick(key='a'):
    return TABLE[key]


@app.route('/f')
def f():
    command = pick()
    if command == 'ls':
        command += ' -l'
    os.system(command)
""",
    # a long list read by a built-in
    "\n\n@app.route('/f')\ndef f():\n    names = [%s]\n    print(len(names))\n    os.system(' '.join(names))\n" % ", ".join(
        "'c%d'" % i for i in range(70))))


# what the fixed set holds all of, whatever else it holds
ALWAYS = ("a class with", "a base from", "def change_", "mylib.keep([", "mylib.kept", "sorted(", "class Change_", "from mylib")


def settled_as_text(shipped, self, b, v, local):
    # until 22 December 2026 only a text, a list or a dict was asked whether a function inside binds its name too
    return v if v.typ is not None else shipped(self, b, v, local)


@contextlib.contextmanager
def engine(**changed):
    """The engine with some of its methods replaced: each is called with the shipped one first."""
    with contextlib.ExitStack() as stack:
        for name, function in changed.items():
            shipped = getattr(core._Engine, name)
            stack.enter_context(mock.patch.object(core._Engine, name, lambda self, *a, _f=function, _s=shipped: _f(_s, self, *a)))
        yield


# What is broken -> how. All of these were in the engine until 22 December 2026, and none in a release.
BROKEN = {
    "an object may not say itself what it reads as": lambda: engine(says_itself=lambda _s, self, c: False),
    "a class makes objects of its own only": lambda: engine(construct=lambda _s, self, *a: self.constructed(*a)),
    "an object in a list stays here when the list is handed on": lambda: engine(hold=lambda _s, self, v: None),
    "a field holds what the class body says, whoever has the object": lambda: engine(filled_in=lambda _s, self, c, o: False),
    "a library's function has nothing of what sorted() calls it with": lambda: engine(called_back=lambda _s, self, f, g: None),
    "what is stored in something of a library stays here": lambda: engine(put_away=lambda _s, self, into, v: None),
    "a name an inner function binds keeps the object it was given first": lambda: engine(settle=settled_as_text),
    "a built-in is the built-in after any star import": lambda: mock.patch.object(core, "STAR_BUILTINS", 9),
}


@unittest.skipUnless(sys.version_info >= (3, 11), "needs Python 3.11 (where a call stands in its line)")
class Attacks(unittest.TestCase):
    changes = None

    @classmethod
    def setUpClass(cls):
        cls.changes = []
        for i, base in enumerate(BASES):
            made = flow_attacks.changed(base, seed=i, each=10000)
            always = [x for x in made if x[0].startswith(ALWAYS)]
            cls.changes += always + [x for x in made if x not in always][:80]

    def wrong(self, stop=False):
        out = []
        for what, program in self.changes:
            if flow_attacks.arrives(program, 6)[2]:
                out.append((what, program))
                if stop:
                    break
        return out

    def test_each_base_is_proved_and_what_it_runs_is_fixed(self):
        for base in BASES:
            places, made, wrong = flow_attacks.arrives(base, 60)
            self.assertTrue(places)
            self.assertEqual((made, wrong), (set(places), set()), base)

    def test_nothing_arrives_where_the_engine_still_calls_a_text_fixed(self):
        self.assertGreater(len(self.changes), 600)
        for what, program in self.wrong()[:1]:
            self.fail("%s: something from outside arrives at a call whose text is called fixed\n\n%s" % (what, program))
        # and the engine does not get there by proving nothing any more
        still = sum(bool(flow_attacks.proved(program)) for _what, program in self.changes)
        self.assertGreater(still, len(self.changes) // 4)

    def test_each_engine_with_an_old_fault_is_caught(self):
        for what, broken in BROKEN.items():
            with self.subTest(broken=what), broken():
                self.assertTrue(self.wrong(stop=True))

    def test_a_program_is_changed_the_same_way_every_time(self):
        self.assertEqual(flow_attacks.changed(BASES[0], 5, 40), flow_attacks.changed(BASES[0], 5, 40))
        self.assertNotEqual(flow_attacks.changed(BASES[0], 5, 40), flow_attacks.changed(BASES[0], 6, 40))


@unittest.skipUnless(sys.version_info >= (3, 11), "needs Python 3.11 (where a call stands in its line)")
class StandIns(unittest.TestCase):
    def calls(self, program, worlds=20):
        return [call for seed in range(worlds) for call in stand_ins.run(program, stand_ins.World(seed, program))]

    def test_what_arrives_is_seen_where_it_arrives(self):
        program = "import os\n\n\ndef f():\n    os.system('ls'); os.system('ls ' + input())\n"
        seen = dict((place, any(o for p, o in self.calls(program) if p == place)) for place, _o in self.calls(program))
        self.assertEqual(seen, {(5, 4, 5, 19): False, (5, 21, 5, 47): True, (5, 39, 5, 46): False})

    def test_nothing_reaches_the_machine(self):
        program = ("import os, shutil, subprocess, socket\n\n\ndef f():\n    os.system('touch %s')\n    subprocess.run(['touch', '%s'])\n"
                   "    open('%s', 'w').write('x')\n    exec(\"import os; os.mkdir('%s')\")\n")
        import os
        import tempfile
        with tempfile.TemporaryDirectory(prefix="jh-stand-ins-") as folder:
            path = os.path.join(folder, "made")
            self.assertTrue(self.calls(program % ((path,) * 4)))
            self.assertEqual(os.listdir(folder), [])

    def test_a_program_that_fails_while_it_is_loaded_serves_nothing(self):
        program = "import os\n\n\ndef f():\n    os.system(input())\n\n\n1 / 0\n"
        self.assertEqual(self.calls(program), [])


if __name__ == "__main__":
    unittest.main()
