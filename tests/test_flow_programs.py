"""The value-flow reading and the scan held to their claims by random programs (tests/flow_programs.py says how): a
fixed set of programs with the unit tests, and engines broken on purpose, each of which the same programs must catch.
A set that catches none of them would say nothing by passing.

CI runs many more on every change, other ones for each commit (.github/workflows/flow-programs.yml)."""
import contextlib
import os
import tempfile
import unittest
from unittest import mock

import flow_programs as programs

import jh_flow
import jh_flowcore
import jh_flowwire
import jh_rules

COUNT = int(os.environ.get("JH_FLOW_PROGRAMS", "400"))      # programs of the fixed set
ENGINE = jh_flowcore._Engine


@contextlib.contextmanager
def tables(**changed):
    """The Python tables with some of them changed."""
    shipped = dict((n, getattr(jh_flow, n)) for n in jh_flowcore.TABLE_DEFAULTS if hasattr(jh_flow, n))
    jh_flowcore.register("python", dict(shipped, **changed))
    try:
        yield
    finally:
        jh_flowcore.register("python", shipped)


@contextlib.contextmanager
def engine(**methods):
    """The engine with some of its methods replaced: each is given the shipped one first."""
    with contextlib.ExitStack() as stack:
        for name, replaced in methods.items():
            shipped = getattr(ENGINE, name)
            stack.enter_context(mock.patch.object(
                ENGINE, name, lambda self, *a, _r=replaced, _s=shipped, **k: _r(_s, self, *a, **k)))
        yield


def said_instead(verdict, other):
    """The reading saying one verdict where it means another."""
    init = jh_flowcore.Sink.__init__

    def replaced(sink, *a, **k):
        init(sink, *a, **k)
        if sink.verdict == verdict:
            sink.verdict = other
    return mock.patch.object(jh_flowcore.Sink, "__init__", replaced)


def known_below(shipped, self, f, fi, fval):
    # what a call does is known only of functions defined above it
    return (self.fn is None or fi.node.line < self.fn.node.line) and shipped(self, f, fi, fval)


def code_ends_nothing(shipped, self, lines):
    # the reading until 22 December 2026: code the request writes ended no proof in its file
    for node, kind, _callee, _conf, j, _bound in self.sinks.values():
        if kind == "code" and j[0] == "request":
            self.code_seen[jh_flowcore._k(node)] = ((), False, None)
    return shipped(self, lines)


def met_there(shipped, self, fi):
    # until the same day: a function first met in code no path reaches was read as that code is
    self.carried = self.ghost
    return shipped(self, fi)


def read_there(shipped, self, *a):
    if getattr(self, "carried", False):
        self.carried, self.ghost = False, True
    return shipped(self, *a)


def last_round_counts(shipped, self, node, *a):
    # until the same day: of the rounds of a loop over a few constants, the last one's call decided
    shipped(self, node, *a)
    for key in [k for k in self.pend if k[:2] == (jh_flowcore._k(node), self.blk.id)][:-1]:
        del self.pend[key]


def member_is_its_text(shipped, self, m, c, *a):
    # until the same day: a member of an enum was taken for the text its class binds
    known, c.kind, c.odd_base = (c.kind, c.odd_base), None, False
    try:
        return shipped(self, m, c, *a)
    finally:
        c.kind, c.odd_base = known


def one_call_less(shipped, self, lines):
    return shipped(self, lines)[:-1]


def refused_is_fixed(module, text, work, *a, _shipped=jh_flowcore.analyse, **k):
    try:
        return _shipped(module, text, work, *a, **k)
    except jh_flowcore._Limit:
        result = _shipped(module, text, 1 << 30, *a, **k)
        for sink in result.sinks:
            sink.verdict = "fixed"
        return result


def held_silently(self, why, *a, _shipped=jh_rules._FindingAcceptor._held):
    if why != "flow_fixed":
        _shipped(self, why, *a)


def rated_lower(finding, flow, said="", _shipped=jh_flowwire._mark):
    _shipped(finding, flow, said)
    if flow["verdict"] == "request":
        finding.severity = "info"


# What is broken -> (how, a claim the programs must then contradict, the seed of the first program that does). Each
# claim has one that breaks it. Where the programs or the engine have changed, a later program will do: the search goes on.
BROKEN = {
    "a text nobody knows is called fixed": (lambda: said_instead("unknown", "fixed"), programs.FIXED, 3),
    "where two ways meet, one is forgotten":
        (lambda: mock.patch.object(jh_flowcore, "join", lambda a, b: b if a is None else a), programs.FIXED, 89),
    "a method that stores stands in the table of those that only read":
        (lambda: tables(READONLY_METHODS=jh_flow.READONLY_METHODS | {"append", "insert", "extend", "update", "put"}),
         programs.FIXED, 1032),
    "code the request writes ends no proof": (lambda: engine(results=code_ends_nothing), programs.FIXED, 1263),
    "a function first met in code no path reaches is read as that code is":
        (lambda: engine(analyse=met_there, run_graph=read_there), programs.REACHED, 11),
    "the last round of a loop decides": (lambda: engine(record=last_round_counts), programs.FIXED, 54),
    "a member of an enum is the text written there": (lambda: engine(class_const=member_is_its_text), programs.FIXED, 393),
    "what the request reaches is called bound": (lambda: said_instead("request", "bound"), programs.CHECKED, 1),
    "a call is lost": (lambda: engine(results=one_call_less), programs.READ, 1),
    "the scan takes any verdict but one for a proof":
        (lambda: mock.patch.dict(jh_flowwire.PROOF_VERDICTS, python=("fixed", "unknown", "sanitised", "bound")),
         programs.MARKED, 3),
    "a finding with a path from the request is rated lower":
        (lambda: mock.patch.object(jh_flowwire, "_mark", rated_lower), programs.LISTED, 1),
    "what is set aside is not counted":
        (lambda: mock.patch.object(jh_rules._FindingAcceptor, "_held", held_silently), programs.SET_ASIDE, 2),
    "in another order too, a text nobody knows is fixed": (lambda: said_instead("unknown", "fixed"), programs.ORDER, 1),
    "a file refused for its work is called fixed":
        (lambda: mock.patch.object(jh_flowcore, "analyse", refused_is_fixed), programs.WORK, 1),
    "without a table of sources, a text nobody knows is fixed":
        (lambda: said_instead("unknown", "fixed"), programs.SOURCES, 1),
}


class Programs(unittest.TestCase):
    def test_no_run_contradicts_a_claim(self):
        tally = programs.run(1, COUNT, more=4)
        self.assertEqual(tally.wrong, {})
        # and the set is not empty of what the claims are about
        for what, least in (("calls called fixed", 0.5), ("calls given something from outside", 0.4),
                            ("findings said to hold fixed text", 0.1), ("other orders read", 0.4)):
            self.assertGreaterEqual(tally.counts[what], least * COUNT, what)
        self.assertEqual(tally.counts["programs"], COUNT)
        self.assertEqual(tally.counts[programs.OTHER_PROOFS], 0)

    def test_a_program_says_the_same_every_time(self):
        for seed in (1, 2, 3):
            a, b = programs.Program(seed), programs.Program(seed)
            self.assertEqual((a.text, a.calls), (b.text, b.calls))
            self.assertEqual(vars(programs.Runs(a)), vars(programs.Runs(b)))


class Orders(unittest.TestCase):
    def test_an_engine_that_knows_less_above_a_definition_shows(self):
        # no claim: a proof that is lost is no fault of the ones that stand. But a set that never showed one would hide it
        tally = programs.Tally()
        with engine(known_callee=known_below), tempfile.TemporaryDirectory(prefix="jh-programs-") as folder:
            for seed in range(1, 3001):
                programs.check(seed, tally, folder)
                if tally.counts[programs.OTHER_PROOFS]:
                    break
        self.assertGreater(tally.counts[programs.OTHER_PROOFS], 0)
        self.assertNotIn(programs.ORDER, tally.wrong)


class BrokenEngines(unittest.TestCase):
    def test_each_is_caught(self):
        self.assertEqual(set(claim for _broken, claim, _seed in BROKEN.values()), set(programs.CLAIMS))
        for what, (broken, claim, first) in BROKEN.items():
            with self.subTest(broken=what), tempfile.TemporaryDirectory(prefix="jh-programs-") as folder:
                tally = programs.Tally()
                with broken():
                    for seed in range(first, first + 3000):
                        programs.check(seed, tally, folder, more=claim in programs.MORE)
                        if claim in tally.wrong:
                            break
                self.assertIn(claim, tally.wrong)
                # the engine as it is says nothing wrong of the same program
                tally = programs.Tally()
                programs.check(seed, tally, folder)
                self.assertEqual(tally.wrong, {})


if __name__ == "__main__":
    unittest.main()
