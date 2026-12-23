"""Kinds of code the value-flow reading meets in real files, and the places where it refuses a text its proof.

tests/fixtures/flow-kinds.txt holds small programs. Each is there because the engine runs lines for it that it runs for no
other program of the tests, or because it shows what one of its refusals is for: weaken that place, and the reading calls
something in the program safer than it is. tests/flow_places.py does that to every place there is and counts those that no
program watches. It takes minutes, so a CI job runs it; here a few places are tried."""
import json
import pathlib
import sys
import unittest

import flow_attacks
import flow_places

import jh_flow

KINDS = pathlib.Path(__file__).parent / "fixtures" / "flow-kinds.txt"
START = """import asyncio, contextlib, dataclasses, enum, json, os, pathlib, re, requests, sqlite3, string, subprocess
import tempfile, urllib.parse
import mylib
from flask import Flask, abort, g, request
app = Flask(__name__)
db = sqlite3.connect('a.db')


"""


def kinds():
    """[(what is said of each reported call of a program, the program)]. A program follows a line `#: ...` that says it, and
    starts with START, unless that line ends with `| alone`."""
    out = []
    for part in ("\n" + KINDS.read_text(encoding="utf-8")).split("\n#: ")[1:]:
        head, body = part.split("\n", 1)
        said, _bar, alone = head.partition(" | ")
        out.append(([] if said == "-" else said.split(), (body if alone else START + body).rstrip("\n") + "\n"))
    return out


class Kinds(unittest.TestCase):
    def test_each_program_is_read_as_recorded(self):
        found = kinds()
        self.assertGreater(len(found), 100)
        for verdicts, program in found:
            result = jh_flow.analyse_python(program, "app.py")
            self.assertTrue(result.analysed, result.reason)
            with self.subTest(program=program):
                self.assertEqual([sink.verdict for sink in result.sinks], verdicts)

    @unittest.skipUnless(sys.version_info >= (3, 11), "needs Python 3.11 (where a call stands in its line)")
    def test_nothing_arrives_where_a_text_is_called_fixed(self):
        for verdicts, program in kinds():
            if "fixed" in verdicts:
                places, made, wrong = flow_attacks.arrives(program, 60)
                self.assertEqual((made, wrong), (set(places), set()), program)


@unittest.skipUnless(sys.version_info >= (3, 12), "needs Python 3.12 (which lines a program runs)")
class Places(unittest.TestCase):
    def test_every_kind_of_refusal_is_found(self):
        kinds_found = set(place.kind for place in flow_places.PLACES.values())
        self.assertEqual(kinds_found, {"unknown", "made", "taken", "asked"})
        self.assertGreater(len(flow_places.PLACES), 600)
        self.assertEqual(len(set((p.start, p.end) for p in flow_places.PLACES.values())), len(flow_places.PLACES))

    def test_the_programs_watch_places(self):
        # (the first ones are there for the places)
        texts = [program for _verdicts, program in kinds()[:6]]
        by_line = {}
        for text, now, lines in flow_places._run_lines(texts):
            for line in lines:
                by_line.setdefault(line, []).append((text, now))
        seen = set()
        for key, place in flow_places.PLACES.items():
            if len(seen - {None}) < 4 and place.start[0] in by_line:
                seen.add(flow_places.watched((key, by_line[place.start[0]]))[1])
        self.assertGreaterEqual(len(seen - {None}), 4)

    def test_a_place_weakened_is_whole_again_afterwards(self):
        program = kinds()[0][1]
        before = flow_places.said(program)
        for key in list(flow_places.PLACES)[::60]:
            with flow_places.weakened(key):
                pass
            self.assertEqual(flow_places.said(program), before)

    def test_the_numbers_are_of_functions_the_engine_has(self):
        recorded = json.loads(flow_places.RECORD.read_text(encoding="utf-8"))
        self.assertEqual(set(recorded) - set(flow_places.FUNCTIONS), set())
        held = {}
        for place in flow_places.PLACES.values():
            held[place.function] = held.get(place.function, 0) + 1
        for function, (open_, not_run) in recorded.items():
            self.assertLessEqual(open_ + not_run, held.get(function, 0), function)


if __name__ == "__main__":
    unittest.main()
