#!/usr/bin/env python3
"""Where the value-flow engine refuses a text its proof, and whether a test would notice if it stopped doing so.

scripts/jh_flowcore.py calls a text fixed only while nothing is in doubt. It refuses in four ways, which are found here
in its syntax tree:

  unknown   UNKNOWN is handed on: a value nobody knows
  made      a value is made and not said to be fixed
  taken     a value is made again with fixed=False
  asked     a value is asked whether it is .fixed

Each place can be weakened: UNKNOWN becomes a fixed text, the value made is fixed, the question is answered with yes. A
place is watched when the weakened engine then calls something safer than it should in one of the programs the tests hold.

    python3 -B tests/flow_places.py [--jobs N] [--record]

weakens every place and counts, function by function, the ones nothing watches. tests/fixtures/flow-places.json holds the
numbers. Exit code 1 when a function has more than it says: a new refusal needs a program that shows what it is for
(tests/test_flow_places.py). --record writes the numbers down anew. It takes some minutes, and needs Python 3.12.

A place nothing watches is not a fault. It is one whose loss no test would see."""
import argparse
import ast
import collections
import contextlib
import io
import json
import os
import pathlib
import signal
import sys
import textwrap
import time
import unittest
from concurrent.futures import ProcessPoolExecutor
from unittest import mock

import _util  # noqa: F401  (finds scripts/)

import jh_flow
import jh_flowcore as core

Place = collections.namedtuple("Place", "function code number kind start end weaker")
FIXED_TEXT = "Val(True, kind='str', pure=True)"
PATH = pathlib.Path(core.__file__)
SOURCE = PATH.read_text(encoding="utf-8")
RECORD = pathlib.Path(__file__).parent / "fixtures" / "flow-places.json"
LINES = SOURCE.split("\n")
# the tests whose programs are tried
TESTS = ("test_flow", "test_flow_found", "test_flow_code_run", "test_flow_attacks", "test_flow_places")
# how sure a reading is that nothing from outside is run
SAFE = {"request": 0, "unknown": 1, "sanitised": 2, "bound": 2, "fixed": 3}


def _functions():
    """{name: (class or None, node)} of the engine's functions and methods (those of _Engine by their own name)."""
    out = {}
    for node in ast.parse(SOURCE).body:
        for cls, fn in [(None, node)] + [(node.name, inner) for inner in getattr(node, "body", ())
                                         if isinstance(node, ast.ClassDef)]:
            if isinstance(fn, ast.FunctionDef):
                out[fn.name if cls in (None, "_Engine") else cls + "." + fn.name] = (cls, fn)
    return out


FUNCTIONS = _functions()


def _refusals(fn):
    """[(kind, start, end, what stands there when it is weakened)] for the function's node, in their order."""
    above = dict((child, node) for node in ast.walk(fn) for child in ast.iter_child_nodes(node))
    out = []

    def add(kind, node, weaker):
        out.append((kind, (node.lineno, node.col_offset), (node.end_lineno, node.end_col_offset), weaker))

    def says_no(node):
        return isinstance(node, ast.Constant) and node.value is False
    for node in ast.walk(fn):
        if isinstance(node, ast.Name) and node.id == "UNKNOWN" and not isinstance(above[node], ast.Compare):
            add("unknown", node, FIXED_TEXT)
        elif isinstance(node, ast.Attribute) and node.attr == "fixed" and isinstance(node.ctx, ast.Load):
            add("asked", node, "True")
        elif isinstance(node, ast.keyword) and node.arg == "fixed" and says_no(node.value):
            add("taken", node.value, "True")
        elif isinstance(node, ast.Assign) and says_no(node.value) and any(
                isinstance(t, ast.Name) and t.id == "fixed" for t in node.targets):
            add("taken", node.value, "True")
        elif isinstance(node, ast.arguments):
            for arg, value in zip(node.args[len(node.args) - len(node.defaults):], node.defaults):
                if arg.arg == "fixed" and says_no(value):
                    add("taken", value, "True")
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "Val":
            if node.args and says_no(node.args[0]):
                add("made", node.args[0], "True")
            elif not node.args and not any(k.arg == "fixed" for k in node.keywords):
                name = node.func
                out.append(("made", (name.lineno, name.col_offset), (name.end_lineno, name.end_col_offset + 1),
                            "Val(fixed=True" + (", " if node.keywords else "")))
    return sorted(out, key=lambda x: x[1])


def _code(number):
    """A line of the engine without its comment, and the line it stands under when that is needed to tell it."""
    line = LINES[number - 1].split("  #")[0].strip()
    indent = len(LINES[number - 1]) - len(LINES[number - 1].lstrip())
    for up in range(number - 1, 0, -1):
        text = LINES[up - 1]
        if text.strip() and not text.strip().startswith("#") and len(text) - len(text.lstrip()) < indent:
            return text.split("  #")[0].strip() + " / " + line
    return line


def _places():
    out = {}
    for name, (_cls, fn) in FUNCTIONS.items():
        count = collections.Counter()
        for kind, start, end, weaker in _refusals(fn):
            code = _code(start[0])
            count[code] += 1
            out[(name, code, count[code])] = Place(name, code, count[code], kind, start, end, weaker)
    return out


PLACES = _places()


@contextlib.contextmanager
def weakened(key):
    """The engine with one place weakened: the function that holds it is compiled again."""
    place = PLACES[key]
    cls, fn = FUNCTIONS[place.function]
    first = min([fn.lineno] + [d.lineno for d in fn.decorator_list])
    body = [line.encode("utf-8") for line in LINES[first - 1:fn.end_lineno]]
    (a, column), (b, last) = place.start, place.end
    body[a - first:b - first + 1] = [body[a - first][:column] + place.weaker.encode() + body[b - first][last:]] + [
        b""] * (b - a)                                      # (the lines after it keep their numbers)
    made = {}
    text = "\n" * (first - 1) + textwrap.dedent(b"\n".join(body).decode("utf-8"))
    exec(compile(text, core.__file__, "exec"), vars(core), made)
    with mock.patch.object(getattr(core, cls) if cls else core, fn.name, made[fn.name]):
        if place.function == "Val.__init__":                # (what UNKNOWN is was made when the engine was loaded)
            with mock.patch.object(core, "UNKNOWN", core.Val()):
                yield
        else:
            yield


def said(program):
    """What the engine says of the reported calls of a program, in their order; None when it does not read it."""
    result = jh_flow.analyse_python(program, "app.py")
    return [(sink.line, sink.verdict) for sink in result.sinks] if result.analysed else None


def safer(now, then):
    """The lines whose calls the engine is more sure of `then` than `now`."""
    if now is None or then is None or [line for line, _v in now] != [line for line, _v in then]:
        return []
    return [a[0] for a, b in zip(now, then) if SAFE[b[1]] > SAFE[a[1]]]


# ---------------------------------------------------------------------------------------------------------------
# Every place against the programs of the tests
# ---------------------------------------------------------------------------------------------------------------

def programs():
    """The Python programs the tests have the engine read, the short ones first."""
    seen, read = {}, jh_flow.analyse_python

    def reading(source, *a, **k):
        text = source if isinstance(source, str) else bytes(source).decode("utf-8", "replace")
        if len(text) < 9000:
            seen[text] = True
        return read(source, *a, **k)
    with mock.patch.object(jh_flow, "analyse_python", reading):
        for name in TESTS:
            module = __import__(name)
            with contextlib.ExitStack() as stack:
                if getattr(module, "analyse_python", None) is read:
                    stack.enter_context(mock.patch.object(module, "analyse_python", reading))
                with open(os.devnull, "w") as nowhere, contextlib.redirect_stdout(nowhere):
                    unittest.TextTestRunner(stream=io.StringIO(), verbosity=0).run(
                        unittest.defaultTestLoader.loadTestsFromModule(module))
    return sorted(seen, key=len)


def _run_lines(texts):
    """[(program, what is said of it, the lines with a place that it runs)]"""
    wanted, met, tool, events = set(p.start[0] for p in PLACES.values()), set(), 4, sys.monitoring.events
    todo = []
    for cls, fn in FUNCTIONS.values():
        found = vars(getattr(core, cls) if cls else core)[fn.name]
        todo.append(getattr(found, "__func__", getattr(found, "fget", None) or found).__code__)

    def at_line(code, line):
        if line in wanted:
            met.add(line)
    sys.monitoring.use_tool_id(tool, "places")
    sys.monitoring.register_callback(tool, events.LINE, at_line)
    while todo:
        code = todo.pop()
        sys.monitoring.set_local_events(tool, code, events.LINE)
        todo += [inner for inner in code.co_consts if hasattr(inner, "co_code")]
    out = []
    for text in texts:
        met.clear()
        out.append((text, said(text), sorted(met)))
    sys.monitoring.free_tool_id(tool)
    return out


class TooLong(BaseException):
    pass


def _stop(*_given):
    raise TooLong()


def watched(job):
    """(place, the first program that shows it weakened or None, how many were tried)"""
    key, tries = job
    signal.signal(signal.SIGVTALRM, _stop)                  # (a weakened engine may not come to an end)
    slow = tried = 0
    with weakened(key):
        for text, now in tries:
            tried += 1
            try:
                signal.setitimer(signal.ITIMER_VIRTUAL, 2.0)
                then = said(text)
            except TooLong:
                slow += 1
                if slow == 5:
                    break
                continue
            except Exception:                               # (it stops the reading: a test would see that)
                return key, text, tried
            finally:
                signal.setitimer(signal.ITIMER_VIRTUAL, 0)
            if safer(now, then):
                return key, text, tried
    return key, None, tried


def tally(alone, by_line):
    """{function: [places a program runs and none watches, places no program runs]}"""
    out = collections.defaultdict(lambda: [0, 0])
    for key in alone:
        out[key[0]][not by_line.get(PLACES[key].start[0])] += 1
    return dict(sorted(out.items()))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("--jobs", type=int, default=os.cpu_count() or 1)
    parser.add_argument("--record", action="store_true", help="write the numbers to tests/fixtures/flow-places.json")
    given = parser.parse_args(argv)
    start, texts = time.monotonic(), programs()
    by_line = collections.defaultdict(list)
    with ProcessPoolExecutor(given.jobs) as pool:
        parts = [texts[i::given.jobs * 8] for i in range(given.jobs * 8)]
        for text, now, lines in sorted((x for part in pool.map(_run_lines, parts) for x in part), key=lambda x: len(x[0])):
            for line in lines:
                by_line[line].append((text, now))
        todo = [(key, by_line[p.start[0]]) for key, p in PLACES.items()]
        found = dict((key, text) for key, text, _tried in pool.map(watched, todo))
    alone = [key for key, text in found.items() if text is None]
    now, recorded = tally(alone, by_line), json.loads(RECORD.read_text(encoding="utf-8")) if RECORD.exists() else {}
    print("%d programs of the tests, %d places where a text is refused its proof" % (len(texts), len(PLACES)))
    print("  watched: a program notices when the text is no longer refused   %d" % (len(found) - len(alone)))
    print("  run by a program, and watched by none                           %d" % sum(n for n, _m in now.values()))
    print("  run by none                                                     %d" % sum(m for _n, m in now.values()))
    if given.record:
        RECORD.write_text("{\n" + ",\n".join(" %s: %s" % (json.dumps(f), json.dumps(n)) for f, n in now.items()) + "\n}\n",
                          encoding="utf-8")
    more = [f for f, n in now.items() if sum(n) > sum(recorded.get(f, (0, 0)))] if not given.record else []
    for function in more:
        print("\n%s has %d places nothing watches, and %s says %d. One of these is new:" % (
            function, sum(now[function]), RECORD.name, sum(recorded.get(function, (0, 0)))))
        for key in alone:
            if key[0] == function:
                print("  line %d: %s" % (PLACES[key].start[0], key[1]))
    fewer = [f for f, n in recorded.items() if sum(n) > sum(now.get(f, (0, 0)))]
    if fewer and not given.record:
        print("\nfewer than recorded in %s: write it down with --record" % ", ".join(fewer))
    print("%.0f s" % (time.monotonic() - start))
    return 1 if more else 0


if __name__ == "__main__":
    sys.exit(main())
