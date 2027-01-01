"""Coverage of the lines a change adds (`review --coverage FILE`, `--min-new-coverage N`).

A team's tests write a coverage report; `review` knows which lines a change adds. For each changed file the review
read, this module takes the added lines the report lists as executable, and of those the ones it says ran (a hit
count above nought). Two formats are read, told apart by content: Cobertura XML and LCOV tracefiles.

The report is what the build says about itself: jankhunt42 runs no tests and does not check the report against the
reviewed revision. It is read as untrusted input that can only inform. Every input is bounded (the MAX_ constants);
XML is read with entities refused and nothing fetched; a file that is neither format stops the run. A report never
changes a finding, the Jank Score or the passport.

What cannot be measured is said, never folded into a number: a changed file no report names is "no coverage data";
an added line a report does not list as executable is counted neither way; a report entry that could name more than
one changed file is "not matched" and listed. With nothing measurable the result is "nothing to measure".
"""
from __future__ import annotations

import hashlib
import os
import re
import stat
from dataclasses import dataclass, field
from fractions import Fraction
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Set, Tuple
from xml.parsers import expat

from jh_core import display_path, report_file_name, safe_text, visible_text

MAX_FILES = 20                     # --coverage files in one run
MAX_BYTES = 64 * 1024 * 1024       # one coverage file
MAX_DEPTH = 32                     # XML element nesting
MAX_ATTR = 4096                    # characters in one XML attribute value or one source root
MAX_SOURCES = 100                  # Cobertura <source> roots read
MAX_ENTRIES = 100000               # files listed in one report
MAX_LINE_ENTRIES = 20000000        # line entries across every report of a run
MAX_TEXT_LINE = 8192               # characters in one LCOV line
MAX_PATH = 4096                    # characters in a file path inside a report
MAX_LINE = 10000000                # a line number above this is not a line
MAX_SHOWN = 200                    # characters of a report's path when the report lists it

FORMATS = ("cobertura", "lcov")
NOT_COVERED = (
    "Branch coverage is not read: a line counts as run when its hit count is above nought, whichever of its "
    "branches ran.",
    "Only added lines in the changed files this review read are measured; coverage of the whole project is not.",
    "jankhunt42 runs no tests. The numbers are what the coverage report says; the report is not checked against "
    "the reviewed revision.",
    "Coverage does not enter the Jank Score or the passport, and never changes a finding.",
)

_COUNT = re.compile(r"[0-9]{1,18}\Z")
_LCOV_START = re.compile(r"(TN|SF|VER):")
_LCOV_TAG = re.compile(r"[A-Z][A-Z0-9_]{0,15}:")


class CoverageRefused(ValueError):
    """The file cannot be read as a coverage report; the message says why."""


@dataclass
class Report:
    path: str
    shown: str
    sha256: str
    format: str = ""
    sources: List[str] = field(default_factory=list)
    entries: Dict[str, Dict[int, int]] = field(default_factory=dict)   # path as written -> line -> hits
    files_listed: int = 0
    line_entries: int = 0
    malformed: int = 0                     # line entries or records that could not be read
    unterminated: List[str] = field(default_factory=list)              # LCOV records with no end_of_record
    matched: int = 0
    unmatched_entries: int = 0             # entries naming no file this change touches
    not_matched: List[Dict[str, Any]] = field(default_factory=list)

    def summary(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {"file": self.shown, "sha256": self.sha256, "format": self.format,
                               "files_listed": self.files_listed, "line_entries": self.line_entries,
                               "matched_changed_files": self.matched,
                               "entries_for_files_not_changed": self.unmatched_entries}
        if self.malformed:
            out["malformed_entries"] = self.malformed
        if self.unterminated:
            out["unterminated_records"] = len(self.unterminated)
        if self.not_matched:
            out["not_matched"] = self.not_matched
        return out


def _shown(text: str) -> str:
    return safe_text(visible_text(str(text)))[:MAX_SHOWN]


def _count(text: Any) -> Optional[int]:
    """A non-negative whole number written in ASCII digits, at most 18 of them; anything else is None."""
    if not isinstance(text, str):
        return None
    text = text.strip()
    return int(text) if _COUNT.match(text) else None


def _read(path: str) -> bytes:
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0))
    except OSError as exc:
        raise CoverageRefused("cannot read %s: %s" % (path, exc.strerror or exc))
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise CoverageRefused("%s is not a regular file" % path)
        with os.fdopen(fd, "rb", closefd=False) as fh:
            raw = fh.read(MAX_BYTES + 1)
    except OSError as exc:
        raise CoverageRefused("cannot read %s: %s" % (path, exc.strerror or exc))
    finally:
        os.close(fd)
    if len(raw) > MAX_BYTES:
        raise CoverageRefused("%s is over %d bytes" % (path, MAX_BYTES))
    return raw


def detect(raw: bytes) -> str:
    """cobertura, lcov, or "" for neither: by content, never by file name."""
    head = raw[:4096].lstrip(b"\xef\xbb\xbf").lstrip()
    if head.startswith(b"<"):
        return "cobertura"
    first = head.split(b"\n", 1)[0].strip()
    return "lcov" if _LCOV_START.match(first.decode("ascii", "replace")) else ""


class _Budget:
    def __init__(self) -> None:
        self.lines = 0

    def spend(self, report: Report) -> None:
        self.lines += 1
        report.line_entries += 1
        if self.lines > MAX_LINE_ENTRIES:
            raise CoverageRefused("the coverage reports hold more than %d line entries" % MAX_LINE_ENTRIES)


def _add(report: Report, keep: Callable[[str], bool], name: str, number: Any, hits: Any) -> None:
    line, count = _count(number), _count(hits)
    if line is None or count is None or not 1 <= line <= MAX_LINE:
        report.malformed += 1
        return
    if keep(name):
        lines = report.entries.setdefault(name, {})
        lines[line] = max(lines.get(line, 0), count)


def _listed(report: Report, seen: Set[str], name: str, keep: Optional[Callable[[str], bool]] = None) -> None:
    if keep is not None and keep(name):
        report.entries.setdefault(name, {})     # named, even with no line listed: matched, with nothing to measure
    if name not in seen:
        seen.add(name)
        report.files_listed = len(seen)
        if len(seen) > MAX_ENTRIES:
            raise CoverageRefused("%s lists more than %d files" % (report.shown, MAX_ENTRIES))


def _cobertura(raw: bytes, report: Report, keep: Callable[[str], bool], budget: _Budget) -> None:
    """Cobertura XML: <class filename=...><lines><line number= hits=/> under each class (a method's own <lines>
    repeat the class's and are not read), and the <source> roots the file names are relative to."""
    parser = expat.ParserCreate()
    parser.SetParamEntityParsing(expat.XML_PARAM_ENTITY_PARSING_NEVER)   # no external DTD, no parameter entity
    parser.buffer_text = True
    stack: List[str] = []
    seen: Set[str] = set()
    state: Dict[str, Any] = {"file": None, "text": None}

    def refuse(why: str) -> None:
        raise CoverageRefused("%s %s" % (report.shown, why))

    def doctype(name, system_id, public_id, has_internal_subset):
        # older tools write <!DOCTYPE coverage SYSTEM "...coverage-04.dtd">: accepted, and the DTD is never fetched
        if has_internal_subset:
            refuse("declares a DTD internal subset; a coverage report with declarations is not read")

    def entity(*_args):
        refuse("declares an entity; a coverage report with entities is not read")

    def skipped(name, _is_param):
        refuse("refers to an entity (%s) that is not read" % _shown(name))

    def external(*_args):
        refuse("refers to an external entity, which is never fetched")

    def start(name, attrs):
        if not stack and name != "coverage":
            refuse("is XML but not a Cobertura report (its root element is %s)" % _shown(name))
        stack.append(name)
        if len(stack) > MAX_DEPTH:
            refuse("is nested deeper than %d elements" % MAX_DEPTH)
        for value in attrs.values():
            if len(value) > MAX_ATTR:
                refuse("holds an attribute over %d characters" % MAX_ATTR)
        if name == "class":
            filename = attrs.get("filename")
            if not filename or len(filename) > MAX_PATH:
                report.malformed += 1
                state["file"] = None
            else:
                state["file"] = filename
                _listed(report, seen, filename, keep)
        elif name == "line" and len(stack) >= 3 and stack[-2] == "lines" and stack[-3] == "class":
            budget.spend(report)
            if state["file"] is None:
                report.malformed += 1
            else:
                _add(report, keep, state["file"], attrs.get("number"), attrs.get("hits"))
        elif name == "source" and len(stack) >= 2 and stack[-2] == "sources":
            state["text"] = []

    def end(name):
        if name == "source" and state["text"] is not None:
            text = "".join(state["text"]).strip()
            state["text"] = None
            if text and len(report.sources) < MAX_SOURCES:
                report.sources.append(text)
        elif name == "class":
            state["file"] = None
        stack.pop()

    def chars(data):
        if state["text"] is not None:
            state["text"].append(data)
            if sum(len(t) for t in state["text"]) > MAX_ATTR:
                refuse("holds a source root over %d characters" % MAX_ATTR)

    parser.StartDoctypeDeclHandler = doctype
    parser.EntityDeclHandler = entity
    parser.UnparsedEntityDeclHandler = entity
    parser.SkippedEntityHandler = skipped
    parser.ExternalEntityRefHandler = external
    parser.StartElementHandler = start
    parser.EndElementHandler = end
    parser.CharacterDataHandler = chars
    try:
        parser.Parse(raw, True)
    except expat.ExpatError as exc:
        raise CoverageRefused("%s is not well-formed XML: %s" % (report.shown, expat.ErrorString(exc.code)))
    except RecursionError:
        raise CoverageRefused("%s is nested too deeply" % report.shown)


def _lcov(raw: bytes, report: Report, keep: Callable[[str], bool], budget: _Budget) -> None:
    """LCOV tracefile: records from SF:<path> to end_of_record, each line DA:<line>,<hits>[,<checksum>]. A record
    with no end_of_record (cut short, or followed by another SF:) is not read, and is counted and named."""
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise CoverageRefused("%s is not UTF-8 text" % report.shown)
    seen: Set[str] = set()
    name: Optional[str] = None
    lines: List[Tuple[str, str]] = []
    bad = False

    def close() -> None:
        if name is not None and not bad:
            if keep(name):
                report.entries.setdefault(name, {})
            for number, hits in lines:
                _add(report, keep, name, number, hits)

    for row in text.lstrip("﻿").split("\n"):
        if len(row) > MAX_TEXT_LINE:
            raise CoverageRefused("%s holds a line over %d characters" % (report.shown, MAX_TEXT_LINE))
        row = row.strip()
        if not row:
            continue
        if row.startswith("SF:"):
            if name is not None:
                report.unterminated.append(_shown(name))
            name, lines, bad = row[3:], [], False
            if not name or len(name) > MAX_PATH:
                report.malformed += 1
                bad = True
            else:
                _listed(report, seen, name)
        elif row == "end_of_record":
            if name is None:
                report.malformed += 1
            else:
                close()
            name, lines, bad = None, [], False
        elif row.startswith("DA:"):
            budget.spend(report)
            fields = row[3:].split(",")
            if name is None or len(fields) not in (2, 3):
                report.malformed += 1
            else:
                lines.append((fields[0], fields[1]))
        elif not _LCOV_TAG.match(row):
            report.malformed += 1
    if name is not None:
        report.unterminated.append(_shown(name))


def load(path: str, keep: Callable[[str], bool], budget: Optional[_Budget] = None) -> Report:
    raw = _read(path)
    report = Report(path=path, shown=_shown(report_file_name(path)), sha256=hashlib.sha256(raw).hexdigest())
    report.format = detect(raw)
    if not report.format:
        raise CoverageRefused("%s is neither a Cobertura XML nor an LCOV coverage report" % report.shown)
    (_cobertura if report.format == "cobertura" else _lcov)(raw, report, keep, budget or _Budget())
    return report


def check_paths(paths: Sequence[str]) -> None:
    if len(paths) > MAX_FILES:
        raise CoverageRefused("at most %d --coverage files in one run" % MAX_FILES)


def load_all(paths: Sequence[str], keep: Callable[[str], bool] = lambda name: True) -> List[Report]:
    check_paths(paths)
    budget = _Budget()
    return [load(p, keep, budget) for p in paths]


# ---------------------------------------------------------------------------
# Matching a report's file to a changed file
# ---------------------------------------------------------------------------

def _parts(path: str) -> List[str]:
    return [p for p in path.replace("\\", "/").split("/") if p not in ("", ".")]


def basename(path: str) -> str:
    parts = _parts(path)
    return parts[-1] if parts else ""


def _absolute(path: str) -> bool:
    return path.replace("\\", "/").startswith("/")


def _relative_to(path: str, roots: Sequence[str]) -> Optional[str]:
    """The path as a "/"-joined path inside the reviewed folder, or None when it leaves it."""
    if _absolute(path):
        norm = os.path.normpath(path.replace("\\", "/"))
        for root in roots:
            if norm == root:
                return None
            if norm.startswith(root.rstrip("/") + "/"):
                return norm[len(root.rstrip("/")) + 1:]
        return None
    parts = _parts(path)
    if not parts or ".." in parts:
        return None
    return "/".join(parts)


def _join(source: str, name: str) -> str:
    if _absolute(name):
        return name
    return source.replace("\\", "/").rstrip("/") + "/" + name.replace("\\", "/")


class Matcher:
    def __init__(self, root: str, changed: Iterable[str]) -> None:
        self.changed = set(changed)
        self.roots = list(dict.fromkeys(os.path.normpath(r) for r in (os.path.abspath(root), os.path.realpath(root))))
        self.by_name: Dict[str, List[str]] = {}
        for rel in self.changed:
            self.by_name.setdefault(basename(rel), []).append(rel)

    def keep(self, name: str) -> bool:
        return basename(name) in self.by_name

    def exact(self, name: str, sources: Sequence[str]) -> Tuple[Set[str], str]:
        """Steps 1 and 2: the path as written, relative to the reviewed folder; then under each source root."""
        rel = _relative_to(name, self.roots)
        if rel is not None and rel in self.changed:
            return {rel}, "as written"
        found = set()
        for source in sources:
            rel = _relative_to(_join(source, name), self.roots)
            if rel is not None and rel in self.changed:
                found.add(rel)
        return found, "under a source root"

    def ending(self, name: str, sources: Sequence[str]) -> Set[str]:
        """Step 3: changed files whose path and the report's path end alike, the shorter wholly, two parts or more."""
        found = set()
        for full in [name] + [_join(s, name) for s in sources]:
            parts = _parts(full)
            for rel in self.by_name.get(basename(full), ()):
                theirs = rel.split("/")
                k = min(len(parts), len(theirs))
                if k >= 2 and parts[-k:] == theirs[-k:]:
                    found.add(rel)
        return found


# ---------------------------------------------------------------------------
# The measure
# ---------------------------------------------------------------------------

def ranges(lines: Iterable[int]) -> str:
    """3, 5, 6, 7 -> "3, 5-7"."""
    out: List[str] = []
    start = prev = None
    for n in sorted(lines):
        if prev is not None and n == prev + 1:
            prev = n
            continue
        if start is not None:
            out.append(str(start) if start == prev else "%d-%d" % (start, prev))
        start = prev = n
    if start is not None:
        out.append(str(start) if start == prev else "%d-%d" % (start, prev))
    return ", ".join(out)


def share_text(covered: int, executable: int) -> str:
    """The share rounded down to one decimal, so a share under a gate is never shown as the gate's own value."""
    return "%d.%d" % divmod(covered * 1000 // executable, 10)


def measure(reports: Sequence[Report], matcher: Matcher, added: Dict[str, Set[int]]) -> Dict[str, Any]:
    """Match every report entry to a changed file, merge the reports, and count added lines per file."""
    merged: Dict[str, Dict[int, int]] = {}
    for report in reports:
        exact: Dict[str, List[str]] = {}
        endings: Dict[str, List[str]] = {}
        for name in report.entries:
            found, _how = matcher.exact(name, report.sources)
            if len(found) > 1:
                report.not_matched.append({"path": _shown(name), "reason": "more than one source root gives a "
                                           "changed file: %s" % ", ".join(sorted(display_path(f) for f in found))})
                continue
            if found:
                exact.setdefault(found.pop(), []).append(name)
                continue
            found = matcher.ending(name, report.sources)
            if len(found) > 1:
                report.not_matched.append({"path": _shown(name), "reason": "its path ends like more than one changed "
                                           "file: %s" % ", ".join(sorted(display_path(f) for f in found))})
            elif found:
                endings.setdefault(found.pop(), []).append(name)
            else:
                report.unmatched_entries += 1
        report.unmatched_entries += report.files_listed - len(report.entries)
        for rel, names in endings.items():
            if rel in exact or len(names) > 1:
                why = ("another entry in this report names %s by its path" % display_path(rel) if rel in exact
                       else "more than one entry in this report ends like %s" % display_path(rel))
                report.not_matched.extend({"path": _shown(n), "reason": why} for n in sorted(names))
                continue
            exact[rel] = names
        for rel, names in exact.items():
            report.matched += 1
            lines = merged.setdefault(rel, {})
            for name in names:
                for number, hits in report.entries[name].items():
                    lines[number] = max(lines.get(number, 0), hits)
    files = []
    no_data = []
    for rel in sorted(added):
        if not added[rel]:
            continue
        if rel not in merged:
            no_data.append(display_path(rel))
            continue
        listed = merged[rel]
        executable = {n for n in added[rel] if n in listed}
        covered = {n for n in executable if listed[n] > 0}
        item: Dict[str, Any] = {"path": display_path(rel), "added": len(added[rel]), "executable": len(executable),
                                "covered": len(covered)}
        item["share"] = float(share_text(len(covered), len(executable))) if executable else None
        uncovered = sorted(executable - covered)
        if uncovered:
            item["uncovered"] = ranges(uncovered)
        files.append(item)
    executable_total = sum(f["executable"] for f in files)
    covered_total = sum(f["covered"] for f in files)
    out: Dict[str, Any] = {
        "measured": executable_total > 0,
        "added_lines": sum(f["added"] for f in files),
        "executable": executable_total,
        "covered": covered_total,
        "share": float(share_text(covered_total, executable_total)) if executable_total else None,
        "files": files,
        "no_coverage_data": no_data,
        "reports": [r.summary() for r in reports],
        "not_covered": list(NOT_COVERED),
    }
    return out


def _worst(files: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    pulling = [f for f in files if f["executable"] and f["covered"] < f["executable"]]
    return sorted(pulling, key=lambda f: (f["covered"] * 1.0 / f["executable"], f["covered"] - f["executable"],
                                          f["path"]))


def gate(coverage: Dict[str, Any], minimum: float) -> Tuple[str, str]:
    """("pass" | "fail" | "nothing measured", sentence). Fails when covered / executable is below the minimum."""
    executable, covered = coverage["executable"], coverage["covered"]
    if not executable:
        return "nothing measured", ("--min-new-coverage %s measured nothing: no added line in a file the coverage "
                                    "reports name is listed as executable" % _number(minimum))
    text = "%d of %d executable added lines ran (%s%%)" % (covered, executable, share_text(covered, executable))
    if covered * 100 >= Fraction(str(minimum)) * executable:       # (64.4 is no exact float: 161 of 250 would fall short of it)
        return "pass", "--min-new-coverage %s: %s" % (_number(minimum), text)
    worst = _worst(coverage["files"])
    named = ["%s (%d of %d; not run: %s)" % (f["path"], f["covered"], f["executable"], _cut_ranges(f["uncovered"]))
             for f in worst[:5]]
    more = " and %d more file(s)" % (len(worst) - 5) if len(worst) > 5 else ""
    return "fail", "--min-new-coverage %s: %s, below %s%%; lowest first: %s%s" % (
        _number(minimum), text, _number(minimum), "; ".join(named), more)


def _cut_ranges(text: str, limit: int = 10) -> str:
    parts = text.split(", ")
    return ", ".join(parts[:limit]) + (" and %d more range(s)" % (len(parts) - limit) if len(parts) > limit else "")


def _number(value: float) -> str:
    return ("%f" % value).rstrip("0").rstrip(".")


def lines(coverage: Dict[str, Any]) -> List[str]:
    """Sentences for the text reports: the totals, each report file, what could not be measured."""
    if not coverage:
        return []
    out = []
    if coverage["measured"]:
        out.append("%d of %d executable added lines ran (%s%%), in %d file(s) the coverage reports name; "
                   "%d added line(s) in those files" % (coverage["covered"], coverage["executable"],
                                                      share_text(coverage["covered"], coverage["executable"]),
                                                      len(coverage["files"]), coverage["added_lines"]))
    else:
        out.append("nothing to measure: no added line in a file the coverage reports name is listed as executable "
                   "(%d added line(s) in %d such file(s))" % (coverage["added_lines"], len(coverage["files"])))
    if coverage["no_coverage_data"]:
        names = coverage["no_coverage_data"]
        out.append("no coverage data for %d changed file(s), counted neither way: %s%s"
                   % (len(names), ", ".join(names[:10]), " and %d more" % (len(names) - 10) if len(names) > 10 else ""))
    for r in coverage["reports"]:
        bits = ["%s (%s): %d file(s) listed, %d matched to changed files" % (r["file"], r["format"],
                                                                             r["files_listed"],
                                                                             r["matched_changed_files"])]
        if r.get("not_matched"):
            bits.append("%d not matched" % len(r["not_matched"]))
        if r.get("malformed_entries"):
            bits.append("%d malformed entr%s not read" % (r["malformed_entries"],
                                                         "y" if r["malformed_entries"] == 1 else "ies"))
        if r.get("unterminated_records"):
            bits.append("%d record(s) with no end_of_record not read" % r["unterminated_records"])
        out.append("; ".join(bits))
        for item in (r.get("not_matched") or [])[:10]:
            out.append("not matched: %s (%s)" % (item["path"], item["reason"]))
    if coverage.get("gate"):
        out.append(coverage["gate"]["text"])
    return out


def file_rows(coverage: Dict[str, Any]) -> List[Tuple[str, int, int, int, str, str]]:
    """(path, added, executable, covered, share, not run) per measured file, lowest share first."""
    rows = []
    for f in sorted(coverage.get("files") or [], key=lambda f: (f["share"] is None, f["share"] or 0, f["path"])):
        rows.append((f["path"], f["added"], f["executable"], f["covered"],
                     "%s%%" % share_text(f["covered"], f["executable"]) if f["executable"] else "nothing to measure",
                     _cut_ranges(f.get("uncovered", ""))))
    return rows
