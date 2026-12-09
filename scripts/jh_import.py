"""Other tools' findings, read from SARIF 2.1.0 files (`--import FILE` on `scan` and `review`).

Each result becomes a jankhunt42 finding with the rule id `tool/ruleId`, the category `imported`, a severity from the
result (see severity()), and a path relative to the scanned folder (see resolve()). The file is written by tools run
on the repository, so the repository can shape it: it is read as untrusted text that can only add findings. Every
input is bounded (see the MAX_ constants), no URI is ever fetched, nothing is run, and nothing is copied from the
file's `snippet` or `contextRegion` (a secret scanner's SARIF holds the secret it found): a finding's evidence is
read by jankhunt42 from the scanned file itself and masked like every other finding's. The tool's message is kept,
bounded, with secrets redacted. Results that cannot become findings are counted by reason and named in the report.

Imported findings do not enter the Jank Score (jh_score leaves out any rule id holding a slash) or the passport.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import urllib.parse
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from jh_core import (Finding, Rule, SourceFile, cut, display_path, make_finding, report_file_name, safe_text,
                     source_from_text, visible_text)

SARIF_VERSION = "2.1.0"
CATEGORY = "imported"
MAX_FILES = 20                  # --import files in one run
MAX_BYTES = 32 * 1024 * 1024    # one import file
MAX_RESULTS = 50000             # results read across every import file of a run; the rest are counted
MAX_DEPTH = 64                  # nesting of the JSON document
MAX_RUNS = 100                  # runs in one file
MAX_RULES = 20000               # rule descriptors read per run
MAX_ARTIFACTS = 100000          # artifacts read per run (for results that name their file by index)
MAX_BASE_IDS = 100              # originalUriBaseIds entries per run
MAX_TOOL = 40                   # characters kept of a tool name (in the rule id)
MAX_VERSION = 60                # of a tool version
MAX_RULE = 120                  # of a rule id
MAX_TITLE = 120                 # of a rule title
MAX_MESSAGE = 300               # of a result's message
MAX_URI = 4096                  # of a location's URI

# why a result read from a file is not a finding (the report names each)
REASONS = ("outside_folder", "no_location", "suppressed_by_tool", "not_a_failure", "over_bound", "malformed",
           "duplicate")
REASON_TEXT = {"outside_folder": "outside the scanned folder", "no_location": "no location",
               "suppressed_by_tool": "set aside by the tool", "not_a_failure": "not a failing result",
               "over_bound": "over a bound", "malformed": "malformed", "duplicate": "exact duplicate"}

_TOOL_UNSAFE = re.compile(r"[^a-z0-9._-]+")
_RULE_UNSAFE = re.compile(r"[^A-Za-z0-9._:@/+-]+")
# an imported rule id as an operator types it: tool/ruleId
IMPORTED_ID = re.compile(r"[a-z0-9][a-z0-9._-]{0,39}/[A-Za-z0-9._:@/+-]{1,120}\Z")
_SCHEME = re.compile(r"[A-Za-z][A-Za-z0-9+.-]{1,30}:")
_DRIVE = re.compile(r"/?[A-Za-z]:[/\\]")


class ImportRefused(ValueError):
    """The file cannot be read as SARIF 2.1.0; the message says why."""


@dataclass
class Item:
    """One result that may become a finding, before its path is placed in the scanned folder."""
    tool: str
    version: str
    rule: str                   # tool/ruleId
    title: str
    severity: str
    message: str
    uri: str
    base: Optional[str]         # the absolute URI its uriBaseId resolves to, when the file gives one
    line: int
    column: int
    end_line: Optional[int]


@dataclass
class ImportFile:
    path: str                   # as given on the command line
    shown: str                  # as reports show it
    sha256: str
    tools: List[Tuple[str, str]] = field(default_factory=list)       # (tool, version) per run, in order
    items: List[Item] = field(default_factory=list)
    counts: Dict[str, int] = field(default_factory=lambda: dict({"read": 0, "imported": 0}, **{r: 0 for r in REASONS}))

    def summary(self) -> Dict[str, Any]:
        tools = []
        for tool, version in self.tools:
            if {"name": tool, "version": version} not in tools:
                tools.append({"name": tool, "version": version})
        return {"file": self.shown, "sha256": self.sha256, "tools": tools[:20], "results_read": self.counts["read"],
                "imported": self.counts["imported"],
                "not_imported": {r: self.counts[r] for r in REASONS if self.counts[r]}}


# Two widely used tools write a name that reads badly as the first part of a rule id: the .NET compilers call
# themselves "Microsoft (R) Visual C# Compiler", and Semgrep adds its edition. A short name stands for each.
_TOOL_ALIASES = {"microsoft-r-visual-c-compiler": "dotnet", "microsoft-r-visual-basic-compiler": "dotnet",
                 "semgrep-oss": "semgrep", "semgrep-pro": "semgrep"}


def tool_id(name: Any) -> str:
    """A tool's name as the first part of a rule id: lower case, letters, digits, '.', '_' and '-' only, with a
    short name for the tools in _TOOL_ALIASES."""
    text = _TOOL_UNSAFE.sub("-", name.strip().lower()).strip("-.")[:MAX_TOOL] if isinstance(name, str) else ""
    return _TOOL_ALIASES.get(text, text) or "unnamed-tool"


def _text(value: Any, limit: int) -> str:
    """Repository text kept for a report: secrets redacted first, one line, invisible and control characters made
    visible, bounded."""
    if not isinstance(value, str):
        return ""
    return safe_text(visible_text(" ".join(cut(value, limit * 2).split())))[:limit]


# A secret scanner's result is a credential in a file, which jankhunt42 rates critical when it finds one itself
# (JH101). Gitleaks writes no level at all, so without this its findings would arrive at what a result with no level
# gets, minor, and a gate on major would let a leaked token through. A level the tool does write is kept.
_NO_LEVEL_SEVERITY = {"gitleaks": "critical"}


def severity(level: Optional[str], security: Optional[float], unrated_tool: str = "") -> str:
    """security-severity (0 to 10) when given: 9 and over critical, 7 and over major, 4 and over minor, else info.
    Otherwise the level: error major, warning minor, note or none info. unrated_tool is the tool's id when neither
    the result nor its rule states a level: such a result is minor, or what _NO_LEVEL_SEVERITY gives that tool.
    Never blocker."""
    if security is not None:
        return "critical" if security >= 9 else "major" if security >= 7 else "minor" if security >= 4 else "info"
    if unrated_tool in _NO_LEVEL_SEVERITY:
        return _NO_LEVEL_SEVERITY[unrated_tool]
    return {"error": "major", "warning": "minor", "note": "info", "none": "info"}.get(level or "warning", "minor")


def _security_severity(props: Any) -> Optional[float]:
    if not isinstance(props, dict):
        return None
    value = props.get("security-severity")
    if isinstance(value, bool) or not isinstance(value, (str, int, float)):
        return None
    try:
        number = float(str(value)[:20])
    except ValueError:
        return None
    return number if 0 < number <= 10 else None       # 0 or out of range: no security severity


def _depth_ok(doc: Any) -> bool:
    todo = [(doc, 1)]
    while todo:
        value, depth = todo.pop()
        if depth > MAX_DEPTH:
            return False
        if isinstance(value, dict):
            todo.extend((v, depth + 1) for v in value.values())
        elif isinstance(value, list):
            todo.extend((v, depth + 1) for v in value)
    return True


def _read(path: str) -> bytes:
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0))
    except OSError as exc:
        raise ImportRefused("cannot read %s: %s" % (path, exc.strerror or exc))
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ImportRefused("%s is not a regular file" % path)
        with os.fdopen(fd, "rb", closefd=False) as fh:
            raw = fh.read(MAX_BYTES + 1)
    except OSError as exc:
        raise ImportRefused("cannot read %s: %s" % (path, exc.strerror or exc))
    finally:
        os.close(fd)
    if len(raw) > MAX_BYTES:
        raise ImportRefused("%s is over %d bytes" % (path, MAX_BYTES))
    return raw


def _base_uris(run: Dict[str, Any]) -> Dict[str, str]:
    """uriBaseId -> the absolute URI it stands for, through originalUriBaseIds (each entry may itself name another
    base), followed at most eight steps; an entry that does not end in an absolute URI is left out."""
    given = run.get("originalUriBaseIds")
    if not isinstance(given, dict):
        return {}
    entries = {}
    for name, loc in list(given.items())[:MAX_BASE_IDS]:
        if isinstance(name, str) and isinstance(loc, dict) and isinstance(loc.get("uri", ""), str):
            entries[name] = (str(loc.get("uri", ""))[:MAX_URI], loc.get("uriBaseId"))
    out: Dict[str, str] = {}
    for name in entries:
        uri, parent = entries[name]
        seen = {name}
        for _ in range(8):
            if not isinstance(parent, str):
                break
            if parent not in entries or parent in seen:
                uri = ""                         # names a base the file does not give, or loops
                break
            seen.add(parent)
            above, parent = entries[parent]
            uri = (above if above.endswith("/") or not above else above + "/") + uri
        if uri and _SCHEME.match(uri) and not _DRIVE.match(uri):
            out[name] = uri
    return out


def _rules(run: Dict[str, Any]) -> Tuple[List[Dict[str, Any]], Dict[str, Dict[str, Any]]]:
    driver = (run.get("tool") or {}).get("driver") if isinstance(run.get("tool"), dict) else None
    listed = driver.get("rules") if isinstance(driver, dict) else None
    by_index: List[Dict[str, Any]] = []
    by_id: Dict[str, Dict[str, Any]] = {}
    for rule in (listed if isinstance(listed, list) else [])[:MAX_RULES]:
        entry = rule if isinstance(rule, dict) else {}
        by_index.append(entry)
        if isinstance(entry.get("id"), str):
            by_id.setdefault(entry["id"], entry)
    return by_index, by_id


def _level(value: Any) -> Optional[str]:
    return value if value in ("none", "note", "warning", "error") else None


def _result(result: Any, tool: str, version: str, rules: Tuple[List[Dict[str, Any]], Dict[str, Dict[str, Any]]],
            artifacts: List[Any], bases: Dict[str, str], counts: Dict[str, int]) -> Optional[Item]:
    """One result as an Item, or None with the reason counted."""
    if not isinstance(result, dict):
        counts["malformed"] += 1
        return None
    kind = result.get("kind", "fail")
    if kind in ("pass", "notApplicable", "informational"):
        counts["not_a_failure"] += 1
        return None
    suppressions = result.get("suppressions")
    if suppressions is not None and not isinstance(suppressions, list):
        counts["malformed"] += 1
        return None
    # SARIF: an empty list is not suppressed; in a non-empty one, a suppression counts unless its status says it is
    # only under review or was rejected
    if any(isinstance(s, dict) and s.get("status") in (None, "accepted") for s in (suppressions or [])[:100]):
        counts["suppressed_by_tool"] += 1
        return None
    by_index, by_id = rules
    rule: Dict[str, Any] = {}
    rule_id = result.get("ruleId")
    ref = result.get("rule") if isinstance(result.get("rule"), dict) else {}
    index = result.get("ruleIndex", ref.get("index"))
    if isinstance(index, int) and not isinstance(index, bool) and 0 <= index < len(by_index):
        rule = by_index[index]
    if not isinstance(rule_id, str):
        rule_id = ref.get("id") if isinstance(ref.get("id"), str) else rule.get("id")
    if not isinstance(rule_id, str) or not rule_id.strip():
        counts["malformed"] += 1
        return None
    rule = rule or by_id.get(rule_id, {})
    clean_rule = _RULE_UNSAFE.sub("_", rule_id.strip())[:MAX_RULE].strip("/") or "unnamed"
    config = rule.get("defaultConfiguration") if isinstance(rule.get("defaultConfiguration"), dict) else {}
    stated = _level(result.get("level")) or _level(config.get("level"))
    level = stated or ("warning" if kind == "fail" else "none")
    security = _security_severity(result.get("properties"))
    if security is None:
        security = _security_severity(rule.get("properties"))
    title = ""
    for source in (rule.get("name"), (rule.get("shortDescription") or {}).get("text")
                   if isinstance(rule.get("shortDescription"), dict) else None):
        title = _text(source, MAX_TITLE)
        if title:
            break
    message = result.get("message") if isinstance(result.get("message"), dict) else {}
    text = _text(message.get("text") or message.get("markdown"), MAX_MESSAGE)
    locations = result.get("locations")
    if locations is not None and not isinstance(locations, list):
        counts["malformed"] += 1
        return None
    first = locations[0] if locations else None
    physical = first.get("physicalLocation") if isinstance(first, dict) else None
    artifact = physical.get("artifactLocation") if isinstance(physical, dict) else None
    if not isinstance(artifact, dict):
        counts["no_location"] += 1
        return None
    if "uri" not in artifact and isinstance(artifact.get("index"), int) and 0 <= artifact["index"] < len(artifacts):
        linked = artifacts[artifact["index"]]
        linked = linked.get("location") if isinstance(linked, dict) else None
        artifact = dict(linked, **{k: v for k, v in artifact.items() if k != "index"}) if isinstance(linked, dict) \
            else artifact
    uri = artifact.get("uri")
    if not isinstance(uri, str) or not uri.strip():
        counts["no_location"] += 1
        return None
    if len(uri) > MAX_URI:
        counts["over_bound"] += 1
        return None
    base_id = artifact.get("uriBaseId")
    if base_id is not None and not isinstance(base_id, str):
        counts["malformed"] += 1
        return None
    region = physical.get("region") if isinstance(physical.get("region"), dict) else {}

    def number(key: str) -> Optional[int]:
        value = region.get(key)
        return value if isinstance(value, int) and not isinstance(value, bool) and 0 < value < 10 ** 9 else None
    line = number("startLine") or 1
    end = number("endLine")
    return Item(tool=tool, version=version, rule="%s/%s" % (tool, clean_rule), title=title or clean_rule,
                severity=severity(level, security, "" if stated or kind != "fail" else tool), message=text,
                uri=uri, base=bases.get(base_id or ""),
                line=line, column=number("startColumn") or 1, end_line=end if end and end > line else None)


def load(path: str, budget: List[int]) -> ImportFile:
    """Read one SARIF 2.1.0 file. budget[0] is how many results the run may still read; it is spent here."""
    raw = _read(path)
    imp = ImportFile(path=path, shown=display_path(report_file_name(path)), sha256=hashlib.sha256(raw).hexdigest())
    try:
        doc = json.loads(raw.decode("utf-8-sig"))
    except UnicodeError:
        raise ImportRefused("%s is not UTF-8 text" % path)
    except RecursionError:
        raise ImportRefused("%s is nested deeper than %d levels" % (path, MAX_DEPTH))
    except ValueError as exc:
        raise ImportRefused("%s is not JSON: %s" % (path, str(exc)[:120]))
    if not _depth_ok(doc):
        raise ImportRefused("%s is nested deeper than %d levels" % (path, MAX_DEPTH))
    if not isinstance(doc, dict) or doc.get("version") != SARIF_VERSION or not isinstance(doc.get("runs"), list):
        raise ImportRefused("%s is not SARIF %s (a JSON object with \"version\": \"%s\" and a \"runs\" list)"
                            % (path, SARIF_VERSION, SARIF_VERSION))
    runs = doc["runs"]
    if len(runs) > MAX_RUNS:
        raise ImportRefused("%s has more than %d runs" % (path, MAX_RUNS))
    for run in runs:
        if not isinstance(run, dict):
            imp.counts["malformed"] += 1
            continue
        driver = (run.get("tool") or {}).get("driver") if isinstance(run.get("tool"), dict) else None
        driver = driver if isinstance(driver, dict) else {}
        tool = tool_id(driver.get("name"))
        version = _text(driver.get("semanticVersion") or driver.get("version"), MAX_VERSION)
        imp.tools.append((tool, version))
        results = run.get("results")
        if results is None:
            continue
        if not isinstance(results, list):
            imp.counts["malformed"] += 1
            continue
        rules = _rules(run)
        artifacts = run.get("artifacts") if isinstance(run.get("artifacts"), list) else []
        artifacts = artifacts[:MAX_ARTIFACTS]
        bases = _base_uris(run)
        for result in results:
            if budget[0] <= 0:
                imp.counts["over_bound"] += 1
                continue
            budget[0] -= 1
            imp.counts["read"] += 1
            item = _result(result, tool, version, rules, artifacts, bases, imp.counts)
            if item is not None:
                imp.items.append(item)
    return imp


def load_all(paths: Sequence[str]) -> List[ImportFile]:
    if len(paths) > MAX_FILES:
        raise ImportRefused("at most %d --import files in one run" % MAX_FILES)
    budget = [MAX_RESULTS]
    return [load(p, budget) for p in paths]


def _inside(path: str, root: str) -> Optional[str]:
    """path (absolute) relative to root, or None when it lies outside. Compared as written and with links resolved,
    so a tool that ran in /tmp and a scan of /private/tmp still agree."""
    for a, b in ((os.path.normpath(path), os.path.normpath(root)),
                 (os.path.realpath(path), os.path.realpath(root))):
        if a == b:
            return None                          # the folder itself is not a file
        if a.startswith(b.rstrip(os.sep) + os.sep):
            return os.path.relpath(a, b).replace(os.sep, "/")
    return None


def resolve(uri: str, base: Optional[str], root: str) -> Optional[str]:
    """A result's file as a path relative to the scanned folder, or None when it is outside the folder or not a
    local file. A relative URI is relative to its uriBaseId's URI when the file gives one, else to the folder;
    percent-encoding and backslashes are undone. Nothing is fetched."""
    if base and not _SCHEME.match(uri):
        uri = base.rstrip("/") + "/" + uri.lstrip("/")
    if uri.lower().startswith("file:"):
        parsed = urllib.parse.urlsplit(uri)
        if parsed.netloc not in ("", "localhost"):
            return None                          # a file on another host
        path = urllib.parse.unquote(parsed.path)
        if _DRIVE.match(path) and os.sep == "/":
            return None                          # a Windows drive, not this folder
        return _inside(path, root)
    if _SCHEME.match(uri) and not _DRIVE.match(uri):
        return None                              # http:, https: and every other scheme: not a local file
    path = urllib.parse.unquote(uri).replace("\\", "/")
    if path.startswith("/") or _DRIVE.match(path):
        return _inside(path, root)
    parts = [p for p in path.split("/") if p not in ("", ".")]
    if not parts or ".." in parts:
        return None
    return _inside(os.path.join(root, *parts), root)


def _source_for(rel: str, root: str, sources: Dict[str, SourceFile], max_bytes: int) -> Optional[SourceFile]:
    """The scanned file a result names, so its evidence is the file's own line: the source this scan loaded, or the
    file read from the folder (a regular file, inside the folder with links resolved, within the size limit)."""
    if rel in sources:
        return sources[rel]
    path = os.path.join(root, *rel.split("/"))
    try:
        if _inside(os.path.realpath(path), root) is None or not stat.S_ISREG(os.stat(path).st_mode) or \
                os.path.getsize(path) > max_bytes:
            return None
        with open(path, "rb") as fh:
            text = fh.read(max_bytes + 1).decode("utf-8", "replace")
    except OSError:
        return None
    return source_from_text(rel, path, text)


def findings(imports: Sequence[ImportFile], root: str, sources: Iterable[SourceFile],
             max_bytes: int = 1500000) -> List[Finding]:
    """Every import's items as findings in the scanned folder; the rest counted by reason on each import."""
    by_rel = {s.rel: s for s in sources}
    for s in list(by_rel.values()):
        if getattr(s, "fs_rel", ""):
            by_rel.setdefault(s.fs_rel, s)
    seen: Set[Tuple[str, str, int]] = set()
    out: List[Finding] = []
    for imp in imports:
        for item in imp.items:
            rel = resolve(item.uri, item.base, root)
            if rel is None:
                imp.counts["outside_folder"] += 1
                continue
            key = (item.rule, rel, item.line)
            if key in seen:                      # same tool, rule, path and line: imported once
                imp.counts["duplicate"] += 1
                continue
            seen.add(key)
            rule = Rule(id=item.rule, title=item.title, severity=item.severity, category=CATEGORY,
                        message=item.message or item.title,
                        fix="See %s's documentation for rule %s." % (item.tool, item.rule.split("/", 1)[1]),
                        confidence="medium", tags=(CATEGORY, item.tool))
            extra = {"import": {"tool": item.tool, "version": item.version, "file": imp.shown, "sha256": imp.sha256}}
            sf = _source_for(rel, root, by_rel, max_bytes)
            if sf is not None:
                f = make_finding(rule, sf, item.line, message=item.message or None, column=item.column,
                                 end_line=item.end_line, extra=extra)
            else:                                # the file cannot be read: the finding stands, with no evidence
                f = Finding(rule=rule.id, title=rule.title, severity=rule.severity, category=CATEGORY,
                            path=display_path(rel), line=item.line, column=item.column, end_line=item.end_line,
                            evidence="", message=rule.message, fix=rule.fix, confidence=rule.confidence,
                            tags=rule.tags, extra=extra)
            imp.counts["imported"] += 1
            out.append(f)
    return out


def imported(f: Finding) -> bool:
    """A finding from an import: only imported rule ids hold a slash (shipped and site ids cannot)."""
    return "/" in f.rule


def lines(summaries: Sequence[Dict[str, Any]], path_width: Optional[int] = None) -> List[str]:
    """One sentence per import file, for every report: tool and version, results read, imported, and the rest by
    reason. With path_width, a longer file path keeps its end, so a report that shortens its lines never loses the
    counts behind a long path."""
    out = []
    for s in summaries:
        name = str(s.get("file"))
        if path_width and len(name) > path_width:
            name = "\u2026" + name[-(path_width - 1):]
        tools = ", ".join(("%s %s" % (t["name"], t["version"])).strip() for t in s.get("tools") or []) or "no run"
        rest = s.get("not_imported") or {}
        held = "; not imported: " + ", ".join("%d %s" % (n, REASON_TEXT.get(r, r)) for r, n in rest.items()) \
            if rest else ""
        out.append(safe_text("%s (%s): %d result(s) read, %d imported%s" % (
            name, tools, s.get("results_read", 0), s.get("imported", 0), held)))
    return out


def sarif_runs(findings: Sequence[Finding], summaries: Sequence[Dict[str, Any]], levels: Dict[str, str]) -> List[Dict[str, Any]]:
    """The imported findings as SARIF runs, one per tool, each under the tool's own name and rule ids, so an uploaded
    file shows each tool as itself. jankhunt42's rating and the import's digest travel in each result's properties."""
    runs: Dict[str, Dict[str, Any]] = {}
    import urllib.parse as _parse
    for f in findings:
        if not imported(f):
            continue
        info = (f.extra or {}).get("import") or {}
        tool = f.rule.split("/", 1)[0]
        run = runs.get(tool)
        if run is None:
            run = runs[tool] = {"tool": {"driver": {"name": tool, "version": str(info.get("version") or ""),
                                                    "rules": []}},
                                "results": [], "_rules": set()}
        own = f.rule.split("/", 1)[1]
        if own not in run["_rules"]:
            run["_rules"].add(own)
            run["tool"]["driver"]["rules"].append({"id": own, "name": f.title, "shortDescription": {"text": f.title}})
        run["results"].append({
            "ruleId": own,
            "level": levels.get(f.severity, "note"),
            "message": {"text": f.message or f.title},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": _parse.quote(f.path.replace(os.sep, "/").encode("utf-8", "surrogateescape"),
                                                         safe="/")},
                "region": dict({"startLine": max(1, f.line), "startColumn": max(1, f.column)},
                               **({"endLine": f.end_line} if f.end_line else {}))}}],
            "partialFingerprints": {"jankhunt42": "%s:%s:%d" % (f.rule, f.path, f.line)},
            "properties": {"severity": f.severity, "evidence": f.evidence, "importedFrom": info.get("file", ""),
                           "importSha256": info.get("sha256", "")},
        })
    out = []
    for tool, run in runs.items():
        run.pop("_rules")
        files = [s for s in summaries if any(t.get("name") == tool for t in s.get("tools") or [])]
        run["properties"] = {"imports": files}
        out.append(run)
    return out
