#!/usr/bin/env python3
"""Score jankhunt42 on the OWASP Benchmark for Python, the way OWASP scores every tool on it.

The benchmark is a set of small web handlers, each either a real vulnerability or a safe look-alike, with an answer
key (expectedresults-*.csv). It is GPL-3.0 and is not copied into this repository: CI checks out a pinned commit and
passes its folder here.

A case counts as reported when the scan reports, in that case's file, a finding of a rule that answers the case's kind
(the table KINDS). For each kind: found = real cases reported / real cases; false alarms = safe cases reported / safe
cases; score = found - false alarms (OWASP's measure: 0 is no better than chance, 1 is perfect). A kind no rule
answers scores 0. The headline is the mean score over every kind in the benchmark, then the mean over the kinds
jankhunt42 answers.

The benchmark is scored twice (the table WAYS). As a scan lists its findings, which is what someone who runs the scanner
gets, and with --set-aside-fixed-text, which leaves out the findings whose text the value-flow reading saw to be written
in the program itself. The second score holds the reading to the safe cases it tells apart. It is not the scanner's score.

usage: owasp_python.py BENCH [--scanner scripts/jankhunt42] [--json OUT] [--baseline FILE] [--write-baseline FILE]
With --baseline, exits 1 when any kind finds fewer real cases or raises more false alarms than the baseline records for
that way of scanning.
"""
import argparse
import csv
import json
import os
import re
import subprocess
import sys
from typing import Dict, List, Optional, Sequence, Tuple

# benchmark kind -> (CWE, jankhunt42 rules that answer it); an empty tuple: no rule answers it yet
KINDS = {
    "cmdi": (78, ("JH103",)),
    "codeinj": (94, ("JH102",)),
    "sqli": (89, ("JH104",)),
    "deserialization": (502, ("JH106",)),
    "hash": (328, ("JH107",)),
    "xxe": (611, ("JH118",)),
    "pathtraver": (22, ()),
    "xss": (79, ()),
    "ldapi": (90, ()),
    "xpathi": (643, ()),
    "redirect": (601, ()),
    "securecookie": (614, ("JH164",)),
    "trustbound": (501, ()),
    "weakrand": (330, ()),
}

# how the benchmark is scanned -> the options that differ from a plain scan
WAYS = {
    "as listed": (),
    "with --set-aside-fixed-text": ("--set-aside-fixed-text",),
}

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))


def answer_key(bench: str) -> Dict[str, Tuple[str, bool]]:
    names = sorted((n for n in os.listdir(bench) if re.fullmatch(r"expectedresults-\d+(\.\d+)*\.csv", n)),
                   key=lambda n: tuple(int(x) for x in n[16:-4].split(".")))       # the newest version last
    if not names:
        raise SystemExit("no expectedresults-*.csv in %s" % bench)
    key = {}
    with open(os.path.join(bench, names[-1]), newline="", encoding="utf-8") as fh:
        for row in csv.reader(fh):
            if not row or row[0].lstrip().startswith("#"):
                continue
            key[row[0].strip()] = (row[1].strip(), row[2].strip().lower() == "true")
    return key


def scan(scanner: str, folder: str, options: Sequence[str] = ()) -> List[dict]:
    cmd = [sys.executable, "-I", "-B", scanner, "scan", folder, "--json", "--min-severity", "info", "--no-progress",
           "--no-config", *options]
    out = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
    try:
        return json.loads(out.stdout.decode("utf-8"))["findings"]
    except (ValueError, KeyError):
        raise SystemExit("the scan gave no report (exit %d): %s" % (out.returncode, out.stderr.decode()[-400:]))


def score(key: Dict[str, Tuple[str, bool]], findings: List[dict]) -> Dict[str, dict]:
    rules_in: Dict[str, set] = {}
    for f in findings:
        m = re.search(r"(BenchmarkTest\d+)\.py$", f.get("path", ""))
        if m:
            rules_in.setdefault(m.group(1), set()).add(f["rule"])
    out = {}
    for kind in sorted(set(k for k, _ in key.values()) | set(KINDS)):
        cwe, rules = KINDS.get(kind, (None, ()))
        real = [n for n, (k, r) in key.items() if k == kind and r]
        safe = [n for n, (k, r) in key.items() if k == kind and not r]
        hit = lambda n: bool(rules_in.get(n, set()) & set(rules))  # noqa: E731
        found = sum(1 for n in real if hit(n))
        alarms = sum(1 for n in safe if hit(n))
        tpr = found / len(real) if real else 0.0
        fpr = alarms / len(safe) if safe else 0.0
        out[kind] = {"cwe": cwe, "rules": list(rules), "real": len(real), "safe": len(safe), "found": found,
                     "false_alarms": alarms, "score": round(tpr - fpr, 4) if rules else 0.0}
    return out


def table(res: Dict[str, dict]) -> str:
    lines = ["| kind | CWE | rules | real found | safe flagged | score |", "|---|---|---|---|---|---|"]
    for kind, r in sorted(res.items(), key=lambda kv: (-kv[1]["score"], kv[0])):
        lines.append("| %s | %s | %s | %d of %d | %d of %d | %+.2f |" % (
            kind, r["cwe"] or "", ", ".join(r["rules"]) or "none yet", r["found"], r["real"], r["false_alarms"],
            r["safe"], r["score"]))
    every = [r["score"] for r in res.values()]
    answered = [r["score"] for r in res.values() if r["rules"]]
    lines.append("")
    lines.append("Mean score over all %d kinds: %+.3f. Over the %d kinds a rule answers: %+.3f." % (
        len(every), sum(every) / len(every), len(answered), sum(answered) / len(answered) if answered else 0.0))
    return "\n".join(lines)


def regressions(res: Dict[str, dict], base: Dict[str, dict]) -> List[str]:
    bad = []
    for kind, b in sorted(base.items()):
        r = res.get(kind)
        if r is None:
            bad.append("%s: no longer in the benchmark run" % kind)
            continue
        if r["found"] < b["found"]:
            bad.append("%s: finds %d real cases, the baseline %d" % (kind, r["found"], b["found"]))
        if r["false_alarms"] > b["false_alarms"]:
            bad.append("%s: flags %d safe cases, the baseline %d" % (kind, r["false_alarms"], b["false_alarms"]))
    return bad


def worse(results: Dict[str, Dict[str, dict]], base: Dict[str, Dict[str, dict]]) -> List[str]:
    """What is worse than the baseline, for every way of scanning. One that either side does not have is worse."""
    bad = ["%s: only in %s" % (way, "the baseline" if way in base else "this run") for way in sorted(set(results) ^ set(base))]
    return bad + ["%s, %s" % (way, b) for way in results if way in base for b in regressions(results[way], base[way])]


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("bench", help="the benchmark's folder (holds expectedresults-*.csv and testcode/)")
    ap.add_argument("--scanner", default=os.path.join(ROOT, "scripts", "jankhunt42"))
    ap.add_argument("--json", help="write the per-kind results here")
    ap.add_argument("--baseline", help="fail when a kind is worse than this file records")
    ap.add_argument("--write-baseline", help="write the results as the new baseline")
    a = ap.parse_args(argv)
    key = answer_key(a.bench)
    results = {}
    for way, options in WAYS.items():
        results[way] = score(key, scan(a.scanner, os.path.join(a.bench, "testcode"), options))
        print("### Findings %s\n\n%s\n" % (way, table(results[way])))
    if a.json:
        with open(a.json, "w", encoding="utf-8") as fh:
            json.dump(results, fh, indent=1, sort_keys=True)
    if a.write_baseline:
        with open(a.write_baseline, "w", encoding="utf-8") as fh:
            json.dump({way: {k: {"found": v["found"], "false_alarms": v["false_alarms"]} for k, v in res.items()}
                       for way, res in results.items()}, fh, indent=1, sort_keys=True)
            fh.write("\n")
    if a.baseline:
        with open(a.baseline, encoding="utf-8") as fh:
            bad = worse(results, json.load(fh))
        if bad:
            print("Worse than the baseline:\n" + "\n".join("- " + b for b in bad))
            return 1
        print("No kind is worse than the baseline.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
