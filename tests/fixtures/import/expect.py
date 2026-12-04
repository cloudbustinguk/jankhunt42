"""Check that a jankhunt42 scan report holds an imported finding: rule id ending in the given suffix (the tool part is
the tool's own name, lower-cased), at the given path and line, with the given severity. Prints what it found.

    expect.py REPORT SUFFIX PATH LINE SEVERITY [--sarif TOOL.sarif --shape SHAPE]

SUFFIX and PATH may list alternatives with "|" (an advisory known by more than one id; a duplicate reported from
either of its two files). With --sarif, the tool's own SARIF is also checked for the shape that makes it special:
  no-level       its results carry no level (the finding's severity then comes from SARIF's default, warning)
  no-region      its results name a file and no line (the finding is then at line 1)
  two-locations  its first result names two places (only the first is read)"""
import json
import sys


def shape_problem(path: str, shape: str) -> str:
    with open(path, encoding="utf-8") as fh:
        doc = json.load(fh)
    results = [r for run in doc.get("runs") or [] for r in run.get("results") or []]
    if not results:
        return "the tool's SARIF holds no result"
    first = results[0]
    places = [(loc.get("physicalLocation", {}).get("artifactLocation", {}).get("uri"),
               (loc.get("physicalLocation", {}).get("region") or {}).get("startLine"))
              for loc in (first.get("locations") or []) + (first.get("relatedLocations") or [])]
    # never the snippet: a secret scanner's snippet is the secret
    print("tool result:", json.dumps({"ruleId": first.get("ruleId"), "level": first.get("level"), "places": places}))
    if shape == "no-level":
        return "" if all("level" not in r for r in results) else "a result carries a level"
    if shape == "no-region":
        return "" if all("region" not in loc.get("physicalLocation", {}) for r in results
                         for loc in r.get("locations") or []) else "a result carries a region"
    if shape == "two-locations":
        return "" if len(first.get("locations") or []) + len(first.get("relatedLocations") or []) >= 2 \
            else "the first result names fewer than two places"
    return "unknown shape %s" % shape


def main(argv) -> int:
    sarif = shape = None
    if "--sarif" in argv:
        i = argv.index("--sarif")
        sarif = argv[i + 1]
        del argv[i:i + 2]
    if "--shape" in argv:
        i = argv.index("--shape")
        shape = argv[i + 1]
        del argv[i:i + 2]
    report, suffix, path, line, severity = argv[:5]
    with open(report, encoding="utf-8") as fh:
        doc = json.load(fh)
    for imp in doc.get("imports") or []:
        print("import:", json.dumps(imp))
    suffixes, paths = suffix.split("|"), path.split("|")
    found = [f for f in doc.get("findings", []) if "/" in f["rule"] and f["rule"].endswith(tuple(suffixes))]
    for f in found:
        print("finding:", f["rule"], f["path"], f["line"], f["severity"])
    problems = []
    if not any(f["path"] in paths and f["line"] == int(line) and f["severity"] == severity for f in found):
        problems.append("expected a finding ending in %s at %s:%s, %s" % (suffix, path, line, severity))
    if sarif and shape:
        problem = shape_problem(sarif, shape)
        if problem:
            problems.append(problem)
    for p in problems:
        print(p)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
