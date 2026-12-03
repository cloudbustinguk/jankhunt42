"""Check that a jankhunt42 scan report holds an imported finding: rule id ending in the given suffix (the tool part is
the tool's own name, lower-cased), at the given path and line, with the given severity. Prints what it found."""
import json
import sys


def main(report: str, suffix: str, path: str, line: str, severity: str) -> int:
    with open(report, encoding="utf-8") as fh:
        doc = json.load(fh)
    for imp in doc.get("imports") or []:
        print("import:", json.dumps(imp))
    found = [f for f in doc.get("findings", []) if "/" in f["rule"] and f["rule"].endswith(suffix)]
    for f in found:
        print("finding:", f["rule"], f["path"], f["line"], f["severity"])
    if any(f["path"] == path and f["line"] == int(line) and f["severity"] == severity for f in found):
        return 0
    print("expected a finding ending in %s at %s:%s, %s" % (suffix, path, line, severity))
    return 1


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:6]))
