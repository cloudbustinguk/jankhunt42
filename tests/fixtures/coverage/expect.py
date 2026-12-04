"""Check a jankhunt42 review report's coverage of added lines: the executable added lines, how many ran, and the
file with the lines that did not run. With --gate, also that --min-new-coverage failed the review. Prints what it
found."""
import json
import sys


def main(argv):
    gate = "--gate" in argv
    report, executable, covered, path, uncovered = [a for a in argv if a != "--gate"][:5]
    with open(report, encoding="utf-8") as fh:
        doc = json.load(fh)
    cov = doc.get("coverage") or {}
    print("coverage:", json.dumps({k: cov.get(k) for k in ("executable", "covered", "share", "files",
                                                          "no_coverage_data", "reports", "gate")}))
    problems = []
    if (cov.get("executable"), cov.get("covered")) != (int(executable), int(covered)):
        problems.append("expected %s executable added lines, %s ran" % (executable, covered))
    if not any(f["path"] == path and f.get("uncovered") == uncovered for f in cov.get("files") or []):
        problems.append("expected %s with lines %s not run" % (path, uncovered))
    if cov.get("no_coverage_data"):
        problems.append("expected every changed file in the report")
    if gate and doc["review"]["gate"].get("failed_by") != ["min-new-coverage"]:
        problems.append("expected --min-new-coverage to fail the review")
    for p in problems:
        print(p)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
