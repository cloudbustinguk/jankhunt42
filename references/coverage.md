# Coverage of added lines (`review --coverage`)

A project's tests can write a coverage report; `review` knows which lines a change adds. `--coverage FILE` puts the
two together: of the lines this change adds, how many the report lists as executable, and how many of those ran.
`--min-new-coverage N` makes that a gate.

```sh
coverage run -m pytest && coverage xml -o ../coverage.xml
jankhunt42 review . --base origin/main --coverage ../coverage.xml --min-new-coverage 80
```

jankhunt42 runs no tests. The numbers are what the report says about the build that wrote it; jankhunt42 does not
check that the report was made from the revision under review. A stale report gives stale numbers.

## What is read

Two formats, told apart by their content, never by the file name:

| Format | Recognised by | Read |
|---|---|---|
| Cobertura XML | the document starts with `<` and its root element is `coverage` | each `<class filename=...>` and the `<line number=... hits=...>` in the class's own `<lines>` (a method's `<lines>` repeat them and are not read); the `<source>` roots under `<sources>` |
| LCOV tracefile | the first non-blank line starts with `TN:`, `SF:` or `VER:` | each record from `SF:<path>` to `end_of_record`, and its `DA:<line>,<hits>[,<checksum>]` lines; other lines (`FN`, `BRDA`, `LF` and the like) are skipped |

Between them these cover the usual tools of four languages: coverage.py (`coverage xml`, `coverage lcov`), Coverlet
(Cobertura), c8 and nyc (`lcov`, `cobertura` reporters) and cargo-llvm-cov (`--lcov`, `--cobertura`).

`--coverage` can be given up to 20 times. Several reports are merged line by line: a line is executable when any
report lists it, and ran when any report gives it a hit count above nought.

## The measure

For each changed file the review read (the files `review` scans, after `--exclude` and the generated and vendored
folders it leaves out), the added lines are the ones `review` already takes as changed. Then:

| Count | Meaning |
|---|---|
| added lines | the file's added lines |
| executable | added lines the report lists |
| ran | executable added lines with a hit count above nought |
| share | ran / executable, rounded down to one decimal |

These are given per file and in total. The share is rounded down so that a share under a gate is never shown as the
gate's own value.

## What cannot be measured, and how it is said

- A changed file that no report names is listed under **no coverage data**, by name, and counted. It is neither
  covered nor uncovered, and it is not in the share. This includes changed files no coverage tool measures, such as
  documentation.
- An added line that the report does not list (a comment, a blank line, a declaration the tool does not count) is
  counted neither way.
- A file a report names with no executable added line shows "nothing to measure" in place of a share.
- When no added line anywhere is executable, the result says **nothing to measure**. It never says 100%.
- A report entry that could name more than one changed file is **not matched**, and is listed with the reason (see
  below).
- In LCOV, a record with no `end_of_record` (cut short, or followed by another `SF:`) is not read; it is counted, and
  its file shows as no coverage data unless another record names it. A line entry whose numbers are not counts
  (negative, a fraction, more than 18 digits, a line number of 0 or over 10,000,000) is not read and is counted as
  malformed.

## Matching a report's files to the changed files

Reports are often written on another machine, with absolute paths or paths relative to somewhere else. Each file a
report names is tried in this order, and the first step that gives an answer decides:

1. **As written**: the path relative to the reviewed folder (the git root), or an absolute path that lies inside it.
2. **Under a Cobertura source root**: the path joined to each `<source>`, then read as in step 1. When two roots give
   two different changed files, the entry is not matched.
3. **By its ending**: the changed files whose path and the report's path end alike, the shorter of the two wholly, in
   at least two parts. `/home/runner/work/app/src/calc.py` names `src/calc.py`. The entry is taken only when exactly
   one changed file fits: `/ci/pkg/src/util.py` fits both `src/util.py` and `pkg/src/util.py`, so it is not matched.
   A one-part path (`calc.py`) is never matched by its ending.

Within one report, an entry matched by its ending is set aside (not matched) when another entry names the same
changed file in steps 1 or 2, or when a second entry also ends like it. Entries that name no changed file are
counted, not listed: a report covers the whole project, a change only part of it.

## The gate

`--min-new-coverage N` (0 to 100, and only with `--coverage`) fails the review (exit 1) when the executable added
lines that ran are under N% of all the executable added lines. The reason names the files that pull the share down,
lowest share first (at most five, with the count of the rest), each with its added lines that did not run as ranges.
Exactly N% passes.

- With nothing to measure, the coverage gate does not fail, and the output says that it measured nothing.
- Without `--min-new-coverage`, coverage is reported and decides nothing.
- With `--fail-on` as well, either gate can fail the review. Each reason starts with the option it comes from, and
  the JSON gate lists them in `failed_by` (`fail-on`, `min-new-coverage`).

## Untrusted input

A coverage report is written by the build, and the repository can shape it. It can only inform: it never adds,
removes or changes a finding, and it never enters the Jank Score or the passport.

- XML is read with entity expansion off. A document that declares a DTD internal subset (where entities are
  declared) is refused, as is one that refers to an entity. A plain `<!DOCTYPE coverage SYSTEM "...">` line, which
  older tools write, is accepted, and the DTD is never fetched. Nothing in a report is ever fetched or run.
- A file that is not a regular file, is neither format, is not well-formed XML, is LCOV but not UTF-8, or breaks a
  bound below stops the review with exit code 2 and the reason.
- A report given to `--coverage` that lies inside the reviewed folder is left out of the review and of the measure,
  and listed among the skipped files.

| Bound | Value |
|---|---|
| `--coverage` files in one run | 20 |
| bytes in one file | 64 MiB |
| XML element nesting | 32 levels |
| one XML attribute value, one `<source>` root | 4,096 characters |
| `<source>` roots read | 100 (the rest are not read) |
| files listed in one report | 100,000 |
| line entries across every report of a run | 20,000,000 |
| one LCOV line | 8,192 characters |
| a file path inside a report | 4,096 characters (a longer one is malformed) |
| a hit count | 18 digits |
| a line number | 1 to 10,000,000 |

## In each output

| Output | Shows |
|---|---|
| Markdown | "Coverage of added lines": the totals, no coverage data, each report (format, files listed, matched, not matched, malformed, unterminated), the gate's sentence, a table per file (added, executable, ran, share, not run), and what is not covered |
| `--summary` | the same sentences |
| `--brief` | the same sentences, and each file's lines that did not run, for the reviewer |
| terminal | the same sentences, one line each |
| `--json` | a `coverage` object: `measured`, `added_lines`, `executable`, `covered`, `share` (null with nothing to measure), `files`, `no_coverage_data`, `reports` (each with its SHA-256), `not_covered`, and `gate` when `--min-new-coverage` is given; the review's `gate` gains `min_new_coverage`, `coverage_result` and `failed_by` |
| `--sarif` | the same object in the jankhunt42 run's `properties.coverage` |

The reports' SHA-256 digests are part of the review's `scan_id`. A review without `--coverage` is unchanged. A report
is named relative to the working folder when it lies inside it, otherwise by its name alone, so no review carries the
folders around it.

## Not covered

- Branch coverage is not read: a line counts as run when its hit count is above nought, whichever of its branches
  ran.
- Coverage of the whole project is not measured, and `scan` does not read coverage.
- Coverage does not enter the Jank Score or the passport.
- Function coverage (`FN`, `FNDA`, `<methods>`) is not read.
- Duplicate code is not measured.

## By language

Each example runs the tests under the language's own coverage tool, then the review. Write the report outside the
folder, or name it in `.gitignore`.

**Python (coverage.py)**

```sh
coverage run -m pytest
coverage xml -o ../coverage.xml          # or: coverage lcov -o ../coverage.info
jankhunt42 review . --base origin/main --coverage ../coverage.xml
```

**JavaScript and TypeScript (c8 with Node's test runner)**

```sh
npx c8 --reporter=lcov --reports-dir ../coverage node --test
jankhunt42 review . --base origin/main --coverage ../coverage/lcov.info
```

**C# (`dotnet test` with coverlet.collector)**

```sh
dotnet test --collect:"XPlat Code Coverage" --results-directory ../results
jankhunt42 review . --base origin/main --coverage ../results/*/coverage.cobertura.xml
```

**Rust (cargo-llvm-cov)**

```sh
cargo llvm-cov --lcov --output-path ../lcov.info
jankhunt42 review . --base origin/main --coverage ../lcov.info
```

A CI job in this repository (`.github/workflows/coverage.yml`) runs these four tools on small projects under
`tests/fixtures/coverage/`, each with a tested and an untested function and a change that adds lines to both. It
checks the counts the review gives.

[One gate on a pull request](gate.md) puts the coverage report and a linter's SARIF into one `review`, per language.
