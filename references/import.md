# Other tools' findings (`--import`)

`scan` and `review` read findings that other tools wrote as SARIF 2.1.0, and report them with their own: one report,
one baseline and one gate on new code. jankhunt42 runs none of these tools; you run them, then pass their SARIF files.

```sh
jankhunt42 scan . --import ruff.sarif --import eslint.sarif --fail-on major
jankhunt42 review . --base origin/main --import ruff.sarif --fail-on major
```

`--import` is repeatable. Write each SARIF file outside the scanned folder if you can; a file given to `--import`
that lies inside the folder is not scanned as project code.

## What a result becomes

| Finding field | From the SARIF result |
|---|---|
| rule | `tool/ruleId`: the run's `tool.driver.name`, lower case, letters, digits, `.`, `_` and `-` only (at most 40 characters), then `/`, then the result's `ruleId` (or its rule's `id`, also by `ruleIndex`), other characters replaced by `_` (at most 120). The slash keeps these apart from `JH` ids. |
| title | the rule's `name`, else its `shortDescription.text`, else the rule id (at most 120 characters) |
| category | `imported`; tags `imported` and the tool |
| severity | see below |
| path, line, column | the first location's `physicalLocation`: see below; `region.startLine` (1 when absent), `startColumn`, `endLine` |
| evidence | **read by jankhunt42 from the scanned file**, at that line, masked like every finding's evidence |
| message | the result's `message.text` (or `markdown`), secrets redacted, on one line, at most 300 characters |
| extra | the tool, its version (`driver.semanticVersion` or `driver.version`), the import file and its SHA-256 |

### Severity

| SARIF | jankhunt42 |
|---|---|
| `security-severity` 9.0 to 10 | critical |
| `security-severity` 7.0 to 8.9 | major |
| `security-severity` 4.0 to 6.9 | minor |
| `security-severity` above 0 and under 4.0 | info |
| no `security-severity`, `level` `error` | major |
| `level` `warning` (also the SARIF default when no level is given) | minor |
| no level stated by the result or its rule, and the tool is Gitleaks | critical |
| `level` `note` or `none` | info |

`security-severity` is read from the result's `properties`, else from its rule's; 0, a value above 10 or one that is
not a number counts as none. A result's own `level` outranks its rule's `defaultConfiguration.level`. No import is
ever rated blocker. A site ruleset's `severity` and `ignore`, `--ignore-rule`, `--rule` and `--category imported`
apply to imported ids as to shipped ones, with the same trust rule ([rulesets](rulesets.md)); an imported id is
matched exactly as reported (`ruff/F401`), the tool part in lower case. Two tools get a short name in place of their
own: the .NET compilers, which call themselves "Microsoft (R) Visual C# Compiler", are `dotnet` (`dotnet/CS0168`, `dotnet/CA2100`), and Semgrep, which adds
its edition, is `semgrep`.

### Paths

| `artifactLocation.uri` | Read as |
|---|---|
| relative (`src/app.py`, `./src/app.py`, `src\app.py`) | relative to the scanned folder, percent-encoding and backslashes undone |
| relative with a `uriBaseId` given in `originalUriBaseIds` | relative to that base's URI (a base may name another, followed at most eight steps; a loop gives none) |
| relative with a `uriBaseId` the file does not give (`%SRCROOT%`) | relative to the scanned folder |
| `file:///...` or `file://localhost/...`, or an absolute path | kept if it lies inside the scanned folder (compared as written and with links resolved) |
| `index` into `run.artifacts` | that artifact's location, read the same way |

A result whose file lies outside the folder (`..`, another absolute path, another host, `http:` or any other scheme, a
Windows drive) is not a finding; nor is a result with no physical location. Both are counted and named in the report.
No URI is ever fetched.

## What is never copied

A secret scanner's SARIF holds the secret it found, in `region.snippet` or `contextRegion`. jankhunt42 reads neither:
a finding's evidence is the scanned file's own line, masked. The tool's message is kept only after its secrets are
redacted, and it is cut to 300 characters and made safe for every report format, as repository text is.

## What is counted, never dropped

Every report says, for each import file, the tools and versions, the results read, the results imported, and the
rest by reason. The JSON report carries the same in `imports`, with the file's SHA-256. A file is named relative to
the working folder when it lies inside it, otherwise by its name alone, so no report carries the folders around it
(a home folder, a CI runner's temporary folder); the SHA-256 says exactly which file was read.

| Reason | When |
|---|---|
| outside the scanned folder | the path leaves the folder or is not a local file |
| no location | no `locations[0].physicalLocation.artifactLocation` with a URI |
| set aside by the tool | `suppressions` holds a suppression whose `status` is absent or `accepted` (one `underReview` or `rejected` does not count, as the standard says) |
| not a failing result | `kind` is `pass`, `notApplicable` or `informational` |
| over a bound | past the result limit of the run, or a URI over 4,096 characters |
| malformed | a value of the wrong type where a result, its rule id, its locations or its suppressions should be |
| exact duplicate | the same tool, rule, path and line again; two tools reporting the same line are both kept |

Imported findings then pass through the run's severity floor, ignore lists, caps and display limit like any other,
and what those hold back is in the report's "set aside" list.

## Bounds

| Bound | Value |
|---|---|
| `--import` files in one run | 20 (more stops the run) |
| bytes in one file | 32 MiB (more stops the run) |
| nesting of the JSON document | 64 levels (more stops the run) |
| runs in one file | 100 (more stops the run) |
| results read, across every file of the run | 50,000 (the rest are counted as over a bound) |
| rule descriptors read per run | 20,000 |
| artifacts read per run | 100,000 |
| `originalUriBaseIds` entries per run | 100 |
| tool name, version, rule id, title, message | 40, 60, 120, 120 and 300 characters |
| URI | 4,096 characters |

A file that is not a regular file, not UTF-8, not JSON, or not a SARIF 2.1.0 log (a JSON object with
`"version": "2.1.0"` and a `runs` list) stops the run with exit code 2 and the reason, as a bad `--ruleset` does. An
import can add findings; it can never remove or lower one of jankhunt42's own.

## In each report

| Format | Shows |
|---|---|
| terminal, Markdown, HTML | one line per import file (tool, version, read, imported, not imported by reason); imported findings among the others |
| `--summary` | the same lines, under "imported" |
| `--prompt` | each imported finding, with a check to rerun that tool and the scan with `--import`; the same lines at the end |
| `--json` | the findings, and an `imports` list with the counts and each file's SHA-256 |
| `--sarif` | jankhunt42's own results in its run; each imported tool in a run of its own, under its own name and rule ids |
| `review` | imported findings classed new, contextual, persisting or resolved like the others; each receipt carries `import` (tool, version, file, SHA-256) |

A report made without `--import` is unchanged.

## Not covered

- Imported findings do not enter the Jank Score or the passport's decision.
- Coverage reports and duplication reports are not read.
- A `--import` file is read as given: jankhunt42 does not check which revision the tool ran on. A stale file reports
  stale lines.
- Only the first location of a result is read; related locations, code flows and fixes are not.
- A tool that rates every result `error` (or writes no level) gives every finding one severity; set it per rule in a
  site ruleset.

## By language

Each example runs the tool, then jankhunt42 on the same folder.

**Python (Ruff)**

```sh
ruff check --output-format sarif --output-file ../ruff.sarif . || true
jankhunt42 scan . --import ../ruff.sarif
```

**JavaScript and TypeScript (ESLint with `@microsoft/eslint-formatter-sarif`)**

```sh
npx eslint --format @microsoft/eslint-formatter-sarif --output-file ../eslint.sarif . || true
jankhunt42 scan . --import ../eslint.sarif
```

**C# (the .NET compiler and analysers)**

```sh
dotnet build -p:ErrorLog=../build.sarif%2Cversion=2.1
jankhunt42 scan . --import ../build.sarif
```

**Rust (Clippy, through clippy-sarif)**

```sh
cargo clippy --message-format=json | clippy-sarif > ../clippy.sarif
jankhunt42 scan . --import ../clippy.sarif
```

The same works for any tool that writes SARIF 2.1.0, such as Semgrep (`--sarif`), Gitleaks
(`--report-format sarif`), OSV-Scanner (`--format sarif`) and jscpd (`--reporters sarif`). A CI job in this
repository (`.github/workflows/import.yml`) runs Ruff, ESLint, the .NET compiler, Clippy, Semgrep, Gitleaks,
OSV-Scanner and jscpd on small projects under `tests/fixtures/import/` and checks that the expected finding arrives
with its path, line and level. For Gitleaks it also checks that the secret appears in no output format.

Some tools' results have a shape of their own:

- Gitleaks writes no `level`. Its findings are rated critical, as jankhunt42 rates a credential it finds itself
  (`JH101`): at the default for a result with no level, minor, a gate on major would let a leaked token through.
  A level Gitleaks or its rule does state is kept, and a site ruleset can re-rate any `gitleaks/` id.
- OSV-Scanner names the lockfile with no line, so its findings are at line 1 of the lockfile. It writes every result
  at the level warning and gives the advisory's own score as `security-severity`, which is what rates the finding
  (the advisory in the CI job scores 7.5 and arrives at major). One advisory reported under two of its ids at the same
  place is imported once.
- jscpd names both places of a duplicate; the first is read. Its rule ids already hold a slash, so a duplicate is
  `jscpd/jscpd/duplicate-code`.

[One gate on a pull request](gate.md) puts a linter's SARIF and the tests' coverage into one `review`, per language.
