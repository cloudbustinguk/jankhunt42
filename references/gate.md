# One gate on a pull request

This page is for a team with code in C#, Python, JavaScript or TypeScript, or Rust that wants one check on each pull
request. The check reads two things the team's own tools write: the linter's findings as SARIF, and the tests'
coverage report. `jankhunt42 review` puts them next to its own findings and gives one result, with one exit code.

Every job below does the same five things:

1. Check out the pull request with its history, so `review` can compare it with the base branch.
2. Run the language's linter, writing SARIF to a file outside the checkout.
3. Run the tests under the language's coverage tool, writing the report outside the checkout.
4. Run one `jankhunt42 review --base ... --import ... --coverage ... --fail-on ... --min-new-coverage ...`.
5. Fail the job when `review` exits 1, with the reasons printed in the log.

`--import` and `--coverage` are listed under "Unreleased" in the changelog: use the first release that includes them.
Nothing below uses the jankhunt42 Action; its inputs for these options come after that release.

Each block says whether this repository's CI runs it. "Run in this repository's CI" names the job steps
(`.github/workflows/import.yml`, `.github/workflows/coverage.yml`) that run the same commands with the same options
on small invented projects; a test (`tests/test_docs.py`) checks that every tool command below uses only options
those steps use. Blocks marked "not run in this repository's CI" are not checked that way.

## Getting jankhunt42 into the job

Install a pinned, verified copy outside the checkout, so a pull request cannot change the program that judges it.
Every job below starts with this step and uses `$JANKHUNT42`.

_Not run in this repository's CI._
<!-- not run in this repository's CI -->
```yaml
      - uses: actions/setup-python@v6
        with:
          python-version: "3.12"
      - name: Install a pinned, verified jankhunt42 outside the checkout
        env:
          GH_TOKEN: ${{ github.token }}
          JH_VERSION: "<version>"            # the first release with --import and --coverage
          JH_SHA256: "<its SHA-256>"
        run: |
          cd "$RUNNER_TEMP"
          gh release download "v$JH_VERSION" -R cloudbustinguk/jankhunt42 -p "jankhunt42-$JH_VERSION.tar.gz"
          echo "$JH_SHA256  jankhunt42-$JH_VERSION.tar.gz" | sha256sum -c
          gh attestation verify "jankhunt42-$JH_VERSION.tar.gz" -R cloudbustinguk/jankhunt42
          tar -xzf "jankhunt42-$JH_VERSION.tar.gz"
          echo "JANKHUNT42=$RUNNER_TEMP/jankhunt42-$JH_VERSION/scripts/jankhunt42" >> "$GITHUB_ENV"
```

Pin every action to a commit SHA in production; the tags below keep the examples short.

## Python: Ruff and coverage.py

Run in this repository's CI: the `import.yml` step "Python with Ruff", and the `coverage.yml` steps "Python with
coverage.py" and "One gate in Python", which runs this review command on an example project. CI runs the tests with
`unittest` where this job uses `pytest`.
<!-- ci: import.yml#Python with Ruff | coverage.yml#Python with coverage.py (Cobertura and LCOV) | coverage.yml#One gate in Python, as references/gate.md shows it (Ruff and coverage.py in one review) -->
```yaml
name: gate
on: pull_request
permissions:
  contents: read
jobs:
  gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with:
          fetch-depth: 0                   # review compares with the base branch
          persist-credentials: false
      # the install step from "Getting jankhunt42 into the job" goes here
      - name: Tools
        run: python -m pip install ruff coverage pytest
      - name: Lint to SARIF
        run: ruff check --output-format sarif --output-file "$RUNNER_TEMP/ruff.sarif" . || true
      - name: Tests with coverage
        run: |
          python -m coverage run -m pytest
          python -m coverage xml -o "$RUNNER_TEMP/coverage.xml"
      - name: One gate
        run: python3 "$JANKHUNT42" review . --base "origin/$GITHUB_BASE_REF" --import "$RUNNER_TEMP/ruff.sarif" --coverage "$RUNNER_TEMP/coverage.xml" --fail-on major --min-new-coverage 80 --md
```

`|| true` keeps the job going when Ruff reports findings; the gate decides. Pin the tools' versions in a
requirements file of your own (with `--require-hashes`, as this repository's CI does).

## C#: the .NET compiler and Coverlet

Run in this repository's CI: the `import.yml` step "C# with the .NET compiler", and the `coverage.yml` step "C# with
dotnet test and coverlet.collector", which also runs this review command on an example project. The test project
needs a package reference to `coverlet.collector`.
<!-- ci: import.yml#C# with the .NET compiler | coverage.yml#C# with dotnet test and coverlet.collector (Cobertura) -->
```yaml
name: gate
on: pull_request
permissions:
  contents: read
jobs:
  gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with:
          fetch-depth: 0
          persist-credentials: false
      # the install step from "Getting jankhunt42 into the job" goes here
      - name: Build, with the compiler's and analysers' findings as SARIF
        run: dotnet build -nologo "-p:ErrorLog=$RUNNER_TEMP/build.sarif%2Cversion=2.1"
      - name: Tests with coverage
        run: dotnet test -nologo --collect:"XPlat Code Coverage" --results-directory "$RUNNER_TEMP/results"
      - name: One gate
        run: |
          report="$(find "$RUNNER_TEMP/results" -name coverage.cobertura.xml | head -n 1)"
          python3 "$JANKHUNT42" review . --base "origin/$GITHUB_BASE_REF" --import "$RUNNER_TEMP/build.sarif" --coverage "$report" --fail-on major --min-new-coverage 80 --md
```

With several test projects there is one `coverage.cobertura.xml` each: give each its own `--coverage`.

## JavaScript and TypeScript: ESLint and c8

Run in this repository's CI: the `import.yml` step "JavaScript with ESLint and its SARIF formatter", and the
`coverage.yml` step "JavaScript with Node's test runner and c8". This repository's CI does not run the review
command with both files in one job for JavaScript; the Python and C# steps run that form. The project needs
`eslint`, `@microsoft/eslint-formatter-sarif` and `c8` in its own `package.json` and lockfile.
<!-- ci: import.yml#JavaScript with ESLint and its SARIF formatter | coverage.yml#JavaScript with Node's test runner and c8 (LCOV and Cobertura) | coverage.yml#One gate in Python, as references/gate.md shows it (Ruff and coverage.py in one review) -->
```yaml
name: gate
on: pull_request
permissions:
  contents: read
jobs:
  gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with:
          fetch-depth: 0
          persist-credentials: false
      - uses: actions/setup-node@v5
      # the install step from "Getting jankhunt42 into the job" goes here
      - name: Tools
        run: npm ci --ignore-scripts
      - name: Lint to SARIF
        run: npx --no-install eslint --format @microsoft/eslint-formatter-sarif --output-file "$RUNNER_TEMP/eslint.sarif" . || true
      - name: Tests with coverage
        run: npx --no-install c8 --reporter=lcov --reports-dir "$RUNNER_TEMP/coverage" node --test
      - name: One gate
        run: python3 "$JANKHUNT42" review . --base "origin/$GITHUB_BASE_REF" --import "$RUNNER_TEMP/eslint.sarif" --coverage "$RUNNER_TEMP/coverage/lcov.info" --fail-on major --min-new-coverage 80 --md
```

## Rust: Clippy and cargo-llvm-cov

Run in this repository's CI: the `import.yml` step "Rust with Clippy and clippy-sarif", and the `coverage.yml` step
"Rust with cargo-llvm-cov". This repository's CI does not run the review command with both files in one job for
Rust; the Python and C# steps run that form.
<!-- ci: import.yml#Rust with Clippy and clippy-sarif | coverage.yml#Rust with cargo-llvm-cov (LCOV and Cobertura) | coverage.yml#One gate in Python, as references/gate.md shows it (Ruff and coverage.py in one review) -->
```yaml
name: gate
on: pull_request
permissions:
  contents: read
jobs:
  gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with:
          fetch-depth: 0
          persist-credentials: false
      # the install step from "Getting jankhunt42 into the job" goes here
      - name: Tools
        run: |
          rustup component add llvm-tools-preview
          cargo install clippy-sarif --version 0.6.6 --locked
          cargo install cargo-llvm-cov --version 0.9.2 --locked
      - name: Lint to SARIF
        run: cargo clippy --message-format=json | clippy-sarif > "$RUNNER_TEMP/clippy.sarif"
      - name: Tests with coverage
        run: cargo llvm-cov --lcov --output-path "$RUNNER_TEMP/lcov.info"
      - name: One gate
        run: python3 "$JANKHUNT42" review . --base "origin/$GITHUB_BASE_REF" --import "$RUNNER_TEMP/clippy.sarif" --coverage "$RUNNER_TEMP/lcov.info" --fail-on major --min-new-coverage 80 --md
```

## What the job prints when it fails

`review` exits 1 when a gate trips, and the job fails with it. With `--md` the log holds the whole review, so the
reasons are in it. For the example Python project in this repository (`tests/fixtures/coverage/python`: a change
adds two lines to a tested function and two to an untested one, and Ruff reports nothing), the review with
`--min-new-coverage 60` prints, among the rest:

```text
### Coverage of added lines

- 2 of 4 executable added lines ran (50.0%), in 1 file(s) the coverage reports name; 4 added line(s) in those files
- --min-new-coverage 60: 2 of 4 executable added lines ran (50.0%), below 60%; lowest first: calc.py (2 of 4; not run: 10-11)

| File | Added lines | Executable | Ran | Share | Not run |
|---|---|---|---|---|---|
| `calc.py` | 4 | 4 | 2 | 50.0% | 10-11 |

## Gate

**FAIL**
- --min-new-coverage 60: 2 of 4 executable added lines ran (50.0%), below 60%; lowest first: calc.py (2 of 4; not run: 10-11)
```

When `--fail-on` trips as well, each reason starts with the option it comes from (`--fail-on major: ...`). Add
`--summary` in place of `--md` for a few lines instead of the whole review, or `--out review.json` to keep the full
record as a build artifact.

## Tools for every language (optional)

Each block adds one more `--import` file to the review. Write the SARIF outside the checkout, and keep `|| true` or
the tool's own exit-code option so the tool does not stop the job before the gate.

**Data flow: Semgrep.** With a rule file of your own, no rule download and no login are needed. The data flow is
only as deep as the rules you give it. Run in this repository's CI: the `import.yml` step "Data flow with Semgrep".
<!-- ci: import.yml#Data flow with Semgrep and a rule of our own -->
```sh
semgrep scan --config rules.yml --metrics off --sarif --output "$RUNNER_TEMP/semgrep.sarif" .
```

**Secrets: Gitleaks.** Its SARIF holds each secret it found; jankhunt42 never copies it, and reads the evidence
from the file itself, masked. Gitleaks states no level, and its findings arrive at critical, so `--fail-on major`
fails on one. The CI step checks that the secret appears in no output format. Run in this repository's CI: the
`import.yml` step "Secrets with Gitleaks" (installed from the release archive).
<!-- ci: import.yml#Secrets with Gitleaks -->
```sh
gitleaks dir . --report-format sarif --report-path "$RUNNER_TEMP/gitleaks.sarif" --no-banner --exit-code 0
```

**Dependency advisories: OSV-Scanner.** The first command needs the network: it downloads the advisory database for
the lockfile's ecosystem. The second reads only that database. Its results name the lockfile, with no line, so the
finding is at line 1 of the lockfile. Run in this repository's CI: the `import.yml` step "Dependency advisories with
OSV-Scanner", on a `Cargo.lock`.
<!-- ci: import.yml#Dependency advisories with OSV-Scanner (database downloaded, then scanned offline) -->
```sh
osv-scanner scan --offline-vulnerabilities --download-offline-databases -L Cargo.lock --format sarif --output-file "$RUNNER_TEMP/osv-download.sarif" || true
osv-scanner scan --offline -L Cargo.lock --format sarif --output-file "$RUNNER_TEMP/osv.sarif" || true
```

**Duplicate code: jscpd.** Each duplicate names its two places; jankhunt42 reads the first. The rule id is
`jscpd/jscpd/duplicate-code` (the tool, then jscpd's own rule id). Run in this repository's CI: the `import.yml`
step "Duplicate code with jscpd".
<!-- ci: import.yml#Duplicate code with jscpd -->
```sh
npx --no-install jscpd --reporters sarif --output "$RUNNER_TEMP/jscpd" .
```

The review then takes each file:

<!-- ci: coverage.yml#One gate in Python, as references/gate.md shows it (Ruff and coverage.py in one review) -->
```sh
report="$(find "$RUNNER_TEMP/jscpd" -name '*.sarif' | head -n 1)"
python3 "$JANKHUNT42" review . --base "origin/$GITHUB_BASE_REF" --import "$RUNNER_TEMP/ruff.sarif" --import "$RUNNER_TEMP/semgrep.sarif" --import "$RUNNER_TEMP/gitleaks.sarif" --import "$RUNNER_TEMP/osv.sarif" --import "$report" --coverage "$RUNNER_TEMP/coverage.xml" --fail-on major --min-new-coverage 80 --md
```

## What this gate decides, and what it does not

- It reads other tools' results and does not judge them. A finding Ruff, ESLint, the .NET compiler, Clippy,
  Semgrep, Gitleaks, OSV-Scanner or jscpd reports is imported as that tool rated it (see
  [import](import.md) for how a rating becomes a severity). A false positive from a tool stays one; set it aside
  with `--ignore-rule` or a site ruleset.
- `--fail-on` counts imported findings like jankhunt42's own, on the lines the pull request adds.
- Imported findings do not enter the Jank Score or the passport.
- A coverage report is what the build says about itself. jankhunt42 runs no tests and does not check that the
  report came from the commit under review ([coverage](coverage.md)).
- Data-flow analysis is only as deep as the tool and the rules you bring. jankhunt42's own rules read text, not data
  flow.
- A tool that does not run, or writes no file, adds nothing: the review lists each import file and coverage report
  it read, with its counts, so a missing one shows as missing from that list.

## What a team gives up without a server

This gate keeps nothing between runs. Each pull request is judged on its own, against its base branch.

- **History.** No record of findings or coverage over time unless you keep each run's `--out` file yourself.
  `review --baseline` compares with one earlier review you supply.
- **Dashboards.** No page across repositories or teams.
- **Shared triage.** No place to mark a finding as accepted for everyone. Set-asides live in each repository's
  ruleset and `--ignore-rule` lists, and in each tool's own suppressions.
