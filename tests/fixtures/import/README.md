# Projects for the import job

Each folder is a few lines with one thing its language's standard tool reports. The CI job `import`
(`.github/workflows/import.yml`) runs the real tool on it, imports the tool's SARIF with `jankhunt42 scan --import`,
and checks with `expect.py` that the finding arrives with the expected path, line and level.

| Folder | Tool | Reported |
|---|---|---|
| `python/` | Ruff | `F401` (an unused import), `app.py` line 1 |
| `js/` | ESLint with `@microsoft/eslint-formatter-sarif` | `no-unused-vars`, `app.js` line 1 |
| `csharp/` | the .NET compiler | `CS0168` (a variable declared and never used), `Program.cs` line 5 |
| `rust/` | Clippy through clippy-sarif | `clippy::needless_return`, `src/main.rs` line 2 |
| `semgrep/` | Semgrep, with the taint rule in `rules.yml` | `jh-fixture-param-to-output`, `handler.py` line 4 (major) |
| `gitleaks/` | Gitleaks | `github-pat`, `settings.py` line 2 (critical: Gitleaks states no level, and a secret scanner's finding is rated as `JH101` is); the job writes `settings.py` from pieces, and checks the token appears in no output |
| `osv/` | OSV-Scanner, database downloaded then scanned offline | `CVE-2022-24713` (regex 1.5.1), `Cargo.lock` line 1 (no region), major by the advisory's score; the job copies `lock.txt` to `Cargo.lock` |
| `jscpd/` | jscpd's SARIF reporter | `jscpd/duplicate-code`, `orders.js` or `invoices.js` (copied from `src/`) line 2 (two places; the first is read) |

The tools are pinned: Ruff in `python/requirements.txt` with the SHA-256 of every file of its release (installed
with `--require-hashes`), ESLint and its formatter in `js/package-lock.json` (installed with `npm ci`, no scripts;
the lockfile's `funding` and `deprecated` notes are removed, since they hold nothing an install needs), clippy-sarif by an exact
version with `--locked`. The .NET SDK and cargo are the hosted runner's own. Semgrep (`semgrep/requirements.txt`)
and jscpd (`jscpd/package.json`) are named by exact version; Gitleaks 8.30.1 and OSV-Scanner 2.7.1 are release
downloads. Their hashes, lockfile and checksums are still to be added.

No file here holds a token or a lockfile with a known advisory: the job writes both at run time, so this
repository's own secret checks and dependency alerts do not read them.

Semgrep is pinned with everything it depends on, one wheel per line by its SHA-256, for Python 3.12 on x86-64 Linux
(`semgrep/requirements.txt`, installed with `--require-hashes --only-binary=:all:`). Gitleaks and OSV-Scanner are
release files checked against the SHA-256 their releases publish. jscpd is in `jscpd/package-lock.json` (installed
with `npm ci`, no scripts; the same notes removed as for ESLint).
