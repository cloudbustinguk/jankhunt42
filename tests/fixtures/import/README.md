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

The tools are pinned: Ruff in `python/requirements.txt` with the SHA-256 of every file of its release (installed
with `--require-hashes`), ESLint and its formatter in `js/package-lock.json` (installed with `npm ci`, no scripts;
the lockfile's `funding` and `deprecated` notes are removed, since they hold nothing an install needs), clippy-sarif by an exact
version with `--locked`. The .NET SDK and cargo are the hosted runner's own.
