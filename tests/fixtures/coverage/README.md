# Projects for the coverage job

Each folder is a few lines in one language: a function its test runs and a function no test runs. The CI job
`coverage` (`.github/workflows/coverage.yml`) makes a two-commit history of each with `history.sh` (the second
commit adds the lines marked `jh-added`, two to each function), runs the tests under the language's own coverage
tool, then `jankhunt42 review --base HEAD~1 --coverage ...`, and checks with `expect.py` that 4 added lines are
executable, 2 ran, and the untested function's two added lines are listed as not run.

| Folder | Tests | Coverage tool | Report | Lines not run |
|---|---|---|---|---|
| `python/` | unittest | coverage.py | Cobertura and LCOV | `calc.py` 10-11 |
| `js/` | Node's test runner | c8 | LCOV and Cobertura | `calc.js` 10-11 |
| `csharp/` | xUnit through `dotnet test` | coverlet.collector | Cobertura | `Calc/Ops.cs` 16-17 |
| `rust/` | `cargo test` | cargo-llvm-cov | LCOV and Cobertura | `src/lib.rs` 10-11 |

The tools are pinned: coverage.py in `python/requirements.txt` by the SHA-256 of its wheel and source archive
(installed with `--require-hashes`), c8 in `js/package-lock.json` (installed with `npm ci`, no scripts; the
lockfile's `funding` and `deprecated` notes are removed, since they hold nothing an install needs), the NuGet
packages by exact version in the project file, cargo-llvm-cov by an exact version with `--locked`.
