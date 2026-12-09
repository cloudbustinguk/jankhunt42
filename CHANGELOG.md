# Changelog

All notable changes to jankhunt42 are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
semantic versioning.

## [4.24.0] — 2026-12-08

Other analysers' findings come into the same report and the same gate: `--import` reads SARIF from a linter, a
data-flow or secret scanner or an advisory scanner, and `review --coverage` gates on the test coverage of the lines a
change adds. Rules that name a language read more of its usual forms in Rust, C#, JavaScript, TypeScript and Python;
eight such readings added since 4.23.3 were withdrawn before release, because too many of their sampled findings were
wrong; three rules are no longer read in some languages and `JH104` is narrowed in C, C++ and Dart, where every
finding they gave on the corpus was read and most were wrong. An empty error handler that a comment calls deliberate
is reported with that label instead of being left out. Pinning findings sit on one ladder, none above minor, and fixes
in six rules remove findings where what the rule claims is not there. The release measurement at the end of this entry
says what moved on 2,475 repositories, and what was judged.

### Changed

- **What the code's author says is labelled, never taken as proof.** An empty error handler (`JH201`) with an
  explaining comment beside it was not reported when it rated minor: the comment was taken at its word. It is now
  reported at its usual level, and its message ends "A comment here says this is deliberate; the comment was not
  checked." (the JSON finding also carries `extra.author_says: "deliberate"`). At minor its confidence is low, so it
  weighs less in the Jank Score, and the Markdown and terminal reports group such findings after the rest, one line
  per rule with the places behind it, instead of listing each; the coding-agent prompt asks for them to be checked
  after the others, one by one. JSON lists every one. Machines do not act on them by default: SARIF leaves them out
  and counts them, by rule, in the file's notes, so a code scanning page gains no alerts, and `--fail-on` does not
  count them and says how many it left out (on standard error for `scan`, in `gate.not_counted` for `review`, where
  they are also unverified). `--include-explained` (for `scan` and `review`) counts them in both, as SARIF notes at
  rank 10 (of 100) with `properties.author_says`. A finding at major that has such a comment, which was already
  reported, carries the same label. A tool directive (`// eslint-disable-line`, and now also `//!OCLINT` and `//
  NOSONAR`) is still not an explanation. The report's **Set aside in this run** section now says which switch set each
  rule aside (`--ignore-rule`, `--ignore-ci` or a ruleset's name; `set_aside.ignored_rules.by`), how many CI files
  `--ignore-ci` left unchecked by every rule except the AI agent ones
  (`set_aside.ignored_rules.ci_files_not_checked`), and which rules `jankhunt42: ignore` comments silenced
  (`set_aside.inline_ignore_rules`). This changes what reports and JSON show, not what a gate decides: measured on
  2,475 repositories in locked-down containers, `JH201` findings become 49,879 from 35,695. 14,184 newly reported, all
  minor, in 815 repositories (TypeScript 7,228 with `.tsx`, JavaScript 3,456 with `.mjs` and `.cjs`, Python 1,322, C#
  1,268, Java 304); 1,926 findings at major gain the label; none is gone. On the Jank Score, 2,431 of the 2,475
  repositories keep the same score, 44 rise by 1 to 3 points, no grade changes, and one policy moves from pass to
  warn. Of 36 of the new findings sampled from as many repositories and labelled by frontier AI models, 33 were right
  but minor (the comment's claim held when checked against the code), 3 right (it did not hold: a test that could
  never fail, a handler swallowing more failures than the one its comment names, a refresh whose failure leaves stale
  state) and none wrong.

- **Pinning findings sit on one ladder, and none is rated above minor.** A pinning finding is a reference to someone
  else's code or image that can be moved under the project: a tag, a branch, a version range, a package with no
  version. Two rungs. Info, below what a default scan shows (`--min-severity info` shows it): every container image
  whatever its tag, an official CI action on a tag, an open npm peer range and a missing lockfile. Some ways of
  running containers at scale call for `latest` on purpose. Minor, shown by a default scan: a reference through
  which a third party's code runs with the project's credentials, or on the developer's machine. Ratings that
  change: `JH417` "Third-party action ..." findings from major to minor, and "Official action ..." findings from
  minor to info (the rule's rating in `rules`, the highest it gives, is now minor). An action or reusable workflow
  from the repository's own organisation is info too, with its own message: the owner comes from
  `GITHUB_REPOSITORY_OWNER` or `GITHUB_REPOSITORY`, else from the `origin` remote in `.git/config`, read as text,
  and a site ruleset's new `own_organisations` adds organisations that count as its own. When the owner cannot be
  known, a reference that is not official stays minor and its message says it is from another repository instead of
  calling it third-party. `JH705` (an MCP server from an unpinned package), `JH421` (a GitLab remote include) and
  `JH142` (a floating NuGet package version) move from major to minor. Unchanged: `JH404`, `JH412` and `JH422`
  (container images) at info, `JH423` (no lockfile) at info, and `JH424` at minor for a dependency on `*` or
  `latest` and at info for an open peer range. This changes results: these findings count less in the Jank Score and
  its advisory policy; an official action on a tag is no longer shown by a default scan; and none of these findings
  now meets `--fail-on major`, the threshold the stop hook uses unless told otherwise, the passport's
  agent-guardrail rule `P-AGT-001`, or the passport brief's list of the most serious problems. The passport reports
  an MCP server fetched without a fixed version as advice that changes no outcome: in `P-AGT-001`'s message and
  evidence whether the rule passes or not, in the new field `governance.unpinned_mcp_servers`, in a Markdown section
  and in a line of the citizen brief. As with leads, the citizen profile does not let the repository's config or
  inline pragmas remove it. - **`JH404` says which kind of base image it reports, and reads build arguments.** Every
  `JH404` finding is still info. Its message now says whether the base image uses the latest tag, has no tag, takes
  its tag from a build argument, or has a version tag that can be moved. `ARG NAME=default` above the first `FROM`
  is read as what `${NAME}` stands for in a `FROM` line, and `${NAME:-default}` as its default; an argument with no
  default is not guessed. This changes results: a base image whose build argument defaults to a digest, to `scratch`
  or to an earlier build stage is no longer reported. - **A `Containerfile` and a file named `dockerfile` in lower
  case are read as Dockerfiles.** Podman's name for the file, `Containerfile` (also `Containerfile.prod`,
  `app.Containerfile`), and the bare lower-case name were not read as Dockerfiles, so no Dockerfile rule saw them. A
  lower-case name with something after the dot (`dockerfile.js`, `dockerfile.md`) is still a source file. This
  changes results: findings appear in files that were not read this way before.
- **`JH107`: a weak digest is major only where the code names a security use.** An MD5 or SHA-1 call (`hashlib`,
  `createHash`, `MessageDigest`, the C# classes and the Rust crates) was major unless the line said it was an
  identifier, a cache key or a checksum. A review of sampled findings found no digest reported at major that was a
  real security use, and every one judged right was one the rule had already lowered. Now a digest is major only
  when a security word appears in an identifier of its statement, of the three lines above or the line below, or in
  the name of the function it is in: password, pwd, secret, token, sign (signature, signed, signing), hmac, auth,
  credential, salt, session, nonce, otp, api key, jwt, verify, login, license key. Comments and text in strings do
  not count. Otherwise it is minor, with one message in every language: the digest is not fit for passwords or
  signatures, nothing in the code says it is used for one, and as an identifier, cache key or checksum it is fine.
  A DES, RC4 or ECB cipher is not a digest and stays major, and `usedforsecurity=False` keeps its info level. This
  changes results: digest findings with no security word move from major to minor, in Python too. Not covered: a
  word is read as written, so a digest in a function named `signature` that builds a key for spotting changed
  files, or beside a `session_id` used as a label, is reported at major; on the 1,840 repositories of the release
  measurement, nine digests that 4.23.3 reported at minor move to major this way.

### Added

- **`--import` proved against a data-flow scanner, a secret scanner, an advisory scanner and a duplicate-code
  detector, and a guide to one gate per language.** The import CI job (`.github/workflows/import.yml`) now also runs
  Semgrep with a taint rule of our own, Gitleaks, OSV-Scanner (its database downloaded, then the scan run offline)
  and jscpd on small projects under `tests/fixtures/import/`, and checks each imported finding's path, line and
  severity, and each tool's own shape: Gitleaks writes no level (its findings are rated critical, as a credential
  `JH101` finds is, so a gate on major fails on a leaked token; a level the tool does state is kept), OSV-Scanner
  names the lockfile with no line (line 1), jscpd names two places (the first is read; its rule id is
  `jscpd/jscpd/duplicate-code`). For Gitleaks the job also checks that the token, which it writes at run time,
  appears in no `scan` or `review` output format. Every step of the job runs even when an earlier one failed. The
  coverage job runs one review with the linter's SARIF and the coverage report together in Python and C#.
  [references/gate.md](references/gate.md) gives a complete GitHub Actions job for C#, Python, JavaScript/TypeScript
  and Rust (linter to SARIF, tests with coverage, then one `review --import --coverage --fail-on
  --min-new-coverage`), the optional blocks for the four tools above, what the job prints when it fails, what the
  gate decides and does not, and what a team gives up without a server. A test checks that every tool command in the
  guide uses only options the named CI steps use, that every review command parses, and that the failure it shows is
  what `review` prints.

- **`review --coverage FILE` and `--min-new-coverage N`: coverage of the lines a change adds.** `review` reads the
  coverage report a project's tests wrote, Cobertura XML or LCOV told apart by content (coverage.py, Coverlet, c8,
  nyc, cargo-llvm-cov), and counts, for each changed file it read, the added lines the report lists as executable
  and, of those, the ones with a hit count above nought: per file and in total, with the share rounded down. A
  changed file no report names is listed as "no coverage data" and counted neither way; an added line the report
  does not list is not counted; a change with no executable added line says "nothing to measure", never 100%. A
  report's paths, often written on another machine, are matched as written, then under each Cobertura source root,
  then by a path ending only when exactly one changed file fits and two or more parts agree; anything that could
  name two files is listed as not matched. `--min-new-coverage N` exits 1 below N%, naming the files that pull the
  share down, lowest first, with their added lines that did not run as ranges; with nothing to measure it does not
  fail and says it measured nothing; with `--fail-on` each reason names the option it comes from. Reports are
  untrusted input that can only inform: bounded, XML with entities refused and nothing fetched (a plain DOCTYPE line
  is accepted), and a file that is neither format stops the review with exit code 2. Every review output shows the
  counts; JSON gains a `coverage` object with each report's SHA-256, also part of the `scan_id`, and SARIF carries it
  in the run's properties. A review without `--coverage` is unchanged. Not covered: branch and function coverage,
  whole-project coverage, coverage on `scan`, and any effect on findings, the Jank Score or the passport.
  [How reports are read](references/coverage.md)

- **`--import FILE` on `scan` and `review`: other tools' findings from SARIF 2.1.0.** Each result a tool such as
  Ruff, ESLint, the .NET analysers, Clippy, Semgrep, Gitleaks or OSV-Scanner wrote becomes a finding named
  `tool/ruleId`, in the category `imported`, at its path in the scanned folder. Its severity comes from
  `security-severity` (9 and over critical, 7 major, 4 minor, below that info) or else from `level` (error major,
  warning minor, note info), the result's own level before its rule's, never blocker. Its evidence is read by
  jankhunt42 from the scanned file and masked; nothing is copied from the SARIF file's snippets, which for a secret
  scanner hold the secret. The tool's message is kept with secrets redacted, cut to 300 characters. Imported findings
  take the same floor, ignore lists, site rulesets, caps, `--fail-on` and, in `review`, the same new, contextual,
  persisting and resolved classes and receipts (with the import file's digest, the tool and its version). The file is
  read as untrusted input that can only add findings: everything in it is bounded, no URI is fetched, a file that is
  not SARIF 2.1.0 stops the run with exit code 2, and a result outside the folder, without a location, set aside by
  the tool, over a bound or malformed is counted and named in every report, which also lists each file's tool,
  version, results read and imported (`imports` in JSON, with the file's SHA-256). In SARIF output each imported tool
  is a run of its own. A report made without `--import` is unchanged. Not covered: imported findings do not enter the
  Jank Score or the passport's decision; coverage and duplication reports are not read; only a result's first
  location is read; the revision a tool ran on is not checked. [How results are read](references/import.md)

- **`JH435`: a Compose image on `latest`, or with no tag.** A service's `image:` in a Compose file
  (`compose.yaml`, `docker-compose.yml` and their variants) is reported at info when its tag is `latest` or it has
  no tag, as `JH404` does for a Dockerfile base image. A version tag or a digest is not reported. A registry with a
  port (`registry.example:5000/app`) is not taken for a tag. `${NAME:-default}` is read as its default; a variable
  with no default written in the file (`app:${TAG}`) is not guessed, and not reported. This changes results: new
  findings at info, shown with `--min-severity info`.

Measured on the same 1,840 repositories against 4.23.3, in locked-down containers, with every finding read down to
info. 3,956 findings move from major to minor: 2,784 CI actions and reusable workflows that are not GitHub's own,
1,003 MCP servers and 169 NuGet versions. 5,201 official CI actions move from minor to info. 1,399 Compose images
are reported by the new rule at info. 29 findings are new in `Containerfile` and lower-case `dockerfile` files, and
26 base-image findings are gone, each a build argument that defaults to a digest or names an earlier stage. Those
repositories are copies without a git remote, so none of their references could be recognised as the repository's
own organisation; by the corpus's own list of owners, 169 of the 2,784 are (73 reusable workflows and 96 actions).
The passport gives "pass" where it gave "review" in 75 repositories and changes no other decision: the agent rule
no longer gives review in 85 repositories and the score rule in 34. The reach map differs in no node, host, edge
or snippet.

Not covered: without the variable or a readable `origin` remote, `JH417` cannot tell whose organisation a reference
belongs to, and reports it at minor as from another repository. In a Compose file, a variable written
`${NAME-default}` or `${NAME:?message}` is not read, so such an image is not reported. In a Kubernetes manifest or a
GitLab CI file, an image is reported (at info) only on `latest` (`JH412`, `JH422`), not with no tag.

### Fixed

These come from a review of sampled findings: each entry is a shape the rule reported where what it claims is not
there.

- **`JH423` knows Bun's text lockfile, and leaves out a package that declares no dependency.** Bun 1.2 and later
  write `bun.lock`, a text file, instead of `bun.lockb`, and only `bun.lockb` was looked for, so a Bun project with
  its lockfile committed was reported as having none. A `package.json` whose `dependencies`, `devDependencies`,
  `peerDependencies` and `optionalDependencies` are all absent or empty has nothing to lock and is no longer
  reported. A `package.json` that does not parse, or whose section is not an object, is still reported. Not
  covered: a package whose only dependencies come from a workspace or a `bundledDependencies` list is read by
  those four sections alone.
- **`JH204` leaves out console output in a JavaScript or TypeScript command-line program.** A file that reads
  `process.argv`, calls `process.exit` or imports `chalk` is a command-line program, and its `console.log` is the
  output it exists to print, not a leftover. Those three signals are read in code, not in comments or strings. A
  file that starts a server or declares routes (`.listen(`, `createServer(`, `app.get(`, or an import of Express,
  Fastify, Koa, Hono, NestJS, `next/server` or Socket.IO) is a service whatever else it does, since a shutdown
  handler calls `process.exit` too, and console output in it is reported as before. A `debugger` statement in a
  command-line program is still reported, and so is `console.log` of a value in any other file. Not covered: a
  service that shows none of those signs and calls `process.exit` is taken for a command-line program, so a
  debugging `console.log` left in it is no longer reported; a command-line program with none of the three signals
  and outside a script folder, without a shebang, is still reported; a deliberate start-up or status line in a
  service is still reported.
- **`JH101` in n8n exports no longer reports fill-in text and expressions.** A value beside a secret-looking name
  was reported when it had eight characters or more, so `PASTE_TOKEN_HERE`, `Bearer <token>` and `=password={{
  $json.password }}` were reported as hardcoded secrets, and so was a URL written with `api_key=YOUR_API_KEY_HERE`.
  A value is now fill-in text, and not reported, on what it says: it holds one of the markers `HERE`, `your`,
  `undefined`, `XXXX`, `***` or `<name>`, or it is one variable reference standing alone (`$API_KEY`,
  `${N8N_TOKEN}`: a `$` inside a longer value is part of it). The same reading is applied to each credential found
  inside a longer value, so a URL, a header or a connection string whose every credential is fill-in text is not
  reported, and one that holds a real key beside a fill-in one still is. An expression is no longer taken for a
  literal, but a quoted value written inside one is still reported when it is shaped like a credential. A known
  token format always counts. A value that only lacks something (letters only, digits only, a phrase with spaces) is
  reported as before: in an export it is a literal. A value that holds a word usually marking an example (`test`,
  `demo`, `sample`, `example`, `fake`, `dummy`, `mock`, `changeme`...) is still reported, since a real credential
  can hold one too; an export in which every reported value holds such a word is reported at major instead of
  critical, with a message that says so and `example_words_only` in the finding. A value built on `passw` or
  `secret` is never lowered: a weak real password is often built on one. The map's `literal parameter` references
  follow the same reading. Separately, a `hashed_secret` line of a `.secrets.baseline` file holds a hash a secret
  scanner wrote and is no longer reported; another token on such a line still is. Not covered: a real secret that
  holds one of the fill-in markers (a password with `your` or `HERE` in it) is no longer reported in an n8n export;
  an export whose only credentials are real ones that hold an example word is reported at major, which the
  passport's rule on exposed credentials does not count; an example value with none of these words is still reported
  at critical; sticky notes are still read as parameters, because the line patterns do not read a key written inside
  a note's text, so a note's example key shaped like a real one is still reported.
- **`JH104` no longer reports SQL built only from fixed text.** Each name a SQL line puts into its text (an
  interpolation, an operand of `+`, `%` or `.format`) is now looked up in the 60 lines above, back to the start of
  its function. The line is not reported when every assignment of every such name is fixed text: a string literal
  or literals joined, a choice between literals (`"DESC" if desc else "ASC"`, `desc ? "DESC" : "ASC"`), the loop
  variable of a literal list, a join of parameter placeholders (`", ".join(["?"] * n)`,
  `ids.map(() => "?").join(",")`), or an identifier escape (`sql.Identifier`, `quote_ident`, `QuoteIdent`,
  `escape.tableName`, `escapeId`, or `'"' + x.replace('"', '""') + '"'`). A function parameter, a name with no
  assignment in sight, a name bound any other way (unpacked, by `as`, in another loop) and any other assignment
  are reported as before, as is a query whose template or chain runs over several lines. Not covered: a name
  assigned more than 60 lines above, or before a nested function or a block the reader takes for a function's
  start, is reported though it may be fixed; a fixed name later changed through something the reader does not see
  as an assignment (a method that mutates it, an alias) is taken as fixed.
- **`JH502` sees assertions made through a helper in another file.** A test that called a helper which asserts was
  reported unless the helper was in the test's own file. Each scan now collects, once, the functions that assert and
  are defined in test files, in test-support folders (`test`, `tests`, `testing`, `helpers`, `harness`,
  `conftest.py`, `cypress`, page objects) or in a file named for testing wherever it lies (`testing_utils.py`,
  `export_testing.py`, `TestHelpers.ts`), in Python, JavaScript, TypeScript and Rust; a test that calls one of them
  by name asserts. A function asserts when its body holds `assert`, `expect(`, `should` or an assert macro (not
  `unwrap`); when it raises or throws something named for an assertion (`AssertionError`, `ExpectationFailed`,
  `self.failureException`, a `Mismatch`); or when it raises or throws anything and is itself named for checking
  (`check_ok`, `verifyTotals`). A helper that raises anything else, such as a loader that raises on a missing file,
  does not count. Names too common to stand for one helper (`run`, `get`, `click`...) do not count, and a function
  of that name in the test's own file that does not assert takes its place. Also: `pytest` imported under an
  underscore name (`_pytest.raises`) is read as pytest; a `def` nested inside a test is part of it, not a test of
  its own; and `test.skip(condition, reason)`, which skips the test it is written in, is not read as a test block of
  its own (it is still a skipped test, `JH501`). Collection reads at most 5,000 files of up to 5,000 lines and 512
  KB each, and 2,000,000 lines in all. Not covered: a helper is matched by name alone, across files, so a test whose
  only call is to a function that shares its name with an asserting helper elsewhere, one this test does not import,
  is no longer reported; a helper in an application folder named `helpers` counts as a test helper; a helper that
  asserts only through another helper elsewhere, one in a file not named for testing, one that throws a plain
  `Error` under a name that says nothing of checking, or one in another language, is not seen, and its tests are
  still reported.
- **`JH103` in Ruby leaves out `IO.popen` given an argument array.** `IO.popen(["wc", "-l", path])` runs the program
  itself and hands it each element as one argument; no shell reads them. That form, an array after an environment
  (`IO.popen(env, [ruby, script, *args])`), a `%w[...]` word list, and a local name whose every assignment in its
  method is an array literal, looked up from the method's `def`, at most 60 lines above the call, to 60 lines below
  it, are no longer reported. A command string is reported as before (at minor when it is one fixed literal), and so
  is a name that is a parameter, has no assignment in sight, is ever assigned anything else, or is bound by a block or
  a multiple assignment. On the 2,475 repositories of the release measurement, every Ruby `JH103` finding was read
  against the code and labelled by frontier AI models: 47 of the 48 were this form, all wrong, and are no longer
  reported; the one still reported, a deliberately vulnerable sample, was labelled right but minor. Not covered: an
  array built another way (`base + extra`, a method's return value), held in a constant or an instance variable, or
  assigned more than 60 lines above the call, is still reported.

Measured on the same 1,840 repositories against the code before the first five fixes, in locked-down containers, with
every finding read down to info. 270,604 findings become 253,987, 16,617 fewer, and none is new. `JH101` gives 8,338
fewer and reports 48 n8n exports at major where it gave critical, each one an export whose every reported value holds
an example word; `JH502` gives 5,593 fewer, `JH204` 1,655, `JH104` 641 and `JH423` 390; no other rule changes. Of the
13,046 `JH101` sites and lines that went (a file's sites are counted up to 50), 8,297 hold a fill-in marker, 2,419 are
expressions, 2,039 are `hashed_secret` lines and 291 are one variable reference; none went for lacking a digit or a
letter, or for a word such as `test` or `passw`. Checked against sampled findings of these five rules that frontier AI
models had labelled: more than half of those labelled wrong are no longer reported, and none labelled right is, apart
from one `JH104` finding whose interpolated value is a string literal assigned above it. The passport gives "pass"
where it gave "review" in 5 repositories and changes no other decision: the rule on exposed credentials no longer
gives review in 10 repositories and the score rule in 10. In none of the 14 repositories with an export now reported
at major was that export the only thing that rule counted. The reach map differs in no node, host, edge or snippet.

### Languages

A test of each rule against an obvious example in each language it names found rules that name a language and never
fire for it. Each entry says what a rule now reports in that language, with the harmless shape beside it that is not
reported, or reported lower. A pattern written for one language's syntax now runs only on that language's files.

- **Rust.** `JH105` reports
  `danger_accept_invalid_certs(true)` and `danger_accept_invalid_hostnames(true)` (`reqwest`, `native-tls`) and
  `SslVerifyMode::NONE` (`openssl`); a `rustls` certificate verifier of the program's own is minor, because it may
  pin a certificate. `JH107` reports the `md5`, `md-5`, `sha1` and `sha-1` crates, `openssl`'s MD5 and SHA-1 and
  DES, RC4 and ECB ciphers, and `ring`'s legacy SHA-1; a digest is major only where the code names a security use
  (see `JH107` under Changed), and the ciphers are major. `JH109` reports `CorsLayer::permissive()` and
  `allow_origin(Any)` (`tower-http`) and `allow_any_origin()` and `send_wildcard()` (`actix-cors`), minor without
  credentials and major with them (`very_permissive()` and actix's `Cors::permissive()` allow credentials). `JH110`
  reports `Permissions::from_mode` and `set_mode` with the write bit for others; a mode given to `OpenOptions` is
  not reported (the umask applies). `JH115` reports `insecure_disable_signature_validation()` and
  `dangerous_insecure_decode` (`jsonwebtoken`). Not covered: a `rustls` verifier's own code.
- **C#.** `JH103` reports `Process.Start` and `ProcessStartInfo` (positional or `FileName`/`Arguments`) that start
  `cmd`, `sh`, `bash` or `powershell` with `/c`, `-c` or `-Command` and a command holding a value; a program started
  with its own arguments (`Process.Start("git", "status")`) is not reported, and a fixed literal command is minor.
  `JH107` reports `MD5` and `SHA1` (`Create`, `HashData`, the `CryptoServiceProvider` and `Managed` classes),
  `HashAlgorithmName.MD5` and `SHA1` (a hash named for a signature or key derivation), `DES` and `CipherMode.ECB`; a
  digest is major only where the code names a security use (see `JH107` under Changed). `JH109` reports
  `AllowAnyOrigin()` and `SetIsOriginAllowed(_ => true)`, minor without `AllowCredentials()`; `WithOrigins(...)` is
  not reported. `JH110` reports `SetUnixFileMode` or `UnixCreateMode` with `UnixFileMode.OtherWrite`. `JH115`
  reports `RequireSignedTokens = false` and a `SignatureValidator` that returns a new token without checking it;
  `ValidateIssuerSigningKey = false` alone is not reported, since the signature is still checked. `JH104`
  (concatenation) and `JH139`
  (interpolation) no longer report SQL whose values are literals or locals assigned only fixed text above in the
  method. Not covered: a process started from a `ProcessStartInfo` built over several statements, a `const` declared
  at class level (its use in SQL is still reported) and `TripleDES`.
- **JavaScript and TypeScript.** `JH107` read lines with string contents blanked, so `createHash("md5")`, whose
  algorithm is a string, could never match; it now reads strings and reports only where the call itself is code, not
  text inside a string. It also reports `createCipheriv` with a DES, RC4 or ECB cipher. A digest is major only where
  the code names a security use (see `JH107` under Changed), and SHA-256 or GCM is not reported. `JH115` reports
  `algorithms: ["none"]`, and `jwt.decode` (and `decodeJwt`) at minor, since it reads a token without checking it;
  `jwt.verify` with a named algorithm is not reported. `JH103` reports `exec` imported from `child_process` by
  destructuring, by named import (also renamed or promisified) or through a namespace, given a command built from a
  value; a fixed command is minor, and an `exec` that is not child_process's (a regular expression's, a database's) is
  not reported. `JH108` no longer names JavaScript or TypeScript: they have no single debug-mode switch, and its
  patterns are Python's. Not covered: `exec` passed around under another name, and a `spawn` with `shell: true` and
  a command built from a value.
- **Python.** `JH130` read lines with string contents blanked, so its `'*'` could never match and
  `ALLOWED_HOSTS = ["*"]` was never reported; it now reads strings, in a list or a tuple, and only where
  `ALLOWED_HOSTS` itself is code. `JH118` reports an XML parser called through the name it is imported under
  (`import xml.etree.ElementTree as ET`, `from lxml import etree`, `from xml.dom import minidom`,
  `from xml.etree.ElementTree import fromstring`); `defusedxml` under the same names is not reported. `JH109`
  reports Flask-CORS open to every origin (`CORS(app, origins="*")`, a resources map with `"origins": "*"`, and
  `CORS(app)` alone, whose default is every origin), major with `supports_credentials=True`; `CORS(app)` from
  another library, and a list of origins, are not reported. `JH122` reports the argument-list form,
  `subprocess.run(["docker", "run", "--privileged", image])`. Not covered: `ALLOWED_HOSTS` read from the
  environment with `*` as its default, Flask-CORS's `@cross_origin()` decorator, and an XML parser reached through
  an attribute chain or a variable.
- **Tests in C# and Rust.** `JH501` reports xUnit's `[Fact(Skip = ...)]` and `[Theory(Skip = ...)]`, and NUnit's
  and MSTest's `[Ignore]`. `JH504` reports `Assert.True(true)`, `Assert.IsTrue(true)`,
  `Assert.False(false)` and `Assert.That(true)` in C#, and `assert!(true)`, `assert!(!false)` and `assert_eq!(true,
  true)` in Rust; an assertion on a value is not reported. Rust unit tests in a `src/` file, which is not a test
  path, are not read by `JH502`.
- **`JH502` does not read C# tests.** Reading C# tests for a missing assertion was added after 4.23.3 and is
  withdrawn before release: of sampled findings it reported, labelled by frontier AI models, most were wrong, and
  after two rounds of changes about three in four of what it still reported were wrong. C# tests check in ways one
  test method's text does not show: in the test class's clean-up code, in a base class reached by reflection,
  through a test framework that verifies by itself, or through helpers that throw ordinary exceptions. No C# test is
  reported by `JH502`, and C# methods are not collected as assertion helpers. 4.23.3 had no reading of C# tests, but
  read a C# file as it reads JavaScript: on the 2,475 repositories of the release measurement it reported 19 lines,
  17 of them a call to a helper named `test` and two a script in another language held in a string. C# declares no
  test that way, so those are no longer reported either. Not covered: a C# test without assertions is not reported
  at all.
- **Seven more language readings withdrawn before release.** Each was added after 4.23.3, and of sampled findings
  it reported, labelled by frontier AI models, too many were wrong: most, for the first four; about half for the
  fifth; more than one in five for the last two, where the rule's earlier findings were nearly all right. None is
  reported now:
  - `JH104` on Rust SQL built with `format!`: nearly all sampled findings put into the SQL text a value that cannot
    come from outside: a number, a constant, or a table name from a fixed list, often in tests.
  - `JH116` on Rust's own forms of listening on every interface (a `("0.0.0.0", port)` tuple, `SocketAddr` from
    `[0, 0, 0, 0]`, `Ipv4Addr::UNSPECIFIED`): nearly all bound an outgoing socket to any local address, or wrote
    the unspecified address into a protocol message (a proxy's reply), and neither listens. An address written as a
    string (`bind("0.0.0.0:3000")`) is reported as in every language, as in 4.23.3.
  - `JH501` on Rust's `#[ignore]`: about half were tests the project runs on purpose in CI or a script with
    `--ignored`, typically against a real database (most of those in one project).
  - `JH118` on C#'s `DtdProcessing.Parse`, `XmlUrlResolver` and `ProhibitDtd = false`: most were a schema set's
    resolver, a resolver limited to the program's own resources, or a test of the hardening itself.
  - `JH103` on Rust's `Command` (`std::process` and `tokio::process`) starting a shell: a `cmd /c start` given a
    variable URL was called a fixed literal, a program started with no shell at all was reported, and a payload
    passed on standard input was taken for the command.
  - `JH201` on a JavaScript or TypeScript promise whose error is dropped (`.catch(() => {})`, `.catch(() => null)`):
    the promise was also awaited or handled elsewhere, the failure was already logged inside the call, or the
    fallback value was checked on the next lines. An empty `catch` block is reported as in 4.23.3.
  - `JH201` on a Rust error arm that does nothing (`Err(_) => {}`, `if let Err(_) = x {}`): a fallback followed it,
    or it was a test where the error is the expected outcome. An empty `catch` in a Rust file (in JavaScript that a
    raw string holds) is reported as in 4.23.3.
  Not covered: these shapes, which may return once they can be told apart from the harmless ones.
- **Three rules are no longer read in some languages, where what they reported there was wrong.** Each was in
  4.23.3. On the 2,475 repositories of the release measurement, every finding each gave there was read against the
  code and labelled by frontier AI models: 113 findings in 30 repositories, of which none was right, 3 were right but
  minor and 110 were wrong:
  - `JH501` in documentation files (Markdown and text): 61 of 64 wrong, a skip call in prose, a checklist, a test
    report or an example that nothing runs; 3 right but minor, test files kept as text for a tool to read.
  - `JH306` in TOML and YAML files: 24 of 24 wrong, a comment naming another language's suppression (`# noqa`,
    `nolint`, `# type: ignore`), which suppresses nothing in such a file; some were settings that turn on checks
    against suppressions.
  - `JH502` in Ruby: 12 of 12 wrong. A test written with parentheses, `it("...") { is_expected.to eq(0) }`, is not
    read, so its expectation was missed.
  - `JH502` in Go: 13 of 13 wrong. A call named `test(...)`, a helper's callback, a closure or jq's `test` in a
    string, was taken for a test.
  Not covered: a skipped test written in a documentation file, a suppression comment in a TOML or YAML file, and a
  Ruby or Go test without assertions are not reported, the 3 findings labelled right but minor among them. Each may
  return once these shapes can be told apart.
- **`JH104` in C, C++ and Dart reports a value only where it stands as a value in the SQL:** inside the SQL text's
  quotes (`"... WHERE name = '" + name + "'"`), right after a comparison, `LIKE`, `LIMIT` or `OFFSET`, or in an
  `IN (...)` or `VALUES (...)` list that is not a subquery. A number written by `std::to_string` or Qt's
  `QString::number` is not such a value. A C or C++ file that defines test cases with a test framework's macros
  (`TEST_CASE`, `TEST_F` and the like) is test code wherever it sits, so the rule reports there at minor, as in a
  test folder. On the 2,475 repositories, 4.23.3 gave 65 `JH104` findings in C++ and Dart, in 9 repositories, and
  every one was read against the code and labelled by frontier AI models: none right, 22 right but minor, 43 wrong.
  Counted per repository: 4.24.0 still reports 21 of them, all in one repository, all right but minor and now at
  minor, a test file that puts its own fixture data into SQL text. The other 8 repositories no longer report any,
  and every finding they lose was labelled wrong: a table name fixed in the code or generated from the schema, a
  number, or a clause built from fixed fragments with `?` placeholders. C is read the same way (it had no such
  findings): a `.h` header, which is read as C, often holds C++. Not covered: in these three languages a value put
  into SQL as a table or column name (also after `ORDER BY`) or as a whole clause is not reported, even when it comes
  from outside; one finding labelled right but minor goes with it, a developer tool that puts table names read from
  the database's own schema into brackets. What the rule still reports here rests on one repository, since few on
  the corpus build SQL this way in these languages.
- **C# strings that run over lines.** A verbatim string (`@"..."`, where a quote is written `""` and a backslash
  is a character) and a raw string (`"""..."""`) were read as code from their second line on: a brace in JSON text
  ended a method early, `//` in a URL began a comment, and a pattern could match inside the text. Both are now read
  as one string to their closing quote. This changes what every rule sees in a C# file with such strings.
- **Java.** The change in how `JH107` reads a line also lets it read `MessageDigest.getInstance("MD5")` and
  `"SHA-1"`, whose names are strings, for the first time (also in Kotlin); the same digest reading applies.

What the language readings add, as counted in the release measurement below (2,475 repositories against 4.23.3,
every finding read down to info). JavaScript and TypeScript: 566 `JH107` (440 at minor), 414 `JH103` (280 at major)
and 74 `JH115` (minor). Rust: 72 `JH107` (65 at minor), 27 `JH105`, 15 `JH110`, 9 `JH109` and 9 `JH504`. Python: 744
`JH118` through an import alias (minor). C#: 572 `JH501` (info), 379 `JH107` (283 at minor), 157 `JH504` (minor), 89
`JH103` (50 at major), 54 `JH109`, 20 `JH139` and 3 `JH140`. Java and Kotlin: 23 `JH107`. In C#, reading multi-line
strings as strings takes findings away. `JH139` reports 175 fewer: 163 of them have no interpolated value on their
line (the SQL argument had been read past the end of its string, taking `SELECT` or `$"` from later statements), 2
define tables, which the rule does not cover, and 10 put in a value that is fixed text (a choice between literals, or
a constant). `JH140` reports 8 fewer (a setting tied to a serializer call it was not part of); `JH201` 27 fewer and
`JH306` 7 fewer, each an empty `catch` or a tool directive written inside a string; `JH135` one fewer and one more.
The seven `JH306` lines had been labelled right but minor by frontier AI models: each is a JavaScript directive inside
a C# string that holds JavaScript, one of them a whole file of it, not a comment in the C# code. Not covered by
`JH139`: SQL that defines tables (`CREATE`, `DROP`, `ALTER`) with an interpolated name.

**Release measurement.** Figures given with each change above were measured against the code just before it; where a
later change or a withdrawal moved them, the figures here are the release's. Measured on the same 1,840 repositories
against 4.23.3, in locked-down containers, with every finding read down to info: 4.23.3 reports 269,202 findings and
4.24.0 reports 267,953. 242,790 are the same, 9,526 change level (9,517 down, 9 up), 15,637 are new, in 910
repositories, and 16,886 are gone, in 404; 467 repositories have exactly the same findings. Down: the pinning findings
described above (7,985 `JH417`, 1,003 `JH705`, 169 `JH142`), 312 `JH107` digests with no security word, and the 48
`JH101` n8n exports that move from critical to major. Up: nine `JH107` digests (see its entry). New: 12,237 `JH201`
empty handlers, all at minor; all but one carry an explaining comment and are labelled as the author's word (the other
has a `//!OCLINT` directive, no longer taken as an explanation); 1,399 `JH435` Compose images (info); 683 `JH118` in
Python; 679 `JH107` (142 at major); 410 `JH103` (276 at major); and 229 in ten other rules. Gone: 8,338 `JH101` (6,299
fill-in values in n8n exports, 2,039 `hashed_secret` lines), 5,622 `JH502`, 1,655 `JH204`, 707 `JH104`, 390 `JH423`,
64 `JH501`, 47 `JH103`, 26 `JH404`, 24 `JH306` and 13 in three other rules.

On 635 more repositories, mainly .NET, measured the same way: 20,123 findings become 22,966. 16,191 are the same,
3,601 change level, all down (3,019 `JH417`, 542 `JH142`, 21 `JH104` in a C++ test file, 18 `JH705`, one `JH107`),
3,174 are new, in 334 repositories, and 331 are gone, in 84. New: 1,815 `JH201` (all but one labelled as the author's
word), 571 `JH501` on C# tests marked to skip (info), 362 `JH107` (90 at major), 100 `JH504`, 93 `JH103` (54 at
major), 77 `JH435`, 61 `JH118`, 49 `JH109`, 20 `JH139` and 26 in five other rules. Gone: 166 `JH139`, 54 `JH423`, 29
`JH104`, 24 `JH201`, 24 `JH204`, 18 `JH502`, 8 `JH140`, 7 `JH306` and one `JH135`.

Jank Score, on the 1,840: the grade is the same in 1,519 repositories, better in 276 and worse in 45. The policy goes
from warn to pass in 168, from fail to warn in 44 and from fail to pass in 2; it goes from pass to warn in 12 and from
warn to fail in 2. In 13 of those 14, every new finding is at info and among them are Compose images (`JH435`): a
finding at info counts in the score, and in a repository with little code one or two are enough to cross a policy line
(11 of the 13 have fewer than 1,000 lines). On the 635: the grade is the same in 497, better in 128 and worse in 10;
the policy goes from warn to pass in 93 and from fail to warn in 4, and from pass to warn in 8, each of which gains
new `JH107`, `JH103` or `JH201` findings.

The reach map, on the 1,840, differs in 5 repositories, each through SQL held in C# multi-line strings, now read: 6
more edges from the application to a database (reads, writes and deletes), one more database node, whose target is
not resolved, and 35 more snippets. No host is gone or new, and no snippet found by both versions changed. The
passport gives "pass" where it gave "review" in 80 of the 1,840 and changes no other decision, and no repository
gains a reason for review: the agent rule no longer gives review in 85 repositories, the score rule in 44 and the
rule on exposed credentials in 10.

Judged: each finding 4.24.0 reports for the first time, or at another level, sits in a cell (the language of the file
and the rule) with a sample labelled by frontier AI models: 31,938 such findings on the 2,475 repositories, in 42
cells, with at least 10 labelled per cell (all of them where a cell has fewer); 662 in all, of which 354 were right,
223 right but minor and 85 wrong. No cell's sample is worse than that rule's earlier labelled findings, except two
whose findings only moved down a level and were reported by 4.23.3 at a higher one: 182 `JH417` lines in documentation
files, example workflow text (10 of 12 wrong), and the 48 n8n exports above (16 of 20 wrong). Every finding 4.23.3
reported, now gone, that had been labelled right or right but minor was read again: one `JH104` whose interpolated
value is a string literal assigned above it, and the seven `JH306` lines inside C# strings; 4 more labelled right but
minor go with the withdrawn rules and with what `JH104` no longer reads in C++ (above). Every other cell the release
reports has a labelled sample too. In 42 cells that had none, all unchanged since 4.23.3 but one that lost one
finding, 173 findings were labelled: 60 right, 34 right but minor, 78 wrong and one that could not be told. In nine of
them every sampled finding was wrong, so every finding of those nine was then read, 241 in all: four are withdrawn
from their language and three are narrowed (`JH103` in Ruby, `JH104` in C++ and in Dart), all above, and two are kept.
`JH101` in PHP: 11 findings in 5 repositories, 3 right (already reported at minor), 1 right but minor and 7 wrong, 5
of them one honeypot's bait files and 2 a label printed before a value; counted per repository, 2 have only right
findings, one has both and 2 only wrong ones. `JH105` in Kotlin: 4, all in one repository and all right but minor,
test data that switches verification off, reported at major. Not covered: a sample of 10 or so says whether a cell is
mostly right or mostly wrong, not its exact share.

## [4.23.3] — 2026-12-01

A security release. A scanned folder's own git settings could still run a program, in two ways, through `review`,
`map --base`, `passport --base` and the stop hook; a repository cloned with git does not carry those settings, a
folder unpacked from an archive, copied or shared can. Reports could also still show a credential from the scanned
project in the places listed below, among them the text of a private key written on one line. Evidence can still
show a secret that nothing marks, and each entry says what it does not cover.

### Security

- **A scanned folder's git settings could still run a program, in two ways.** `review`, `map --base`,
  `passport --base` and the stop hook run git on the folder with the settings that name programs switched off.
  Two were not. A filter whose name is not valid UTF-8: the names of the filters a folder configures were listed
  by a pattern match that skips a name which is not valid text, so that filter stayed on, and `review` and
  `hook stop` ran its program on the files the folder's `.gitattributes` gives it. And an object the repository
  lacks: a folder marked as a partial clone makes git fetch a missing object from the remote the folder names,
  and that remote's transport is a program (`ext::command`, `core.sshCommand`, `remote.<name>.uploadpack`).
  `protocol.allow=never` on the command line did not stop it, because the folder's own `protocol.<name>.allow`
  outranks it; every form of `review`, `map --base`, `passport --base` and `hook stop` ran the program. As with
  the hook command fixed in 4.23.2, a repository cloned with git does not carry its `.git/config`; a folder
  unpacked from an archive, copied from elsewhere or shared with others can. This is in every earlier version,
  4.23.2 included. Filter names are now read from the whole configuration byte for byte, git is not run on a
  repository whose settings cannot be read, and git is told to fetch no missing object and to refuse every
  transport, whatever the folder's settings say.
- **`map --base` and `passport --base` crashed on a repository that lacks an object.** A tree that names an object
  the repository does not hold ended both commands with a Python traceback. They now stop with an error.

- **A name longer than 64 characters did not mark its value.** Every reader of a name stopped at 64 characters, and
  a name it could not read whole was not read at all, so the value beside it stayed in evidence and in map and
  passport snippets. Real names pass that length: `spring.security.oauth2.client.registration.keycloak.client-secret`
  is 65 characters, and so is its environment form; the same property for a client called `google` is 63, so one
  line of a file was masked and the next was not. A quoted value after `=` or `:` was masked at any length. An
  unquoted value (a properties, YAML, `.env`, Compose, Dockerfile or shell line, a flag, a URL's query), a second
  argument (`setProperty("...", "...")`), a call, a default after a variable, an XML element and a Kubernetes
  `value:` line under such a name were not. This is in every earlier version, 4.23.2 included, whose notes did not
  list it. A scan reports no finding of its own on most of these lines, so the value reached a report when
  another finding was on the same line, or in a snippet. A name is now read up to 256 characters. These masks hide
  text and decide no finding.

- **What a secret-looking name holds was shown when it was not one plain value.** A name whose value opened with
  `$`, `{`, `[` or `(` was passed over. Evidence and snippets therefore showed the default of a Spring reference
  (`password: ${DB_PASSWORD:...}`; the Compose and shell forms `${NAME:-...}` and `${NAME:=...}` were read only
  under a name inside the braces that itself looked like a secret), the default of a template
  (`password: {{ .Values.password | default "..." }}`), and the items of a list, tuple or set and the values of a
  mapping written on the line (`api_key = ["...", "..."]`, `token: [..., ...]` in a data file,
  `secret = {"db": "..."}`). The defaults are now masked. An item or a value in brackets is masked when it reads as
  a secret (twelve or more characters with a letter and a digit), also under a name for several secrets (`tokens`,
  `API_KEYS`, `passwords`): on the 1,840 repositories, what stands in brackets under such a name was a user name, a
  message or a query far more often than a secret. This is in every earlier version. These masks hide text and
  decide no finding.

- **The body of a private key written on its header's line was printed in evidence.** JH101 reports a private key
  header when key material follows it on the same line, after a literal `\n`
  (`importPKCS8("-----BEGIN PRIVATE KEY-----\nMC4C...\n-----END PRIVATE KEY-----")`, a template literal, a shell
  `echo '...' > ~/.ssh/id`), or when the body stands in a string literal of its own on the header's line
  (`"-----BEGIN PRIVATE KEY-----\n" + "MC4C..." + ...`, `["-----BEGIN RSA PRIVATE KEY-----", "MC4C...",
  ...].join("\n")`). The finding's evidence held that body whole in the terminal, Markdown, HTML, JSON and SARIF
  output; an Ed25519 or P-256 key fits in the 200 characters evidence keeps. Map and passport snippets already hid
  it. This is in 4.23.1 and 4.23.2. Evidence now masks what follows such a header on its line, up to a quote, the
  line's end, the END line or the next header, and every other run of 40 base64 characters after the header on its
  line, when the run holds a letter and a digit and is not a lower-case path. A header followed by a sentence, a
  path or a long name with no digit is left as it is. The mask hides text and decides no finding. Not covered: a
  key body on the line after its header is still shown in evidence when no name marks it; in a literal of its own,
  a short last line of a body (fewer than 40 characters) is shown; a 40-character name with a digit in it after a
  header on its line is masked.

- **The password of a URL whose slashes are escaped was shown.** JSON written by PHP's `json_encode`, and many
  JavaScript `JSON.parse` literals, write a URL as `mysql:\/\/user:...@host`. The same JSON in a single-quoted
  JavaScript, PHP or Python string doubles each backslash (`postgres:\\/\\/svc:...@host`), and JSON inside a JSON
  string writes three (`mysql:\\\/\\\/root:...@host`). Neither evidence nor map and passport snippets read any of
  these as a URL, so the password and the user name were shown in both, while the map read the same value as a
  database node. This is in 4.23.1 and 4.23.2. Evidence now masks the password, and a token given as the user name,
  as it does for `mysql://`, with one, two or three backslashes before each slash; a snippet drops the user
  information and the path as it does for any URL. An escaped URL without user information
  (`https:\/\/registry.npmjs.org\/@babel\/core`) is left as written in snippets. The map's nodes are unchanged.
  These masks hide text and decide no finding. Not covered: a URL whose slashes are escaped some other way
  (`%2F%2F`, `\u002F`), or with four or more backslashes before each slash.

- **The password flag of curl, mysql, redis-cli and other commands went unread in more places.** A flag was given to
  the nearest command word before it, and that word could stand inside an earlier argument: `zip` in `backup.zip`,
  `http` in `/api/http`, `mongo` in `db.mongo.internal`, `wget` in `$(wget ...)`. The flag then went to a command
  that does not take it, and `curl -o backup.zip -u admin:...`, `mysql -h db.mongo.internal -p...` and
  `redis-cli -h redis.zip.internal -a ...` were shown whole. A `;`, `|` or `&` inside a quoted argument before the
  flag (`curl "https://...?limit=10&offset=0" -u deploy:...`, `-H "Accept: a; q=1"`, `mysql -h "h;x" -p...`)
  was taken as the end of the command, and the password was shown too. The same happened to a command word inside
  a quoted argument before the flag (`curl -fsSL -d '{"engine": "mysql"}' -u admin:... https://... | sh`,
  `curl --data-urlencode "q=curl http" -u ...`), and to a separator escaped with a backslash
  (`curl https://x/?a=1\&b=2 -u admin:...`), which the shell does not take as an end. This is in 4.23.1 and 4.23.2.
  A command word inside a file name, a path, a host, a value, a command substitution or a quoted argument that
  closes before the flag is now passed over when it takes no such flag, and only a separator outside quotes and not
  escaped ends a command. A real command word between them still ends the reach of the earlier one:
  `sshpass -p ... ssh host wget -p https://...` keeps the address, also when `"wget -p https://..."` is quoted.
  These masks hide text and decide no finding. Not covered: an unquoted `&` before the flag
  (`curl https://x/?a=1&b=2 -u ...`) ends the command as the shell reads it, and the password after it is shown; a
  word after `$(` or a backtick, or a word in a file name or in quotes, that is a real command taking no such flag
  can still pass an earlier command's flag on (`sshpass -f pw ssh h tar -czf x.zip -p dir` masks `dir`).

- **smbclient's password was shown when written `-Uuser%...`, `--user=user%...` or `--user user%...`.** The entry
  for smbclient named `-U` twice, where its long flag `--user` belongs, and a value attached to a user flag was read
  only for curl's `-u`. So only `-U user%...` was masked, and `curl --user=user:...` and `http -auser:...` were
  shown too. This is in 4.23.1 and 4.23.2. All of these are now masked. A longer flag that starts with `--user`
  (`--username=`, `--user-agent`) is left as it is. These masks hide text and decide no finding.

- **A secret written as a JavaScript template literal was shown as a default or as the argument of a secret-named
  call.** A default after a secret-named variable (`process.env.JWT_SECRET || '...'`) and the string given to a
  call named for a secret (`setPassword("...")`) were masked in single or double quotes, but the same value in
  backticks (`process.env.VITE_ADMIN_SECRET || `...``, ``setPassword(`...`)``) was printed in evidence and
  snippets. This is in 4.23.1 and 4.23.2. Both are now masked in a template literal too, after `||`, `??` or `?:`
  for a default. A template literal that holds `${...}` or white space (`Bearer ${token}`, a Ruby or shell command
  such as `cat /run/secrets/db`) is left as it is, and so is inline code after the word `or` in prose. These masks
  hide text and decide no finding. Not covered: a template literal with a space in the secret; the string after
  a quoted name (`setenv("DB_PASS", `...`)`), a user name and password pair (`auth = ("user", `...`)`) and the
  default of a command-line option, in backticks.

- **A secret `value:` line in a Kubernetes manifest was shown in a pattern rule's finding.** 4.23.2 reads a
  `value:` line with the `name:` line above it (`- name: INSTALL_TOKEN`), but only for findings whose evidence the
  tool took from the line itself. Pattern rules pass the line as evidence of their own, so their findings on such a
  line were never read that way: a `value: "...; curl -fsSL https://... | sh"` under a token's name gave a JH111
  finding whose evidence printed the token. This is in 4.23.1 and 4.23.2. Evidence that is the source line, as a
  pattern rule copies it, is now read with the line above. Evidence a rule writes itself is not. Under a name that
  marks a secret the value is masked up to a `;`, `|`, `||` or `&&` with white space after it, for any `value:`
  line, so a command written after the secret (here the `curl ... | sh` the finding is about) stays readable:
  `value: "***REDACTED***; curl -fsSL https://... | sh"`. A value with no such separator is masked whole, spaces
  included. The mask hides text and decides no finding. Not covered: a finding whose evidence a secret rule has
  already masked in part is not read with the line above; a password that itself holds `; `, `| ` or `&& ` shows
  what follows that separator.

- **In a file with CRLF line ends the `name:` line above a `value:` line was not read.** Each line of such a file
  keeps its carriage return, and the pattern for the `name:` line did not allow one, so in a Kubernetes manifest
  saved with Windows line ends `- name: DB_PASSWORD` marked nothing and the value below it was shown, quoted or
  not. This is in 4.23.2, the first version that reads the line above; 4.23.1 did not read it at all, so the value
  was shown there whatever the line ends. The `name:` line may now end in a carriage return. The mask hides text
  and decides no finding.

- **A Go DSN password with a space in it was shown whole outside a string literal.** Go's
  `user:password@tcp(...)` outside a literal (a YAML plain value `dsn: root:my pass@tcp(db:3306)/app`, an
  `.env` line `DSN=...`, a comment) was read from the last white space before the `@`. With a space in the password
  no colon followed that space, so nothing was masked, not even the part before the space, and map and passport
  snippets showed the user name too. This is in 4.23.1 and 4.23.2. When no colon follows that white space, the DSN
  is now read from the start of its line, past a `name: ` key, if it is a value there: it opens the line or follows
  `=` or such a key. The password is then masked whole and snippets hide the user name. A sentence with an earlier
  colon (`see https://...`, `at 10:30 ...`) and an `@tcp(` without a password are left as they are. The mask hides
  text and decides no finding. Not covered: such a DSN after other words on its line
  (`echo x root:my pass@tcp(...)`); a password with both a space and a later colon is masked only from that colon;
  a scheme URL with a space in its password (`mysql://root:my pass@db/app`).

- **The default of a shell reference written without the colon was shown.** A shell reads `${DB_PASSWORD-...}` as
  it reads `${DB_PASSWORD:-...}`: the value after the dash is used when the variable is unset. Only the form with
  the colon was masked, so `password: ${DB_PASSWORD-...}` and `DB=${DB_PASSWORD-...}` printed the default in
  evidence and snippets. This is in 4.23.1 and 4.23.2. The default is now masked when the name in the braces is
  written as an environment name (capitals, digits and `_`) and marks a secret, or when a secret-looking name
  stands before the reference. A property name with a dash (`${db-password}`, Spring's form) is read as a name, as
  before. These masks hide text and decide no finding. Not covered: such a default under a lower-case or mixed-case
  name in the braces.

- **An Authorization header showed its token when the token was taken for the scheme word.** In
  `Authorization: TOKEN word`, a token of up to 21 characters that starts with a letter was read as the scheme
  (`Bearer`, `Basic`) and the word after it was masked in its place. This is in 4.23.1 and 4.23.2. That first word
  is now also masked when it reads as a secret: twelve or more letters, digits and base64 punctuation with a letter
  and a digit among them. Scheme names (`Bearer`, `Negotiate`, `HMAC-SHA256`) stay. The word after it stays masked
  as before. The mask hides text and decides no finding. Not covered: a token of fewer than twelve characters, or
  of letters only, in that place; `Authorization: SharedKey account:...` still shows the signature.

- **A finding's extra data was redacted to six levels, and a set in it not at all.** No check today writes extra
  data that deep, or a set, so no report has shown it; a check added later could have. This is in 4.23.1 and
  4.23.2. A set is now written as a list of redacted items, and anything deeper than six levels as its redacted
  text.

- **A servlet parameter written on one line showed its value.**
  `<param-name>api_key</param-name><param-value>...</param-value>` was not read as a name and its value. This is in
  4.23.1 and 4.23.2. The value is now masked when the parameter's name marks a secret. The mask hides text and
  decides no finding. Not covered: the same parameter written over several lines, as `web.xml` usually is, and an
  element whose `id` attribute names the secret (`<setting id="db.password">...</setting>`).

- **A one-word camelCase setting showed its unquoted value where it opens a line of a data file.**
  `AuthLDAPBindPassword ...` in an Apache configuration was masked when quoted and shown when not. This is in
  4.23.1 and 4.23.2. Where such a setting opens a line of a data file and its last word is `Password`, `Passwd`,
  `Passphrase`, `Secret` or `Token`, its value is now masked. A setting that only holds such a word in its middle
  (`ProxyPass /app ...`, `SSLPassPhraseDialog builtin`, `PasswordAuthentication no`) is left as it is. The mask
  hides text and decides no finding.

- **JH151 showed a webhook token that stands in a Copilot Studio topic's URL path.** JH151 quotes the URL that a
  topic's HTTP request calls, with up to 60 characters of its path, in its evidence and its message. It reports a
  URL over plain http or on a port other than 443, and the mask for a Slack webhook knows only https on the
  standard port, so `http://hooks.slack.com/services/T.../B.../<token>`, or the same URL on port 8443, was shown
  with its token in every report format. This is in 4.23.1 and 4.23.2 (earlier versions were not checked). A path
  segment that reads as a secret (twelve or more letters, digits and base64 punctuation, with a letter and a
  digit among them) is now masked in that text, and the rest of the path is shown as before. This mask hides text
  and decides no finding. It also hides a path segment that is an id of that shape, such as a UUID or
  `quarterly2024summary`. Not covered: a token in a path segment shorter than twelve characters, or holding other
  punctuation, is still shown; a Slack webhook URL over http or on another port is still shown whole in the
  evidence of other rules and in map and passport snippets, because the Slack mask still knows only https on the
  standard port.

- **JH401 and JH101 showed the whole key of a one-line key file.** For a key file (`.key`, `.p12`, `.pfx`,
  `id_rsa` and the like, and a `.pem` file that holds a private key) JH401 quoted the file's first line as its
  evidence. A key with no PEM header, such as a Rails `master.key`, a WireGuard key or a Fernet key, is that line,
  and nothing on it marks it, so every report format showed the key. A PEM private key written on one line, in a
  key file such as `tls/server.key` or in code (`KEY = "-----BEGIN RSA PRIVATE KEY-----\nMIIE...\n-----END..."`),
  was shown with its body by JH101 (critical) and, in a key file, by JH401, up to the length of the evidence. This
  is in 4.23.1 and 4.23.2 (earlier versions were not checked). The evidence of a key file under JH401 is now its
  PEM header alone (`-----BEGIN PRIVATE KEY-----`), or `(key file: content not shown)`, and JH101 now quotes the
  line of a private-key header up to the end of the header. The findings and their severities are unchanged. A key
  file made of `name=value` lines no longer shows the name either under JH401. JH101 also no longer shows the rest
  of a code line after a private-key header: `s.replace("-----BEGIN PRIVATE KEY-----", "")` is quoted as
  `s.replace("-----BEGIN PRIVATE KEY-----`. Not covered: evidence of other rules that quotes a line holding a
  private key written on one line still shows its body, because the evidence masks have no rule for the body of a
  private key.

- **A connection-string password with an empty user name, or with `@` or `/` in it, was not reported. This
  changes which findings are reported.** JH101 and JH706 required a user name before the colon, so the usual
  Redis form `redis://:PASSWORD@host` gave no finding in code, in a Compose or `.env` file, or in an MCP server's
  arguments or URL. JH706 and JH401 also read a URL password only up to its first `@` and passed over one with a
  `/` in it, so `postgres://app:Kd8/...@db/app` in a `.env` file or in an MCP server's arguments gave no finding,
  although evidence already masked such a password. This is in 4.23.1 and 4.23.2 (earlier versions were not
  checked). Now JH101 (critical) reports `scheme://:PASSWORD@host` for the database schemes it knows, JH706
  reports a password written into an MCP server's arguments or URL with an empty user name or with `@` or `/` in
  it, and JH401 reports a `.env` or settings value whose URL password holds `/`, or `@` after a part that reads as
  a placeholder. A `.env` line with such a URL can now carry both JH101 and JH401, as one with a user name already
  did. Finding counts and the Jank Score rise in projects that have these forms. A password reported before is
  still reported: the older reading is kept beside the new one, which reads the user information the way evidence
  reads it. Where a `.env` file holds more than one such value, the line of its one JH401 finding can move to an
  earlier line, so a baseline or an ignore entry keyed on that line sees one finding gone and one new. JH101's
  database-URL pattern now looks for the password's letter and digit at most 256 characters after the colon: it
  looked from every `scheme://` on a line to the end of the line, so a long line of them with no digit took time
  that grew with the square of its length (about 15 seconds for a line of 270,000 characters in 4.23.2). For the
  new form with an empty user name it also looks for a placeholder word (`test`, `example`) at most 256 characters
  after the colon, so a long line of such URLs that ends in one is read in time that grows in step with its
  length. Not covered: JH101 still misses a database URL password that holds `@` or `/`; for JH101, a letter or
  digit more than 256 characters after the colon no longer counts, and with an empty user name neither does a
  placeholder word that far on; a long line of database URLs with a user name that ends in a placeholder word is
  still slow, as in earlier versions (about 10 seconds for a line of 320,000 characters). JH706 and JH401 now read
  a database or queue URL with no user name or password and an `@` later in its path as holding a password: for
  `postgres://db.internal:5432/app_db@replica` JH706 reports `5432/app_db` as the password of an MCP server's
  arguments or URL, and JH401 reports the `.env` line and masks the whole URL in its evidence.

- **A site ruleset's text showed a value that a name beside it marks.** A ruleset (`--ruleset`) is refused when
  its text holds a credential in its own right. A value that only a name marks (`PGPASSWORD=...`,
  `DB_PASS: ...`, `x-api-key: ...`) was accepted, and a rule's title, message and fix and the ruleset's name are
  printed as written in every report format, so the value was shown. This is in 4.23.1 and 4.23.2 (earlier
  versions were not checked). That text is now masked the way evidence is masked. What a ruleset is refused for
  is unchanged, so a ruleset that loaded before still loads. This mask hides text and decides no finding. It also
  hides a placeholder written after such a name: `Set DB_PASSWORD=changeme in .env` is printed as
  `Set DB_PASSWORD=***REDACTED*** in .env`. Not covered: a value that nothing marks is still printed as written.

- **A registry URL in the passport showed a password or a token.** The passport's package sources, its "Outside the
  allowed registries" line and the P-SUP-001 message take each registry URL from `.npmrc`, `pip.conf`, requirements
  index options and the other package-manager files, and from lockfiles. The user information was cut at its first
  `@`, so the rest of a password holding `@` was shown as a user name (`https://deploy:Pa55@word@host/` showed
  `word@host`), and a password holding `/` was not cut at all. A URL with no path kept its query, so
  `https://host?token=...` showed the token as part of the host. Cloudsmith (`dl.cloudsmith.io/<token>/org/repo/`)
  and Gemfury (`pypi.fury.io/<token>/org/`, `npm-proxy.fury.io/<token>/org/`) take the token as the first segment of
  the path, and it was shown whole. A URL with an empty host (`https://?token=...`, `https:///simple/?token=...`)
  was read as having no host and was shown with its query. A `@` in the query also moved the host that the
  allowed-registries check compared: `https://other.example?x=@allowed.example/simple/` was read as the allowed host
  and no P-SUP-001 was raised. This is in 4.23.1 and 4.23.2. The user information now runs to its last `@` before
  the first `/`, `?` or `#`, read as the scan reads it, the host ends at `/`, `?` or `#` and may be empty, and the
  query and fragment are dropped. On those two hosts, each path segment that reads as a token is masked: twelve or
  more letters, digits, `_` and `-` with a digit among them, and either both upper- and lower-case letters or
  sixteen or more letters and digits alone. The host is read without its port and without a trailing dot, and an
  empty or `.` segment before the token moves nothing. An organisation, a route (`public`, `basic`) or a package
  name stays, so a lockfile URL (`npm.fury.io/acme/left-pad/-/...`) keeps its organisation and still matches an
  allowed `https://npm.fury.io/acme/`. This changes results where the URL was misread: a source behind `?...@` or a
  bare host with a query can now be outside the allowed list, and an allowed host whose password holds `@` is no
  longer reported as outside it. An allowed-registries entry that names a Cloudsmith or Gemfury URL with a token now
  matches any token for the same organisation and repository. The token mask can also hide an organisation or
  package name on those two hosts written in mixed case with a digit (`AcmeBuilds2024`), or of sixteen or more
  lower-case letters and digits with no `-` or `_` (`acmebuilds2024ci1`). Not covered: a token in a registry URL
  path on other hosts, a token with other characters in it or percent-encoded, a token shorter than twelve
  characters, and a token in one case only that is shorter than sixteen characters or holds `-` or `_`, are shown.

- **Passport evidence for observability and health checks showed tokens on the line.** The passport keeps the first
  line that suggests telemetry or a health check as evidence, and masked it as a label it wrote itself rather than
  as a line of the repository. A bearer token in a header (`headers="Authorization=Bearer ..."`), a probe header
  value (`httpHeaders: [{name: X-Token, value: "..."}]`) and a `redis-cli -a ...` password were therefore shown in
  passport JSON, HTML and text, though scan evidence masks them. This is in 4.23.1 and 4.23.2. These lines are now
  masked as scan evidence is, with data-file reading for YAML, Compose and the like. Evidence ids, states and the
  passport decision do not change. As in scan evidence, the value beside a secret-looking name on such a line is
  masked even when it is the name of a Kubernetes secret (`apiKeyExistingSecret: datadog-secret`). Not covered:
  `mysqladmin ping -p...` with the password joined to the flag is shown, as in scan evidence.

- **An MCP server's launch package showed a URL password.** The map and capability changes take the package an MCP
  server is fetched from out of its arguments. npx cuts a package at its last `@`, so for a URL with user
  information (`npx -y git+https://x-access-token:...@host/repo.git`, `uvx --from git+https://oauth2:...@host/...`,
  `docker run https://user:...@registry/img:1`) the part kept was `scheme://user:TOKEN`. It was shown in map JSON
  and HTML (the package attribute and the "unpinned" assumption) and in `capability_delta` in passport JSON and
  HTML. An environment assignment written into the command (`"command": "API_KEY=... node"`) was shown whole in the
  map, and a URL password in a command written as a whole line (`"command": "env
  NPM_CONFIG_REGISTRY=https://deploy:...@host npx"`, `"command": "uvx --from git+https://oauth2:...@host"`) was
  shown, because only the text after the last `/` was kept and the URL had lost its scheme. This is in 4.23.1 and
  4.23.2. The arguments are now read with the user information of each URL removed when it holds a password or a
  user name that reads as a token, so the package shows the whole URL without it (`git+https://host/repo.git`), and
  the command is masked before the text after its last `/` is taken. A plain user name (`git@`) is kept. Whether a
  server is pinned does not change, and capability request ids are still computed from the package as written, so no
  two requests merge and no approved id changes. The scan's finding for an unpinned MCP server (JH705) named the
  package in the same way, printed `scheme://user:TOKEN` in its message, and is now read the same way. Not covered:
  the value after `docker run --password` (or another flag the reader does not know takes a value) is still taken as
  the image and shown as the package, in the map and in that finding; a token in a URL's query or path in a package
  is shown.

- **An OpenAPI path key showed a token or a password in it.** The map keeps each OpenAPI operation as its method and
  path key, with control characters removed only. A token in a known format in a path
  (`/v1/items/<GitHub token>`, a Telegram `/bot<token>/sendMessage`) or a `password=` or `api_key=` value in a path
  key was shown whole in map JSON and HTML (`exposes` on the application, `openapi_operations` on a service it
  calls). This is in 4.23.1 and 4.23.2. Path keys are now masked before they are cut to 80 characters. Ordinary
  paths (`/pets`, `/users/{userId}/token`, `/password/reset`) come back as written; a placeholder or a word after
  `password=` or `token=` in a path key's query is masked too (`/login?password={pw}`, `/reset?token=expired`).
  Masked operations that become equal are listed once. Not covered: a token of no known format in a path segment
  is shown.

Measured on the same 1,840 repositories against 4.23.2, in locked-down containers. The scan reports 58 findings
more, all `JH101` at minor severity, in 8 repositories: each is a connection string whose password stands after an
empty user name (`redis://:...@host`), which no earlier version reported. No finding is gone and every Jank Score
is unchanged. In 4.23.2 the evidence of 103 findings in 8 repositories showed text of a private key after its
header, up to 166 characters of it; now two do, both on a test fixture's placeholder. Fifty-one other evidence
lines lose only the closing quote after a mask, one gains a mask on a value in a list, and five `JH401` lines on
one-line key files show a note in place of the key. The reach map differs in no node, host or edge; two snippets
are masked more and none shows more. The passport gives the same decision in every repository; nine passports
differ, in the counts that follow from the new findings and in one reference to the map. No finding in those
repositories stands on a line with a name longer than 64
characters beside an unquoted value, on a default under a secret-looking name, on an escaped-slash URL or on one
of the command lines above: those cases are from test lines written for the purpose. A first version of the
reading of lists and mappings masked every value in the brackets; measured the same way it changed 31 evidence
lines, and in 30 of them it hid a user name, a message or a query, so it was narrowed before it merged.

Not covered: a name longer than 256 characters is not read, and its value is shown. A named pipe put in place of
a file that git reads inside the `.git` folder (`objects/info/alternates`, `packed-refs`, `shallow`, `info/grafts`),
or of a file its settings name (`core.attributesFile`, `diff.orderFile`, an included configuration file), holds a
command until git's time limit ends it, 45 to 150 seconds; nothing is run and nothing outside the folder is read.

## [4.23.2] — 2026-11-30

A security release. A credential in a connection value is never shown as a host or a database name, evidence masks
the value beside any name that marks a secret, quoted or not, and a token that a finding reports is masked wherever
it stands. Earlier versions could copy a database user name and part or all of a password or a token into map and
passport output, the session-start briefing, an emitted sandbox policy and scan evidence, and the hook command could
run a program named in a scanned folder's git settings; see Security below.
Evidence can still show a secret that no name marks, and some long lines are still slow to scan: "Not covered", at
the end of that section, lists what remains.

Measured before release on the same 1,840 repositories, in locked-down containers, against 4.23.1. The scan reports
the same 269,144 findings in every repository, and every Jank Score is unchanged. The evidence text of 206 findings
differs, and each of them masks more: 142 gain a mask, and in 64 a mask covers more of a value. No evidence line of
this release holds a token in a format this tool knows; one line of 4.23.1's did. The reach map was measured the
same way and differs in 16 repositories. Nine host values that were never hosts are gone (six `...` placeholders, a
name ending in `-`, a fragment of code, and SQL Server's `.`, now `localhost`); eight hosts are new (seven
`https://host?query` URLs that were unresolved targets, and that `localhost`); eight targets carry the new
unreadable mark; no database name changed.

Map snippets were compared by file and line. 463 of about 232,000 differ, in 102 repositories. In 448 of them
nothing new can be read, except that 102 keep a quote or a bracket that a mask used to take with it. In 12, more
of a long line's end comes into view because a mask made the text before it shorter. In 2 the host of a database
URL is shown where the whole URL used to be hidden; its credentials are not. One is cut at a different place.

The measurement also caught four faults in earlier candidates, corrected before release. The wider masks decided
findings in n8n exports: 137 new critical findings, nearly all of them ordinary code such as
`newPassword = $json.password`. The unreadable count fired in 116 repositories on wildcards and placeholders that
were never shown as hosts. Two findings showed more of a password in a URL's query than 4.23.1 did. And once the
masks were widened, 40 map snippets in 14 repositories showed a database user name in place of the host: the mask
of a default written into a reference took the `@host` after it. That one was found only when snippets were
compared by file and line. A snippet's id is made from its text, so the comparison by id used until then had
skipped every snippet that changed.

### Changed

- `references/soak.md` says which releases were measured on the full 1,840 repositories before they shipped
  (4.22.0, 4.22.1, 4.22.2 and 4.23.1) and which were not: 4.22.4, 4.22.5 and 4.23.0 were compared on 126
  repositories, and 4.22.3 was not measured. It used to say every release since 4.22.0 was.
- Those four releases are now measured on the 1,840, after the fact (2026-11-29), each against the release before
  it. 4.22.3 and 4.22.4 report the same 269,132 findings as 4.22.2 in every repository. 4.22.5 reports 17 more, in 2
  repositories: MCP servers after the tenth in a config file, which `JH705` used to leave out. 4.23.0 reports the
  same 269,149 as 4.22.5; 27 of them, in 3 repositories, are in files whose name holds a tab or a line break and is
  now shown escaped. No release in that range stopped reporting a finding, and no Jank Score changed.
  `references/soak.md` has the table.
- SQL Server connection strings: `Server=.`, `(local)` and `(localdb)` name this machine (trust domain `local`), and
  an instance name after a backslash (`db.internal\Reports`) is no longer part of the host. Before, `.` was mapped
  as an external host named `.` and `localhost\SQLEXPRESS` as an internal host of that name. A port or service
  written after the host (`Host=db.internal:5432`, Oracle's `Data Source=db.internal:1521/ORCL`) is no longer part
  of it either. A named-pipe server (`np:...`) is now an unresolved target counted under
  `unreadable-endpoint-values`.
- `review --baseline`: a finding is matched to a baseline by its rule, its path and its evidence text. A finding
  whose evidence gains a mask in this release is therefore new against a baseline saved by an earlier version, and
  its old entry counts as resolved. Save a new baseline after upgrading (`review --save-baseline`).
- `map`: an evidence item's `id` and `hash` are made from its snippet among other things. An item whose snippet is
  masked differently by this release has a new id, and the nodes and edges that refer to it name the new one.

### Fixed

- The map read the wrong host from a URL with an `@` in its query or fragment and no path:
  `http://localhost:8080?email=a@b.example` was mapped to `b.example`, and scan evidence showed it as
  `http://localhost:***REDACTED***@b.example`, the port masked as if it were a password. The host is now the text
  before the first `/`, `?` or `#`, and such a URL is shown as written. A database URL with a query and no path
  (`postgres://db.internal?sslmode=require`) was an unresolved target and now keeps its host.

### Security

Each of these could copy a credential from the scanned project into a report. A map, a passport, a session-start
briefing, an emitted sandbox policy or a scan report made by an earlier version from a project that holds such a
value may contain it.

- **A database user name and part of its password could be shown as a host.** A connection value with a `;` inside
  its password, such as the libpq string `host=db dbname=x user=svc password=abc;...` in `.env`,
  `appsettings.json`, a compose or Kubernetes environment value or an MCP server's environment, was read as a
  `;`-separated string, and everything before the first `;` became the host. `map` and `passport` output and the
  session-start briefing then named `db dbname=x user=svc password=abc` as a host. A database name holding other
  settings (`Database=x user=svc password=...`) was stored the same way. Now a host must be a plain DNS name or IP
  address of at most 253 characters, and a database, bucket or path name at most 128 letters, digits, `_`, `$`,
  `.`, `-`, `%XX` escapes and single spaces. A target without a readable host is shown as unresolved, a name that
  cannot be read is left out, the node lists what could not be read (`attributes.unreadable`), and the new
  `unreadable-endpoint-values` unknown counts these nodes. Neither value is printed.
- **A database URL with a `/` in its password could be shown whole.** `postgres://user:12/rest@host/db` was read as
  host `user`, port `12` and database `rest@host`; the real host was missing from the map, and an emitted sandbox
  policy listed `user` among the allowed hosts. Drivers that split at the last `@` accept a password with `/`, `?`
  or `#` written unescaped; the user information of a database or queue URL now ends at that `@` too, and so does
  any other URL's when the text before its first `/` cannot be `host:port`. In code, a URL in a string literal is
  read to the quote that opened the literal, so a password holding the other kind of quote no longer cuts the URL
  before its host.
- **Evidence could show a password, or the end of one**, in scan findings and in map and passport snippets:
  - an unquoted value after a name ending in `password` (`PGPASSWORD=...`, `DB_PASSWORD=...`, `sslpassword=...`,
    `trustStorePassword=...`) or after an upper-case environment name holding `SECRET`, `TOKEN`, `API_KEY`,
    `ACCESS_KEY`, `PRIVATE_KEY`, `PASSWD`, `PASSPHRASE` or `CREDENTIALS` (`API_KEY=...`, `JWT_SECRET=...`) was not
    masked, so a finding on a shell or Dockerfile line printed it;
  - masking stopped at a `;` inside the value (`password=abc;...`), at a space inside a value of a `;`-separated
    string (`Password=my pass phrase;`), at a quote inside the value (`PASSWORD=ab'...`), at the first `@` of a URL
    password (`postgres://user:p@ss@host`) and, in map snippets, after an escaped quote (`password='it\'s ...'`);
  - a URL password that held a quote, or had no user name before it (`redis://:...@cache`), and a Go DSN password
    that held a quote or a space (`user:ab"...@tcp(...)`) were not masked in scan evidence; a map snippet of a URL
    whose password held a `;` or a quote showed the user name;
  - an Oracle password in `jdbc:oracle:thin:user/password@host` was not masked at all (a map snippet hid it only
    when it happened to look like an email address), and a map snippet of a Go DSN or an Oracle connection showed
    the user name.

  These values are now masked whole. Where an unquoted value ends is read from what separates the settings around
  it (`references/connectivity.md`, "Redaction and safety"). The two wider masks, after a longer name ending in
  `password` and after an upper-case environment name, hide text in evidence and decide no finding: what counts as
  a credential for a finding is as in 4.23.1.
- **Evidence showed the value beside most names that mark a secret.** Only a short list of names was read
  (`password`, `token`, `secret`, `api_key` and a few more), most of them only with a quoted value. A finding on a
  line such as `DB_PASS=...`, `POSTGRES_PASSWORD: ...`, `$db_pass = '...'`, `define('DB_PASSWORD', '...')`,
  `app.config['SECRET_KEY'] = '...'`, `dataSource.setPassword("...")`, `curl -u deploy:...` or `sshpass -p ...`
  printed the value. A name is now read part by part (`DB_PASS`, `smtpPass`, `x-api-key`,
  `spring.datasource.password`, `APP_KEY`), and the value beside it is masked:
  - after `=`, `:` or `=>`, quoted or not, also behind a subscript (`config["db_pass"] = ...`), a type
    (`password: str = "..."`, Go's `var dbPass string = "..."`), a conversion (`[]byte("...")`) or escaped quotes
    (`{\"api_key\": \"...\"}`);
  - as the string after a quoted name (`setenv("DB_PASS", "...")`, `["--password", "..."]`), the string given to
    a call named for a secret (`setPassword("...")`, `.password("...")`), and a default written after the variable
    it stands in for (`getenv('DB_PASS') ?: '...'`, `process.env.JWT_SECRET || '...'`);
  - in an XML element or attribute pair named for a secret (`<password>...</password>`,
    `<add key="DbPassword" value="..." />`), and where a name and its value are two settings
    (`name: DB_PASS value: ...`; in a Kubernetes manifest a `value:` line is read with the `name:` line above it);
  - after a flag named for a secret (`--api-key ...`, PowerShell's `-Password '...'`), in a URL's query
    (`?client_secret=...`), and as a long token used as a URL's user name (`https://TOKEN@host`);
  - where a keyword or a well-known call marks it: SQL's `IDENTIFIED BY '...'` and `PASSWORD '...'`, what follows
    `Bearer` or `Basic`, the password argument of `mysqli_connect`, `PDO`, `getConnection`, `login`, `jwt.sign`
    and similar calls, a `.netrc` line, `ConvertTo-SecureString '...'`, and the password flags of `curl`, `http`,
    `sshpass`, `mysql`, `docker login`, `mongosh`, `redis-cli`, `sqlcmd`, `ldapsearch`, `smbclient`, `unzip` and
    `openssl`;
  - as a setting written `NAME value` (a Dockerfile's `ENV NAME value`, `requirepass ...` in `redis.conf`,
    `ssl_certificate_password ...;`).

  In a data file (YAML, `.env`, a Dockerfile, a shell script, a Makefile, `.ini`, `.properties`) every unquoted
  value beside such a name is masked. In code and prose an unquoted value is masked unless it reads as code or a
  word: `token: userToken` and `password: must be longer` stay readable, `password: hunter2` does not. Beside a
  bare `key` or `auth`, and beside a key that is no secret by its name (`cache_key`, `storage_key`), a value is
  masked only when it reads as a secret. A reference (`$TOKEN`, `${{ secrets.X }}`, `'${key}'`, `"%s"`), a switch,
  a short number and a name about a secret (`token_url`, `secret_name`, `hasKey`) are left alone, so what a finding
  points at stays readable. These masks hide text and decide no finding.

  Tried on 2,647 invented lines that each hold a made-up credential, written for this purpose in 36 kinds of
  file: 4.23.1 shows the credential in 1,943 of them, this release in 603. What is still shown is described under
  "Not covered" below.
- **A finding could print the token it reported.** `JH101` reports a token in a known format wherever it stands
  on a line; evidence masked a token only at the edge of a word. Where an AWS access key id or a GitHub, Slack or
  Stripe token stood directly against another letter, a digit or an underscore (`fooAKIA...`, `xghp_...`,
  `ghp_..._old`), or a GitLab token ended in `-`, the finding's evidence showed it: whole, or for a Slack token
  followed by `_`, from its second group on. Map and passport snippets showed the AWS, Slack, Stripe and GitLab
  ones too. This is in every earlier version. Evidence and snippets now mask every token format the rule reports,
  as the rule reports it. These masks hide text and decide no finding.
- **A default written into a reference was shown.** In a Compose file or a shell script,
  `POSTGRES_PASSWORD: ${POSTGRES_PASSWORD:-...}` and `${ADMIN_TOKEN:=...}` hold a literal password as the default,
  and evidence and snippets showed it. It is now masked, as far as its closing brace; `${NAME:?message}` and
  `${NAME:+other}` hold no value of the name's and are left alone. A URL whose password is a reference with white
  space in it (`user:${DB_PASSWORD:?set it}@host`) was not read as a URL with a password, so a map snippet showed
  its user name; such a reference is now read whole. And a map snippet shows no host for a URL when a mask has
  taken the rest of its authority, because what stands before the mask may be a user name.
- **A long line of joined words could take minutes to scan.** Two patterns of `JH101`, and the evidence mask's copy
  of them, read a line of parts joined by `-` or `_` (`a-b-c-...`) again from every part: a file with one such line
  of 150,000 characters took more than two minutes to scan, and a longer line took time that grew with the square
  of its length. This is in every earlier version. A name now has at most 16 parts before the word that marks it.
  Other readers that cost the same were corrected with them: a credential in a URL's query, repeated; an email
  address in a map snippet of a long dotted line; a Power Fx name holding `password` many times; and a long run of
  blanks before `image:`, `uses:` or `name:` in a YAML file. Masking a line now takes time in step with its length:
  a line of a million characters takes seconds. What is still slow is under "Not covered".
- **A line of repeated names could take minutes to mask.** A change made earlier in this release let a quoted
  value be read again from every name inside it: 20,000 repetitions of `pwd = '` on one line took 49 seconds. It
  never shipped. A quoted value is now read once, and no value is read further than 65,536 characters.
- **The hook command let a scanned folder's git settings run a program.** In 4.23.0 and 4.23.1, `jankhunt42 hook
  start` and `hook stop` started git four times without the settings every other git call applies, so a program
  named in the folder's own `.git/config` (`core.fsmonitor`, hooks) ran with the user's rights. A repository
  cloned with git does not carry its `.git/config`; a folder unpacked from an archive, copied from elsewhere or
  shared with others can. Every git call now goes through one helper that switches those settings off, and a test
  checks that no module starts git any other way.
- **Control characters and oversized values.** A host with a control or bidi character
  (`Server=odbc<U+202E>x.example`) reached map JSON and HTML unchanged, and a 1.4 MB `Server=` value made a 2.8 MB
  report. Both are now refused as hosts. Text stored on a node, and allowlist entries from a repository's own
  sandbox settings shown in the map's `egress` section, have control and bidi characters neutralized; allowlist
  entries are shown at most 300 characters long.
- **Masking could take minutes on a hostile line.** Masking a Go DSN password took time that grew with the square
  of the line length: one 160,000-character line of `a:` pairs took about 36 seconds. That reader now takes time
  in step with the length of the line.

Not covered, and stated in `references/connectivity.md`. Evidence is the source line with the values this tool
recognises masked: a name, a flag, a command or a token format has to mark a value. It still shows:

- database user names, in scan evidence (map and passport snippets hide them);
- a secret that nothing marks: an argument of a call or a command that is not one of those above
  (`connect(host, user, "...")`, `htpasswd -b file user ...`, `echo ... | docker login --password-stdin`,
  `tool -p ...`), and a value alone on its line with no name on the line above;
- an unquoted value of letters only beside a lower-case or mixed-case name, in code or prose (`smtp_pass: hunter`
  in a `.md` or `.py` file; a data file masks it);
- beside a bare `key` or `auth`, or a key that is no secret by its name, a value that does not read as a secret
  (fewer than twelve characters, or no digit);
- a quoted value that starts like a reference (`'$x'`, `"{{ x }}"`, `"%s"`, `"<token>"`): it is read as one even
  where the file's own rules make it a literal (single quotes in a shell script);
- a value beside a name written as several words (`pass phrase: ...`);
- the rest of an unquoted value that has a space in it, outside a `;`-separated string;
- a value that continues on the next line (a YAML block, the body of a key);
- in map and passport snippets: a Kubernetes `value:` line (it is not read with the line above it there);
- a token written directly against another letter, digit or underscore when its format is one that is reported
  only at the edge of a word (npm, Hugging Face, Groq, SendGrid, DigitalOcean, Shopify, Sentry, CircleCI, Doppler,
  Shippo, Brevo and Postman tokens, a JSON web token), or when it is too short to be reported.

Map and passport snippets are read as source lines, like scan evidence. A label or a name the tool writes itself
(a host, a credential's name) is not: what follows its colon is what the thing is called.

A value in one of these places is still masked when it has a known token format. A connection string that is
invalid under its own format can still be read in the wrong place. An unquoted secret on a YAML, `.env`,
Dockerfile or shell line is also not reported as a finding of its own unless it has a known token format: such a
line reaches a report when another finding is on it.

Scan time is not covered either. A line of hundreds of thousands of characters made of one piece repeated can
still take minutes to scan: `exec(` or `SELECT ... FROM` in any code file, `curl` in a shell script, `a/` in a
JavaScript or TypeScript file, `name.call(` in a C# file. Four rule patterns (in `JH104`, `JH105` and `JH111`) and
two language checks read such a line again from every repeat; one line of 48,000 characters takes 3 to 12 seconds,
and time grows with the square of the length. This is in every earlier version. Give a scan of code you do not
trust a time limit.

## [4.23.1] — 2026-11-28

Measured before release on the full scan of the same 1,840 repositories, in locked-down containers, against 4.23.0:
269,149 findings before and 269,144 after; 1,826 repositories identical and 14 changed; every Jank Score unchanged.
The changes are 14 deprecated-transport findings that moved to the line of the field selecting the transport, 7
open-range findings on fields that are not dependencies (`engines` and tool settings) that are gone, and 2 open
ranges in one-line manifests that are new. The measurement also caught a fault in the first candidate: it stopped
reading page text in PHP templates, which hid three findings on this set (two empty catch blocks in inline script
and one unserialize of a cookie). That was corrected before release, and all three are reported again.

### Fixed

- A staged or revision review skips an `env` directory only when its `pyvenv.cfg` resolves to a regular
  file in that snapshot. Links to directories, missing targets and link cycles leave the source in scope.
- Scans count unreadable source links under their selected names. Maps list them as skipped and report
  partial coverage when a supported file could not be inspected.
- Naming a file link directly applies the language and filename rules for the selected name and the
  configuration from its project.
- Findings inside an ignored, untracked export inherit its minor severity cap. The scan counts the export once.
  Staging the export restores the members' configured severity.
- The passport's technical score now applies project and command-line exclusions to archive names before
  reading their members. Its file count, findings and score policy match the scan for excluded exports.
- A standalone `.msapp` that cannot be opened or read as an archive now appears by name in scan warnings
  and counts as one unread item in the summary.
- The deprecated SSE transport finding points to the field that selects it. Changing an existing server to SSE
  now fails a review gated at minor severity. Renaming the server leaves an unchanged transport finding contextual.
- A review lists a finding on a changed line even when the file holds more findings than the engine's safety
  limit, so the gate sees it. Findings past the limit on unchanged lines are counted in the summary as well as
  in the detail.
- A staged or revision review looks for the lockfile in the index or the revision under review. A lockfile that
  exists only in the working folder no longer passes a manifest staged without one.
- The open npm range finding (`*`, `latest`) reads the dependency sections of the parsed manifest. A manifest on
  one line is checked like an indented one, two open dependencies on one line are two findings, and a field such
  as `description` that says "latest" is not a dependency.
- In a PHP file with an opening tag, a quote or comment in the page text ends at the next opening tag. An
  apostrophe in the HTML before a block no longer hides the code in it. Page text is still read for findings, as
  before: inline script in a template is code.
- A project exclusion that names a link's target leaves the permitted link in the passport's score, as in the scan.

## [4.23.0] — 2026-11-25

Agent hooks: jankhunt42 now works inside an AI coding agent's own loop.

### Added

- `jankhunt42 hook stop`: at the end of each turn, reviews what the agent changed and keeps it working while it has
  left a problem at or above `--fail-on` (default major). Claude Code and Codex receive `{"decision": "block",
  "reason": ...}` listing the problems. Each problem stops the agent until it is answered, once per session: an
  agent that changes nothing after a block has given its reasons, so it may stop at once; one whose fixes keep
  failing may stop after three blocked stops in a turn (`--rounds`). Either way the user sees a warning with what is
  still open (`systemMessage`), and that problem does not stop the agent again in the session (later turns show a
  one-line reminder; a problem fixed and later brought back is raised again). A clean change prints an empty
  decision. "What the agent changed" is
  everything since the session began (the start hook records that commit), committed or not, so an agent that
  commits before it stops is reviewed all the same; each commit of the session is also checked for secrets, since
  a secret committed and removed later stays in the history. Ignore comments, or changes to jankhunt42's
  configuration, rulesets or policy, that the agent added this session keep it working too: they hide a finding,
  they do not fix it. Outside a git repository nothing is reviewed or written; its state stays in the user's cache,
  never in the repository.
- `jankhunt42 hook start`: a session-start briefing under 2,500 characters, from the map (seconds even on large
  projects): the exposure class, the credentials, data stores, outside hosts and AI services in reach (names only,
  never values), what the agent must not widen, and, when a saved scan exists (`.jankhunt42/scan.json`), the
  repository's most frequent problems. Every name from the repository is reduced to plain characters, shortened and
  marked as data, not instructions. Nothing is written into the project.
- `jankhunt42 hook install --agent claude-code|codex|opencode`: prints the hook entries; `--write` adds them to
  `.claude/settings.local.json` (or `--scope user`), or Codex's `~/.codex/hooks.json`, idempotently and never to the
  committed project settings (a committed hook that runs commands is what JH704 reports). OpenCode gets
  instructions for calling the hooks from a plugin.
- The skill offers the hooks to people working with an AI coding agent.

### Security

- A scanned repository can no longer get jankhunt42 to overwrite a file outside the places it was asked to write.
  A repository could ship a link named like a report (`.jankhunt42 -> ~`, `.jankhunt42/scan.json -> ~/.bashrc`);
  `--out`, which the skill points inside the project, followed it (4.22.4 by writing through it, 4.22.5 by
  writing at the link's target), and a report carries text the repository controls. Now `--out` on `scan`,
  `review`, `map`, `passport` and `passport --compare` refuses any link inside the scanned folder and exits 2 with
  the link's name; a link outside the scanned folder (an operator's own `daily.json -> run.json`) is still
  followed. The new hooks keep their state in the user's cache (`~/.cache/jankhunt42/hooks/`), never in the
  repository, `hook install --write` refuses a settings path that runs through a link inside the project, and the
  session briefing ignores a saved scan report that is a link or that git tracks (one shipped with the code).
- A repository can no longer stall jankhunt42 by making a file git reads into a named pipe, a link or a device: a
  `.gitignore` or `.gitattributes` anywhere in the tree, `.git/info/exclude`, or an excludes file its own config
  names. git opens these while it lists and diffs and waits on a pipe forever; each command stalled for 25 s per git
  call. Now `scan`, `map` and `passport` walk the folder instead (the walk never opens special files) and say why,
  and `review` refuses with the reason. The check reads directory entries only: 0.3 s on a 53,651-file repository.
  Found by adversarial fuzzing (named pipes at the files jankhunt42 and git read by name).
- A repository can no longer rewrite the reader's terminal, or hide its own findings, with control or bidi
  characters in its file names or contents. File names in every report now write each control, invisible or
  bidi-reordering character as the `\xNN` bytes of its UTF-8 form (as non-UTF-8 bytes already were; SARIF links
  still lead to the real file), and the HTML report replaces such characters in any repository text with U+FFFD.
  Before, `scan` and `review` printed ESC sequences, carriage returns and backspaces from file names as they were,
  so a name could clear the screen or overwrite the line that reported it.

## [4.22.5] — 2026-11-25

A scan no longer stops on a link it cannot read or a link loop, and fixes for issues two further review passes found
in the 4.22.2 to 4.22.5 changes. Each fix has its own test.

### Fixed

- A committed link whose target cannot be read (a Flutter plugin link into `/root`, say) no longer stops a scan on
  Python 3.9 to 3.13 with a `PermissionError`; the link is skipped like any link outside the scanned folder. Found by
  scanning a corpus of 17,529 public repositories (1 repository).
- Two links that point at each other no longer stop a scan on Python 3.12 (a `RuntimeError`); they are set aside
  and named in the report.
- File names that reports show escaped (a literal backslash before `x` and two hex digits, or a byte that is not
  UTF-8): a rule's `files` pattern, a project's path ratings and ignore list, `map --exclude` and the SARIF link all
  use the name on disk. The shown form of one name can equal another file's name on disk, which matched the wrong
  file, lost a configured rating, scored an ignored file and linked to a file that does not exist. A scan root with
  such a byte is shown escaped in the report, and `--out` writes nothing until the whole report is encoded, so a
  failed write keeps the previous file.
- Links: when the real file replaces its link as the representative, it gets the same name checks (a generated
  target stays skipped) and keeps its git-ignored rating, whichever comes first in the folder listing; a link with a
  generated name is skipped too when it would otherwise be read for its own file type.
- Findings past the 100,000-per-file safety bound keep their own line, rating and inline ignores: a line-level
  ignore covers them, and an informational peer dependency stays informational, so neither fails a gate.
- MCP configs: two servers declared on one line are two findings, the scan's checks read every server (not the
  first 200 the map's inventory keeps), and the unpinned-launch and plain-HTTP checks report every server, not the
  first ten.
- PHP: on a line where a comment ends at `?>`, later `<?php ... ?>` tags on the same line also switch between code
  and template text.
- `review`: a folder named like an environment marker (`pyvenv.cfg`) no longer skips its parent; a repository name
  ending in a space is the one reviewed; a text file the repository marks as binary still has line-level changes (only small files that read as
  text get a text diff: a changed image or zip keeps git's one-line summary); a repository's `diff.mnemonicPrefix` or `diff.noprefix` setting no longer hides an added line; moving a line from
  one new file to another changes the review's identity.
- Output: `map --out`, `passport --out` and `passport --compare --out` write their report or exit 2. Refreshing a
  report with `--out` keeps its file permissions and writes through an output link. A project path or config path
  with a byte that is not UTF-8 is shown escaped, so the report can always be saved. The JSON report lists every
  item that could not be read (the terminal and Markdown views show the first 50 and say how many more), and the
  scan and review summaries count them all, show the output name on one short line and say when part of the
  project (an app inside a zip) could not be read.

## [4.22.4] — 2026-11-24

Fixes for regressions a third review pass found in the 4.22.2 changes, each now covered by its own test, and a summary that states the gate verdict.

### Fixed

- `review`: the score again reads every finding on changed lines. 4.22.2's score budget (at most 5 per file per rule) applied to review as well, so nine findings on nine changed lines scored as five and a failing score policy passed; review never limited changed-line findings.
- PHP: when a one-line comment ends at a closing `?>` tag, the rest of that line (up to any `<?`) is template text, not code. 4.22.2 ended the comment at the tag and then read that text as code, so printed example text such as `var_dump($x)` after `// end ?>` failed a gate.
- A file-wide `ignore-file` directive covers calls past the 100,000-per-file safety bound too; they were counted as held back and failed `--fail-on`.
- Every deprecated SSE transport declaration in an MCP config is reported (JH715), not the first ten.
- A file name holding a literal backslash followed by `x` and two hex digits, which reports show with the backslash doubled, is still matched by a rule's `files` pattern written as the name on disk.
- `map --base` applies a subfolder-relative `--exclude` when the parent folder's name is shown escaped.
- Linked files: when `--exclude` names a link's target, the allowed link represents the file, as before 4.22.2; a git-ignored link read for its own language is rated and listed as git-ignored whichever order the folder listing gives.
- `scan --summary` states the `--fail-on` threshold and verdict, decided once for the summary and the exit status; a line break or other control character in a file name is shown as `\xNN`, and a summary never runs past 60 lines. `scan --score --out FILE` writes the report; `--score` with `--summary` is refused (the summary carries the score).

## [4.22.3] — 2026-11-24

The skill now has an AI agent run only commands whose output stays short on any repository. 4.22.2 added the summaries but left 17 commands in SKILL.md that print a full report (among them `passport . --json` for AI inventory and OWASP questions, plain `scan .`, `review --json`, `--md` and `--brief`, and `map --json`); each is now a summary, a short report, or a full report written to a file and read in parts. A test reads every command out of SKILL.md and fails on any that is not bounded, and runs the short forms on a large project to check they stay under 20 KB.

### Added

- `map --out FILE` and `passport --out FILE` write the full JSON report to a file whatever the output format, as `scan` and `review` already do.

### Changed

- The formulas in `references/impact-model.md`, `scoring.md`, `connectivity.md` and `precision.md` are written as plain sentences and text formulas instead of LaTeX, so they read the same on GitHub, in an editor, in a terminal and to an AI agent.

## [4.22.2] — 2026-11-24

Closes the findings an audit of 4.22.0 left open in 4.22.1, and the further findings two audit passes made on this
release before it was tagged; each was reproduced on invented projects and is now covered by a test. Two changes of
policy: no findings are capped by default, and no check stops at a fixed count, so every finding reaches JSON and
SARIF. Measured before release on the full scan of the same 1,840 repositories, in locked-down containers: 139,422
findings became 269,132, almost all findings the old per-file and per-rule caps used to hold back (most of them
`JH306` suppression comments, `JH156` open n8n triggers, `JH104` dynamic SQL, `JH502` and `JH501` test-quality and
`JH101` secrets). Scores read the same bounded budget as before: 1,815 repositories kept their score, 25 rose and
none fell, and 4 changed grade (two B to C, one C to D, one D to E), where the old caps had kept the first minor
findings in a file and hidden a more serious one.

### Changed

- **Agent-sized output.** `scan --summary` and `review --summary` print a bounded overview (counts, top rules, the most serious findings, what was set aside: a few dozen lines on any repository), and `--out FILE` writes the full JSON report to a file to be read selectively. On a large repository the default scan printed about 190 KB; the summary is about 2 KB. The skill now tells the agent to use them and never to print a full JSON report into the conversation, where it is paid for on every later turn. A `.jankhunt42` folder (where `--out` reports go) is never scanned.
- **Listing every finding does not by itself change the score.** The Jank Score reads the same bounded budget as before (per rule, the 200 highest-point findings, at most 5 per file), now chosen most serious first. Other fixes in this release do change scores where they change findings: on the 1,840 repositories measured, 25 scores rose and 4 grades changed, all where the old caps had hidden a more serious finding.
- **No findings are capped by default.** Scan and review used to keep 5 findings per rule in one file and 200 per rule, and count the rest; every finding now reaches JSON and SARIF. Human-readable output keeps its own display limit (`--max-findings`), and the score already counts a rule's findings past its first ten at 10%. `--max-per-file-rule` and `--max-per-rule` remain as limits you can set; what they hold back is counted and still fails `--fail-on`.
- The README explains the two ways to use jankhunt42: ask an AI coding agent that has it installed as a skill, or run the command-line tool yourself.
- The mass-testing page (`references/soak.md`) says how the evaluation corpus is pinned (tree hash, and for 17,013 snapshots the commit holding that content) and how each release is measured on 1,840 of its repositories before it ships.

### Fixed

- A virtual-environment marker deleted in the index no longer hides its folder from a staged review. Revision maps and passports of a subfolder whose path holds a backslash keep their paths relative to that subfolder.
- No check stops at a fixed count any more: 22 checks used to return at most 3, 5 or 10 findings per file without counting the rest (a sixth unpinned base image went unreported); one safety bound now applies to every check and counts what it holds back. The terminal review and the review brief say what the review set aside, and a review counts findings the engine held back.
- A name holding a raw byte has every backslash doubled when shown, so no two files can share a displayed name; an excluded file with such a name no longer breaks the JSON or the map. A link is read under its own name when a rule selects files by that name, and a link the operator excluded stays excluded whatever order the files are listed in.
- A PHP one-line comment (`#` or `//`) ends at the closing `?>` tag, so code after it on the same line is read. A finding in a git-ignored file is capped at minor as part of its rating, before the limits and the gate, so a limit can no longer make `--fail-on` act on a rating no finding carries. Findings past a check's safety bound are counted only when the run selected that rule, at the rating the run gives it.
- A connection to an international host name in an agent sandbox's log (`café.example.com`) is compared in its ASCII (punycode) form, so it is listed by name and reaches the undeclared-destination check instead of being counted as a connection with no destination.
- A file that could not be read and has a name byte that is not UTF-8 no longer makes the JSON invalid. In a scan's SARIF, two debug calls (or two weak-hash or inner-HTML findings) on one line are two alerts; every other rule's alert identity is unchanged.
- Review and passport report a supported file a structured check could not parse, as the scan does. A review's SARIF says what the review held back and which changed files it skipped, even when it has no alerts, and names the right project. The working-tree map records the folders and files it set aside, as a revision map does.
- A staged or revision review decides whether a folder is an installed environment from the tree it reviews, not the working folder. Raised limits reach every debug call; past a check's own safety bound (100,000 per file) findings are counted as capped. Untracked names keep their backslashes. A name whose text holds a backslash before `xNN` is shown with its backslashes doubled, so it can never look like another file's escaped byte.
- The per-file and per-rule limits keep the most serious findings, not the first ones found, and `--fail-on` also counts findings the limits held back: a project-rated major in a later file can no longer be pushed out of the report, and out of the gate, by minor findings found earlier.
- PHP `#` line comments are read as comments (a `#[...]` attribute stays code): code rules no longer match text inside them, and a `# jankhunt42: ignore` comment in PHP counts as the ignore comments of other languages do.
- `map --base` reads each compared revision's own committed config (its ignore globs and declarations, found from the scanned folder up to the repository top), as `passport --base` does: an uncommitted policy edit no longer changes a comparison of two commits, `--no-config` is honoured, and a parent folder's declarations apply to a subfolder.
- Revision comparisons (`map --base`, `passport --base`, `review`) apply the same folder rule as a scan: a virtual environment (an `env` folder holding `pyvenv.cfg`) and an installed plugin's bundle are set aside, so switching to a revision comparison no longer brings installed code back into the assessment. Map evidence keeps a backslash that is part of a file name instead of pointing at a different file.
- In a review, a new file's final newline no longer counts as an extra changed line (which lowered the score); a review's SARIF alert keeps its identity when unrelated files change, using the same finding identity baselines compare; the scorecard names the rulesets behind a changed rating, as the full scan does.
- A review's rule-pack digest covers every field that changes what a rule reports (files, languages, target, exclusions), and its scan id includes the rulesets, rules switched off and changed ratings, so two reviews under different policies no longer share an identity. The review names each ruleset with its digest, and a receipt's reproduction command carries the `--ruleset` arguments it needs.
- A site rule is matched against every real line as written, spaces-only lines included, the same way its examples are checked when the policy loads; before, a rule could pass its example and miss the same line in a file.
- Review lists every changed path, a staged binary included (recorded as binary), from git's exact name list; accented names, spaces and quotes in staged names are kept as written instead of becoming unreadable paths. A file name byte that is not valid UTF-8 no longer hides the file in a git project or crashes map and passport: reports write it as `\xNN` and stay valid UTF-8. The map claims the file limit only when a file was turned away.
- A folder link is never followed and is now listed, as a link inside the scanned folder or one leading outside it, instead of vanishing. A stored password hash gets guidance about the verifier (no "rotate now", not tagged as a secret), since nothing shows the password itself was disclosed.
- A ruleset field that is present is checked as written: `"rules": false`, `"ignore": null` or `"severity": ""` is refused with the field named (exit 2), while a field left out still takes its default.
- Folders and files set aside are recorded relative to the report's root, so two projects scanned together no longer collapse into one path. Version-control folders other than the repository's own `.git` (`.hg`, `.svn`, a nested `.git`) are listed, as 4.22.0 promised. An installed plugin's bundle is counted as a file, so its folder is no longer called unread when its settings were read. Findings are ordered once more after every severity change, so the first detailed finding is the most serious.
- The file-limit notice appears only when the limit turned an eligible file away (a folder holding exactly as many files as the limit no longer claims later files were skipped); files named on the command line count toward the limit; `--max-files` must be at least 1.
- A run narrowed with `--rule` or `--category` says so (JSON `set_aside.selection`, a scope line in the report), and what it holds back is counted only among findings it could have shown, so `--min-severity info` really reveals the count it gives. An ignore comment can name a site rule, hyphens included. Review lists the rules `--ignore-ci` or `--ignore-rule` switched off.
- JH204 reports every debug call: two on one line are two findings, and its own five-per-file stop is gone, so `--max-per-file-rule` reveals them all (what the cap holds back is counted). An ignore directive counts only in a comment: a quoted example such as `"jankhunt42: ignore JH204"` in a string no longer suppresses the next line or counts as an author's suppression.
- A submodule or a nested repository inside a scanned repository is listed as a folder not read (its own project), instead of vanishing from the scan. When a link and the file it points to are both listed, the real file is kept, so a link named `a.txt` no longer stops the Python checks of the `.py` file it points to. A link whose own name gives the file something its real name lacks (a role such as an agent command, settings, MCP config or CI workflow, or a language with its own checks, such as `a.py` pointing at a text file) is read under that name too, whatever order the files are listed in.
- A file named on the command line is governed by its own folder's config, never by the folder the command runs from; several inputs start the search from the folder they share. Before, `scan ../target/sample.py` from a folder whose config disabled a rule applied that config to the file.
- A supported structured file that could not be parsed (a malformed MCP or agent settings file) is reported as not parsed, so its structured checks are known not to have run; before, it counted as scanned with no warning.

## [4.22.1] — 2026-11-24

From an adversarial audit of 4.22.0 (56 findings, each reproduced on invented projects): the fixes below close its
highest-ranked findings (the false passes and false resolutions in review, map, passport and config ratings), the
regression 4.22.0 shipped (a passphrase starting with `!`), and the main ways a scan left input or findings out
without counting them. Still open and planned next: a config in the caller's folder applying to a single named file,
nested repositories and submodules, unusual staged filenames, and the remaining report-wording items. Measured before release on the full scan of the same
1,840 repositories as 4.22.0, in locked-down containers: 139,379 findings became 139,422, almost all from `JH107`
reporting 49 weak-hash calls marked `usedforsecurity=False` at info (they used to be skipped) and 9 such multi-line
calls moving from major to info; the rest are single findings in files now read. Every report now carries what it
set aside: files not read as text in 1,323 repositories, files set aside by name in 1,048, findings over a cap in 635.

### Changed

- JH107 reports a hashlib MD5 or SHA-1 call that sets `usedforsecurity=False` at info severity because the caller explicitly declares a non-security use.

### Fixed

- An MCP config with more than 200 server definitions makes the map partial and says how many were not inventoried; before, the rest were dropped and coverage read complete. The password-hash explanation is kept in test code, documentation and text files, where a generic message used to replace it.
- Files set aside by name (lockfiles, minified libraries, generated code, maps) are counted by reason with sample paths. The name rule no longer reads any name ending in "lock" as a lockfile (`clock` is read), and it no longer drops folders such as `Build/` regardless of case: folders are left to the shared folder rule, which matches names exactly and lists what it skips.
- What a run sets aside now reaches every output, not only JSON and Markdown: SARIF (a note per item and `setAside` in the run's properties), the HTML report's header, the fix prompt (which no longer says it found nothing to fix when it held findings back), review (`review.set_aside`, with what the caps held back) and passport (`scope.set_aside` and a section in its Markdown). The HTML empty state no longer calls an empty result good news.
- The `--score` scorecard says how many files it read and lists what the run set aside; over zero files it says the score describes nothing. Before, it showed `quiet` and `pass` with no file count.
- A rating set by a config or a ruleset applies before the severity floor and the caps: a promotion to major shows at the default floor, a demotion counts below a higher floor, and a finding the config sets aside no longer takes the only display slot. An unknown severity in a config (`"majo"`) and a wrongly typed `ignore` are reported and ignored; before, the typo invented a rating that let a gate pass, and the type error stopped the scan.
- With `--baseline`, a finding that is gone is resolved only when its file was reviewed this time; in a file the review skipped or did not reach it is counted as not reassessed. Before, every missing finding was called resolved. The passport's search for supply-chain evidence uses the scan's folder rule, so a bill of materials in a hidden project folder counts and one inside a virtual environment named `env` does not.
- A file that could not be read (permission or another read error), a folder the scan could not enter, and binary or empty files are counted with the reason and sample paths; before, a project whose only source was unreadable looked empty and scored quiet. Text in UTF-16 or UTF-32 with a byte-order mark is read instead of being taken for binary.
- `review one` from the parent folder reviews the repository `one`, as `review .` inside it does; before, the relative path was looked up again inside the repository, no file was reviewed and the gate passed. With `--baseline`, occurrences of the same finding are numbered across the whole file in line order, so a second copy added on a new line is new while the original sits unchanged.
- In a review, the per-file and per-rule caps apply after findings are sorted into new, contextual and unchanged. A finding on a changed line is never capped, so an unchanged finding can no longer take the only slot and let a new one pass the gate. The review summary counts what the caps held back.
- A working-tree review before the first commit reads the files as they are, so an edit made after `git add` is reviewed and can fail the gate; `--staged` still reviews the staged copy. Before, it read the staged copy in both modes.
- A file the map reads but could not (over the size limit, or unreadable) now counts as considered and makes map coverage partial, naming the file, so the passport's coverage floor holds the release instead of passing. Before, the map counted only the files it read and called its coverage complete.
- A scan counts files skipped by `--exclude` and by the config's `ignore` globs, with sample paths for each. A file matched by both counts once and the report names both exclusions.
- A scan reads untracked files covered by git ignore rules, as a folder without git always did, and reports how many it read, with sample paths. A finding in such a file is at most minor and says the file is not committed, so a key kept in a git-ignored `.env` is not reported as a secret the repository carries. A file limit selects files in the same order in a repository and a plain folder.
- JH101 reports a passphrase that starts with `!` again (4.22.0 read `"!correct horse 7"` as a command that fetches a key). A command now needs a path or a known secret-fetching program. An authentication method name counts as a placeholder only inside a list of method names, so a single `("password", "md5")` pair stays a lead. The password-hash message no longer says nobody can sign in with the value: if the code compares a supplied password with it directly, the value is the password.

## [4.22.0] — 2026-11-23

Measured before release. The precision changes, against 4.21.1 in locked-down containers: on the agent-category
scan of the same 3,769 repositories, `JH703` reports 184 more runner grants in 114 repositories and `JH702` 177
fewer mentions that are not invocations; on the full scan of 1,840 repositories, 138,848 findings became 138,788
(`JH126` 70 fewer where markup is assigned a constant, `JH134` 20 fewer, and six template placeholders no longer
reported as `JH101`). The folder change, on the 1,149 of 4,000 sampled repositories with an `env`, `tmp`, `temp` or
hidden folder: 1,101 findings added in 101 repositories, among them 10 critical hard-coded secrets in 6 (an API key
in a note-app plugin's settings, a token in an auth folder, a password in `env/`) and 179 major. In two
repositories, 20 findings fell past the 200-per-rule cap; the report now counts them. The `JH101` change, on the
2,867 repositories of both sets: 34 critical findings in 7 repositories are now minor password hashes, and 9 critical
and 8 minor findings that were comments, key-fetching commands or truncated displays are no longer reported.

### Added

- `--ignore-ci` sets aside, by name, the eleven rules that read only CI configuration, so the rest of a report stands on its own without a path or category filter. JH708 stays.
- Every report says what the run held back. A **Set aside in this run** section (JSON `set_aside`) counts findings under the severity floor, hidden by inline ignore comments, set aside by name or by a config, or over a cap, and lists the folders and files not read, each with the switch that shows it. `--no-inline-ignore` reports what inline ignore comments would hide.

- Rule of Two findings record the files and lines of effective Claude Code grants. SBOM quality reports distinguish component producers and paired checksum evidence, and supply summaries include the full missing-element list.

### Changed

- A scan reads the same folders with or without git. Version control, dependencies, build output and caches are set aside and listed. Other folders are read, including hidden ones and the `.agent`, `.antigravity`, `.pi` and `.copilot` agent folders. An `env` folder is read unless it is a Python virtual environment. Before, a copy without `.git` skipped `env`, `tmp`, `temp` and every hidden folder outside a short list, so a credential in `src/env/` or an MCP server in `.antigravity/` could go unreported.
- A config file applies only to its own repository. The search stops at the git work-tree root, and a folder without git uses only its own config. A parent folder's config no longer filters another project. A config that sets findings aside says how many in the report.
- The lowest score band is called `quiet`, not `pristine`. It describes what these rules flagged, not the code.

- JH101 qualifies name-only credential leads. JH134 describes the operations and audience of a row policy and refers readers to table grants. JH702 distinguishes an approval option in an invocation from an unresolved mention.
- JH126 checks the whole markup assignment. JH201 reports an ignored error during a locally identified teardown at info severity.
- The scoring reference documents headline rounding, tie order and use in prioritizing review.

### Fixed

- JH101 reports a committed password hash (argon2, PBKDF2, crypt, LDAP `{SSHA}`) at minor severity, with a message saying it is a hash: nobody can sign in with it, but it can be guessed offline. An authentication method named as a value (`"password", "scram-sha-256"` in a `pg_hba.conf` comment) and a command that fetches a key (`'!python3 …/token.py'`) are no longer reported as secrets.

- Option names, display entries and inert approval-option mentions no longer mask adjacent executable or credential-bearing sites.
- Agent permission checks share runner recognition, apply deny and ask before allow, and combine settings within the captured scope. Explicit runner grants retain their severity alongside bypass mode.
- An unanchored allow glob (`"*"`, `"B*"`, `"mcp__*"`) is no longer read as a grant: Claude Code skips it and approves nothing. A glob still counts after a literal `mcp__<server>__` prefix. Gemini transport keys and Claude project-local MCP servers retain their client-specific meanings.
- SBOM quality assesses every declared component before display filtering. Hashes require a digest and algorithm together. Author and tool names need their own evidence. SPDX 3 resolves creation metadata, hashes and licences locally, and SWHIDs and format-specific producer fields count. The passport explains the SPDX 2 generation-context gap. Older minimum-element verdicts require reassessment.

## [4.21.1] — 2026-11-20

Measured before release: the agent-category scan of the same 3,769 repositories as 4.21.0, with 4.21.0 and
4.21.1 in locked-down containers. No finding was added or removed and no Rule of Two verdict changed; the evidence
of 131 runner `JH703` findings and 18 `JH715` findings is now structural. Every ruleset available loads as before.

### Fixed

- Evidence never carries a credential that shares the finding's line. In a one-line or minified settings or MCP file,
  4.21.0's `JH715` and runner `JH703` findings quoted the whole line, including the value of a neighbouring key such
  as `SSH_PASSPHRASE` or an `Authorization: ApiKey ...` header, in scan JSON and SARIF, the map and the passport.
  The redactor now masks the value of any key whose name contains a secret word with any prefix (passphrase and
  credential names included) and the credential after any Authorization scheme, which protects every rule; `JH715`
  and the runner `JH703` finding also give structural evidence (the server and its transport; the allow entry) instead
  of the line. Found in review.
- `JH715` reports only the documented SSE transport names; an unrecognised `type` value is no longer read as SSE.
  Its fix names the setting Claude Code and VS Code accept (`"type": "http"`).
- A settings file with a non-list `allow` (for example `"allow": true`) no longer stops the Rule of Two (`JH714`)
  from assessing the project's MCP servers.
- A Syft SBOM whose licence value is not text no longer stops the passport; the component counts as missing a
  licence. Licence candidates are judged one by one, so `NOASSERTION` beside `NONE` is not a licence.
- `JH715` is listed in the agent control inventory, and the passport schema describes the 2026 SBOM basis.

## [4.21.0] — 2026-11-20

Measured before release: 3,769 repositories (those with agent, MCP, skill or SBOM files, and a 600-repository
base sample) scanned in the agent category with 4.20.1 and 4.21.0 in locked-down containers; the 970 whose agent
findings changed, that hold an SBOM, or that are in the base sample also had map, passport and citizen passport
compared. New findings: `JH703` 131 in 121 repositories (runners pre-approved in Claude Code settings: node,
python, npx, sed, make, awk and others), `JH712` 11 in 7, `JH715` 18 in 9. The Rule of Two verdict became K3 in 12
repositories (8 had none, 4 were K4), and the exposure class rose in 12 (11 Moderate to Critical, 1 High to
Critical) and fell in none. The standard decision moved from pass to review in 45; no citizen decision changed, as
every affected repository was already blocked, but `P-AGT-001` is now a reason in 77. One of 24 SBOMs moved from met
to partial under the 2026 elements. The base sample did not change. A proposed rule for remote MCP servers with no
credentials in their configuration was measured and not shipped: nearly all of its 1,286 findings were servers that
sign the client in with OAuth when it connects, or public documentation servers.

### Added

- `JH715` (minor, agent): an MCP server on the HTTP+SSE transport, which the 2026-07-28 MCP specification deprecates
  with a 12-month offramp. Its held-open stream is a wider surface than the stateless core, and support will end.
  `streamable-http` and plain `http` servers are not reported.

### Changed

- A pre-approved runner is any command. `JH703` now reports a Claude Code `allow` entry such as `Bash(python:*)`,
  `Bash(awk:*)` or `Bash(make:*)`, and the Rule of Two (`JH714`) counts it as a way to act that runs without asking,
  as it already counted an unrestricted `Bash`. The runner list now includes awk, sed and make (each can run any
  command), so `JH712` (skills) and the Cursor CLI check also report them. A deny entry for the runner or for the
  whole shell cancels the grant; a grant narrowed to one command, such as `Bash(make test)`, is not reported.
- SBOM minimum elements now follow the 2026 CISA SBOM Minimum Elements (v2.1, 29 July 2026), which replace the 2021
  NTIA minimum elements. Component hash, license, tool name and generation context were reported as "draft" and are
  now required, component name is added, and supplier is reported as "component producer", the 2026 name. The new
  field `not_counted` lists the four elements that counting fields in the file cannot settle (author signature, SBOM
  version, tool version, data format version). `cisa_2025_draft_missing` is kept, always empty, for readers of
  earlier output. SPDX 2 has no field for generation context, so an SPDX 2 SBOM, including GitHub's dependency-graph
  export, no longer meets the minimum, and `require.sbom_minimum` fails for it; the reason names this.

## [4.20.1] — 2026-11-19

Measured before release: 1,840 repositories (1,240 targeted, 600 base) scanned with 4.20.0 and 4.20.1 in
locked-down containers. No exposure class and no standard or citizen decision changed. The corrected verified-export
condition did not fire in this corpus: it needs operator-verified evidence of an export, which a scan of a repository
alone does not produce.

### Fixed

- Map: a verified export of confidential or restricted data to an external destination (`X-CRIT-EGRESS`) is now
  found on any verified path, not only on the one path the map shows. Before, adding a shorter verified read to the
  same destination could change the path shown and lower the principal's class from Critical to Moderate, against
  the rule that more evidence never lowers a class. Found in review.

- The citizen brief's line for `P-OPS-001` no longer says there are no tests or CI when only one of them is missing:
  it now reads "Automated tests, CI or both were not found".

## [4.20.0] — 2026-11-18

### Added

- **Exposure v2: toxic combinations raise the exposure class** (`jankhunt.exposure.v2`). Beside the v1 conditions,
  each principal can now reach a level through a combination on that one principal, as strong as its weakest
  ingredient: `K1-OPEN-DESTRUCTION` (anyone can start it and it can change a production, critical or sensitive asset,
  Critical), `K2-OPEN-READ` (anyone can start it and it can read confidential or restricted data, High),
  `K3-TRIFECTA` and `K4-TRIFECTA-SUPERVISED` (an AI agent's Agents Rule of Two verdict, Critical and High). The map
  records who can start each n8n node (`entry`: an open webhook, form or public chat and mail or Telegram triggers are
  anyone; authentication or an IP allowlist is signed-in; a step after the trigger never lowers it) and each agent's
  Rule of Two verdict,
  so `map` and `passport` show the same class. The class never falls below v1's and stays monotone; an asset whose
  sensitivity, criticality and environment are not known never completes a combination.

- **AI code that switches a safety default off.** `JH106` reports `torch.load(..., weights_only=False)`: PyTorch's
  loader has read only tensors and plain values by default since 2.6, and `False` unpickles the checkpoint, so
  whoever made the file, or can change it, runs code when it loads (major; minor in tests). `JH160` reports
  LangChain's `allow_dangerous_code`, `allow_dangerous_requests` and `allow_dangerous_deserialization` set to
  `True`: the model runs Python it writes, sends requests to any address it chooses, or a saved index is unpickled.
  Both read Python's syntax tree: each call's own keyword set to the constant, not a nested call, a variable or an
  expression. A file that does not parse is read line by line, at low confidence.
- **Firebase Realtime Database test mode** (`JH134`): the rules the Firebase console writes for a database created
  in test mode, `".read": "now < <milliseconds>"`, which let anyone read or write until that date (major; the
  message gives the date and names every operation on the line). The rules are read over the whole file with `//`
  and `/* */` comments left out, so a rule spread over lines counts and a commented one does not. Emulator and test
  copies are left out, as for Firestore and Storage rules.
- **Google Apps Script manifests** (`appsscript.json`): a web app whose access is set to anyone, even without a
  Google sign-in (`JH161`, major; the message says when it runs as the account that deploys it), and the full Drive
  scope, which can see, edit and delete every file in the Drive (`JH162`, minor). A manifest shows the
  configuration, not that a deployment exists.
- **LiteLLM's default master key** (`JH163`, critical): `master_key` under `general_settings` in the proxy config,
  or the `LITELLM_MASTER_KEY` variable (a Compose or Kubernetes environment entry, an env file, a shell export, a
  Dockerfile `ENV`), whose whole value is `sk-1234`, the value in LiteLLM's own examples. Keys are case-sensitive,
  quoted and block values are read, and a longer value is not the default. The master key is the proxy's
  administrator credential. In an example, a template or test data it is minor.
- **`ACTIONS_ALLOW_UNSECURE_COMMANDS` set to true** in GitHub Actions (`JH433`, major): an entry of a workflow, job,
  step or composite action `env` mapping, or a write to `$GITHUB_ENV`, whose whole value the runner reads as true
  (`true` in any case with white space around it, a block scalar holding it, or `${{ true }}`). It turns the
  `set-env` and `add-path` workflow commands back on, so any step that prints text it does not control can change
  environment variables and `PATH` for the steps after it (CVE-2020-15228). A step that only prints the name does
  not count.
- **GPUStack before 2.2.0** (`JH434`, critical): a server image tag before 2.2 that is deployed (a Compose or
  Kubernetes `image:`, a Dockerfile `FROM`, or the image of a `docker` or `podman` `run`, `pull` or `create`
  command), for CVE-2026-102895, an authentication bypass on CISA's Known Exploited Vulnerabilities list. Other
  strings that mention the image do not count. `2.2.0rc` and `v2.2-dev` builds are not reported, because which of
  them carry the fix is not stated.
- **Seven more token formats in `JH101`**, from each vendor's documentation or gitleaks' default rules, and masked
  in every report like the others: Sentry (`sntryu_`, `sntrys_`), CircleCI (`CCIPAT_`, `CCIPRJ_`), Doppler
  (`dp.pt.`, `dp.st.`, `dp.ct.`, `dp.sa.`, `dp.scim.`, `dp.audit.`), Shippo live keys, Brevo (`xkeysib-`), Postman
  (`PMAK-`), and Telegram bot tokens as Telegram issues them today (`<bot id>:AA` and 33 characters, also inside an
  `api.telegram.org/bot` URL), reported anywhere without a Telegram name nearby. That shape is narrower than
  gitleaks' (5-16 digits, `A` and 34 characters, next to the word telegram); a value in the wider shape is masked
  but not reported. Shippo test-mode keys are not reported, as Stripe's are not. Mailchimp keys
  (`<32 hex>-us<n>`, no prefix of their own) are masked but not reported.

### Changed

- Decisions can change where a combination raises the class. In the citizen profile (`max_exposure` Moderate),
  `P-EXP-001` blocks from High up, including an agent with a certain supervised Rule of Two combination (K4), which
  `P-AGT-002` alone treats as review at most. In every profile `P-OWN-001` asks for an owner from High up, so a
  repository with no owner whose class rises to High or Critical moves from pass to review in the standard profile
  too.
- `JH714`: an open n8n trigger followed by a step that seems to check a header now counts as untrusted input, and
  the finding says so ("a later step may look like a check on who sent it; the export cannot show that it turns anyone
  away"): the export cannot
  show that the step turns anyone away. Before, such an agent was not reported at all.
- The n8n rules that follow an open trigger's data, and the Rule of Two, follow a disabled node's first output only,
  as n8n does, and a disabled AI node feeds none of its tools.
- Agent wording leads with the risk: the Agents Rule of Two finding, its passport line (`P-AGT-002`) and the K4
  exposure driver now say what the agent can do (read text anyone can write, reach private data and act on it), and
  for a supervised agent that a person approving each action is all that stands between a prompt injection and the
  data, instead of ending on "every acting step asks a person".
- The terminal no longer shows an empty scan in green: "no findings" is shown as a caution with its limit on the same
  line ("not proof of correctness"), as the Markdown output already said.
- The Agents Rule of Two reads an agent's settings files from the files collected for the map as well as from disk,
  so the map can judge agents in a Git snapshot too.

## [4.19.0] — 2026-11-17

### Added

- **Governance risks on the OWASP Citizen Development Top 10.** The passport's own rules now map to the OWASP risks
  they are instances of, so the passport names risks no scanner finding can show: CD-SEC-09 Asset Management
  Failures (no owner, no custodian, unclassified data) and CD-SEC-01 Blind Trust (no independent review, no tests).
  `assessment.owasp.decision_risks` and a markdown line; every one of the ten risks is now reachable from some rule.
  Orientation, not compliance.
- **Cursor's sandbox and hooks, and Claude Code plugin hooks.** `.cursor/sandbox.json` with the sandbox turned off
  (`JH710`), network open to every address or read-write paths reaching the home folder, the root or a parent folder
  (`JH709`); `.cursor/hooks.json` and a plugin's `hooks/hooks.json` hooks that run commands or send events to a URL
  for everyone who opens the repository or installs the plugin (`JH704`). A hook written into a workspace is how a
  2026 sandbox escape in Cursor ran commands on the host.

### Fixed

- Hook and helper evidence (`JH704`, including Claude Code project hooks) no longer shows a command's arguments,
  where credentials hide in too many shapes to mask reliably (`--token x`, `-uuser:pass`, `-H"Key: x"`,
  `NAME=x cmd`, `$(...)`): it shows the program name only when the command starts with a plain one, and otherwise
  says the command is not shown; a hook URL shows as its scheme and host only. The finding's line points at the full
  command.
- The "sensitive data and an external destination" exposure driver states the weaker of its two ends' evidence, not
  only the data source's.

## [4.18.2] — 2026-11-17

### Fixed

- `passport --base` includes previously missed agent-definition locations: Claude Code output styles
  (`.claude/output-styles/*.md`) and saved workflows (`.claude/workflows/*.js`), Gemini subagents
  (`.gemini/agents/*.md`), Codex agents (`.codex/agents/*.toml`) and command rules (`.codex/rules/*.rules`),
  Cline rules (`.cline/rules/*.md`, `*.markdown`, `*.txt`), and Kiro agents (`.kiro/agents/*.md`, `*.json`).
  Added, changed and removed definitions need review under `P-CAP-001`, including in nested projects and root
  skills. The new locations follow the vendors' file formats and direct-child discovery; Gemini's underscore
  templates, backup files and unsupported extensions do not create requests by those locations alone.
  Folder names match in any case (on macOS and Windows `.Claude/Output-Styles` is the folder the agent reads), as
  the existing definition folders already did; extensions follow each vendor's loader.
- A Cline skill named `test` is recognised as a live skill; fixture trees above agent folders and a skill's own
  tests remain excluded. No new options, rules, report fields or exit codes.

## [4.18.1] — 2026-11-16

### Fixed

- **A read-only Azure Storage download link in a WinGet installer manifest is no longer a critical leaked
  credential** (`JH101`). Enterprise WinGet repositories point `InstallerUrl` at an Azure Storage shared access
  signature (SAS) that only lets someone download the installer; all 16 leads in a real repository were these. In a
  plain WinGet installer manifest (every line one complete entry, so nothing can be a value spilling across lines;
  the required top-level keys `PackageIdentifier`, `PackageVersion`, `ManifestVersion` and `ManifestType: installer`),
  when the link is the whole `InstallerUrl` value at the top level or in an item of the top-level `Installers` list,
  `JH101` now reads the link's own parameters:
  - read-only, one file (`sp=r`, `sr=b`): **minor**, with the expiry in the message (anyone who can read the
    repository can download the file until then; rotate the storage key to revoke it);
  - read or list a whole container, share or directory, or a read-only account SAS: **major**;
  - any other permission (write, delete, create, tag, permissions), permissions kept in a stored policy, a host that
    is not Azure Storage, a repeated or encoded parameter that changes the meaning, anything else on the line (a
    comment): **critical**, as before.
- Everywhere else (scripts, code, other YAML and JSON) a SAS link stays critical, because a URL there can be extended
  or sit next to another secret. If one is a reviewed download link, suppress it inline with a reason
  (`# jankhunt42: ignore JH101 read-only download link`). The signature is never shown.
- Adversarially reviewed by a frontier AI model over six rounds; each round's bypasses (a second secret on the line,
  concatenation in code, code inside YAML, encoded or HTML-escaped parameters, comments, block scalars, tags, anchors,
  files merely named like a manifest, non-Azure hosts) are tests.

## [4.18.0] — 2026-11-14

An agent follows what its repository tells it: instruction files, skills and their scripts, commands, subagents and
settings. A change to any of them now needs approving like new access, so an approved app cannot drift.

### Added

- **The definition lock: `passport --base REF` lists every agent definition a change adds, edits or removes** as a
  concrete `agent` request (`load`) that IT approves: instruction files (`AGENTS.md`, `AGENTS.override.md`,
  `CLAUDE.md`, rules and Copilot instructions, Claude Code `.claude/rules/`), each skill's `SKILL.md` and every
  other file in its folder (a root `SKILL.md` makes the whole repository the skill), Claude Code, Gemini and
  OpenCode commands and subagents, GitHub Copilot agent profiles, and agent settings (`.claude/settings.json`,
  `.codex/config.toml`, `.cursor/cli.json`, `.gemini/settings.json`, `opencode.json(c)`, managed settings).
  - The list is read from both commits' Git trees, so binary files and folders the scanner skips are covered,
    and files are compared by their exact content (Git's object id): nothing is redacted or normalised, so a
    rotated credential or a trailing space counts. No content or digest of it appears in the report: only the
    kind, the full path's display form and `added`, `changed` or `removed`.
  - Test data is left out only when the folders above a definition are a test tree, or inside a skill's own
    tests; a skill or command named `test` is locked like any other.
  - They count towards `P-CAP-001`, and an approval record can approve them; the record is bound to the head, so
    a later edit needs approving again. See `references/change-review.md`.
- Adversarially reviewed before release by a frontier AI model: seven ways round the first design (redaction and whitespace
  normalisation hid code changes, root skills, skipped and binary files, test-named definitions, missing
  locations, truncated paths as identity), all fixed here with a test and a mutant each.
- `JH712` (a skill that pre-approves any shell command) and `JH713` (an API key in an agent sandbox template) are
  agent controls in the `--base` comparison, like `JH701`-`JH711`.

## [4.17.0] — 2026-11-14

The agent tools changed their settings faster than the rules that read them. This release brings the agent workspace
checks up to the vendors' documentation as of 2026-11-13, and reports each setting only in the file it takes effect
from.

### Added

- **Cursor CLI project permissions (`.cursor/cli.json`).** `JH703` reports `permissions.allow` entries that
  pre-approve any command (`Shell(bash)`, `Shell(python:*)` and other programs that run what follows them), every
  tool of every MCP server (`Mcp(*:*)`), and any address (`WebFetch(*)`, minor). A matching `deny` entry wins.
  `JH714` counts `Mcp(server:tool)` entries as approvals for the servers in `.cursor/mcp.json`.
- **Claude Code managed settings** (`managed-settings.json`, `managed-settings.d/*.json`) are read as agent
  configuration, for the repository an administrator keeps them in. Every key applies there: `JH703` reports
  `defaultMode: bypassPermissions` and `skipDangerousModePermissionPrompt`; `JH709` reports
  `sandbox.filesystem.disabled`, `sandbox.allowNestedUserNamespaces` and `sandbox.allowAppleEvents`; `JH710` reports
  `sandbox.credentials.allowPlaintextInject`.
- **`JH710` reads Claude Code settings**: `sandbox.network.httpProxyPort` or `socksProxyPort` (the program on that
  port, not the allowed domains, decides what sandboxed commands reach) and `sandbox.enableWeakerNetworkIsolation`
  (minor).
- **`JH709`, Claude Code**: `sandbox.filesystem.allowRead` and `permissions.additionalDirectories` on home, root or
  credential paths, and `sandbox.network.allowLocalBinding` (minor).
- **`JH709`, Codex**: the network proxy's `dangerously_allow_all_unix_sockets`,
  `dangerously_allow_non_loopback_proxy`, `allow_local_binding` (minor), and a container engine socket allowed in
  `unix_sockets`, in `[features.network_proxy]` and in a permission profile's network table.
- **`JH704`, Claude Code plugins**: a project that registers a plugin marketplace (`extraKnownMarketplaces`) and
  turns plugins on from it (`enabledPlugins`) for everyone who trusts the repository (minor); a marketplace fetched
  over plain HTTP (major); the `headersHelper` of an https `url` marketplace, which runs a command (minor). One finding per file names the marketplaces. A marketplace inside the
  repository (`directory`, `file`) is not reported.
- `JH703`: `skipDangerousModePermissionPrompt` in a committed `.claude/settings.local.json`.
- `references/citizen.md`: which Claude Code file each setting counts in, and what the agent rules do not read yet.

### Changed

- **`JH703`: `defaultMode: bypassPermissions` in a repository's own Claude Code settings is now minor** (it was
  major). Claude Code has ignored it there since 2.1.257 (September 2026); the finding stays as a note for people on
  older versions, and no longer counts towards `P-AGT-001`, so it no longer blocks a citizen passport by itself. In
  managed settings it is major.
- `JH704` returns its findings for a file most serious first. The scan keeps five findings per file and rule, so a
  file with many hooks now keeps a rerouted API or a plain-HTTP marketplace ahead of them.
- `JH714` drops a Cursor MCP server, or its acting tools, that `.cursor/cli.json` denies.

### Fixed

- **Every finding's message is redacted like its evidence.** A check's message can quote the repository (a path, a
  host, a socket, a profile or marketplace name); a token written there appeared in JSON, Markdown, SARIF and HTML
  reports. This also closes two cases present in 4.16.0: a Claude Code `allowUnixSockets` path and a Codex
  permission profile name. Quoted text is redacted before it is shortened: a token cut short by a length limit is
  no longer recognised, and its first characters were shown in Power Platform, Supabase and hook findings (also in
  4.16.0). A finding's extra data in JSON (a workflow job name, for one) is redacted too. OpenShell network rule names, dev container
  arguments and n8n agent names are redacted before they are shortened as well (also in 4.16.0).
- **Codex `config.toml`: a quoted key with dots in it is one key, not a table path.** `["features.network_proxy"]`
  or `[permissions."demo.network"]` no longer counts as the network table, and the allowlist checks (`"*" =
  "allow"`) count only in the tables Codex reads, where 4.16.0 matched any table ending in `network.domains`
  (the desktop app's `application.network`, which belongs to `requirements.toml`, among them). Lines under an array
  table or inside a multi-line string (escaped quotes included) are not read as settings. On Python 3.11 and later
  each Codex sandbox setting is also confirmed with Python's TOML parser: it counts only where Codex would read it,
  with the value Codex reads there, and nothing in a file that is not valid TOML counts (Codex does not start with
  one).

### Not reported, on purpose

- Settings Claude Code ignores in a repository's own files: `sandbox.network.strictAllowlist`,
  `sandbox.network.tlsTerminate`, `autoMode`, `skipAutoPermissionPrompt`, and the managed-only keys above. A
  subagent file's `permissionMode: bypassPermissions` applies only when the main conversation is already in that mode.
- `sandbox.ignoreViolations`: its values are literal substrings, so no entry silences everything.
- Codex network keys outside `[features.network_proxy]` and `[permissions.<name>.network]`, which Codex does not read.
- A Cursor `Shell(...)` entry with arguments (`Shell(python:--version)`), or one a `deny` entry covers.

Adversarially reviewed before release by a frontier AI model: eight findings, then eight more over four re-checks, all fixed here, each with a test.

## [4.16.0] — 2026-11-07

An AI agent that reads text anyone can write, reaches private data and can act is one prompt injection away from
leaking that data: Simon Willison's "lethal trifecta", Meta's "Agents Rule of Two". jankhunt42 now finds those agents
in the configuration a repository commits, and the passport decides on them.

### Added

- **`JH714` AI agent holds untrusted input, private data and a way to act.** For each agent (an MCP client
  configuration with the Claude Code or VS Code settings beside it, or an n8n AI Agent node with its triggers and
  tools), whether it holds [A] untrusted input, [B] sensitive data and [C] a way to act, and whether a person approves
  the steps that act. All three with something acting unapproved (K3) is critical, or major when part of it is only
  possible (which repositories a GitHub token reaches); all three with every acting step approved (K4) is minor. The
  message names the servers, tools and settings behind each part.
  - What servers and tools give comes from their own documentation: the reference MCP servers (GitHub, GitLab, Fetch,
    browsers, search, Slack, PostgreSQL, SQLite, Redis, Google Drive, Sentry, Git, Filesystem by the folders it is
    given), vendor servers (Supabase, Neon, Linear, Atlassian, Notion, Stripe, Resend, Auth0, Context7, Firecrawl,
    Tavily, Exa, Chrome DevTools, Reddit) and n8n tool nodes by their fixed operation. An unknown server counts for
    nothing and is listed.
  - Approvals: Claude Code `bypassPermissions`, `allow` entries (`WebFetch` for any address, broad `Bash`,
    `mcp__<server>[__<tool>]`), `deny` entries (which win, including every acting tool of a server with documented
    tools) and `disabledMcpjsonServers`; `autoApprove` and `alwaysAllow` lists (only acting tools count); VS Code
    `chat.tools.autoApprove`; Codex `approval_policy = "never"`; n8n human review nodes (`<service>HitlTool`).
  - Read-only modes: GitHub `--read-only`, `GITHUB_READ_ONLY=1`, the `/readonly` remote and `X-MCP-Readonly`;
    Supabase and Neon `--read-only` or `read_only=true`.
- **`P-AGT-002` Agents Rule of Two.** A K3 agent takes the rule's action (review; block in the citizen profile); a K4
  agent is review at most, since its approvals are all that stands between an injection and the data. A K4 resting on
  a 'possible' is reported by the scan for information and left out of the passport. The passport lists the agents
  (`agent_rule_of_two`, also in HTML), the citizen brief explains it in plain words, and `JH714` counts here, not in
  `P-AGT-001`.
- `references/impact-model.md`: the impact maths in one place (evidence tiers and max-min reach, the exposure class,
  the Rule of Two, and the adopted `jankhunt.impact.v2` design for the next releases).

### Fixed

- README and `references/passport.md` no longer describe `passport --verify` and the `tool-verified` state, removed
  in 4.6.0.

## [4.15.0] — 2026-11-07

A development configuration often holds the production connection string, and a production one sometimes points at
a test system. The passport now reports where non-production and production meet.

### Added

- **`P-ENV-001` Non-production meets production.** A non-production configuration file (`.env.local`,
  `.env.development`, `appsettings.Development.json`, `docker-compose.dev.yml`, a `staging/` or `dev/` folder) whose
  connection reaches a production asset; a production configuration (`.env.production`, a `prod/` folder) that reaches
  a non-production system, such as a payment provider's sandbox; or an edge between components the map places in
  different known environments. Review; block in the citizen profile. Only configuration files count (not code such
  as `dev_server.py`), and only when a word in the name names one environment (`dev-portal/`, `live_chat.json` and
  `live-test.json` do not). Unknown environments, local services and test code never count, and a development
  configuration may call a third party's production API.
- The passport's `environment_crossings` section (direction, component or file, asset, file and line, evidence state)
  in JSON, Markdown and HTML; `--redact` replaces names and paths.

### Fixed

- The citizen brief gives P-ENV-001 and P-RUN-003 (new in 4.14.0) plain words, as for every other rule, instead of
  the rule's technical title; a test now keeps every passport rule covered.

## [4.14.0] — 2026-11-06

A sandbox policy says what an agent may reach; the sandbox's own log says what it tried. The passport now reads that
log and compares it with what the repository declares.

### Added

- **`passport --sandbox-log PATH`** (repeatable, at most 8 files outside the repository): OpenShell's OCSF JSON export
  (Network Activity, and HTTP Activity records that state an outcome; plain JSONL or `OCSF-JSON` stderr lines) and
  Agent Substrate's egress gateway log. Each connection is compared with the repository's map, the hosts its emitted fence would allow (public
  endpoints, package registries), its committed sandbox policies, and the operator's network ceiling. The passport's
  `sandbox_log` section lists undeclared destinations (allowed or blocked, with the process or actor), blocked
  destinations the repository needs, and what each log cannot show. JSON, Markdown, HTML and `--redact`.
- **`P-RUN-003`**: an agent sandbox's log shows a connection to a destination the repository does not declare. Review;
  block in the citizen profile. A log is not bound to a tree and is collected best-effort, so it only adds outcomes.
- `--sandbox-network-ceiling` works with `--sandbox-log`.

## [4.13.0] — 2026-11-06

Agent Substrate runs AI agents in sandboxes on Kubernetes, with an egress gateway that can put an API key into the
agent's requests so the key never enters the sandbox. Its own Claude Code demo rendered the key into the agent's
template instead. jankhunt42 now reads Substrate manifests and writes Substrate egress policies.

### Added

- **`JH713` Agent sandbox template holds an API key** (major, `agent`). An Agent Substrate actor template
  (`kubectl ate create actor-template`, also `*.yaml.tmpl`) whose credential-named env var is a literal or a `${VAR}`
  substitution. The agent, any command a prompt injection makes it run, and the actor's memory snapshots then hold
  the key. Placeholders, dummies (`crsr_000…`), file paths and URLs without credentials are not reported; the value
  is never shown. Minor in test data. OWASP `CD-SEC-04`, `CD-SEC-07`, `ASI03`.
- **`JH709` and `JH710` read Substrate egress policies** (an EgressPolicy's `rules:`, or a template's
  `goldenEgressPolicy`). `JH709`: a rule for `"*"`, every name under a top-level domain, or every tenant of a shared
  domain, and (minor) `tlsPassthrough` on every port. `JH710`: `tlsPassthrough` to an API the agent signs in to
  (Anthropic, OpenAI, Azure OpenAI, Gemini and others), where the gateway cannot inject the key, and `replaceHeaders`
  on a cleartext `http` rule (minor when every host is a `.svc` or `.cluster.local` name).
- **`passport --emit-sandbox-policy substrate`** writes an EgressPolicy from what the code reaches. The AI APIs the
  gateway can sign requests to (Anthropic, OpenAI, Gemini, Mistral, Groq, OpenRouter) get an `https` rule that injects
  the key from a Secret; other APIs that need a key get an `https` rule; plain HTTP hosts an `http` rule; everything
  else is `tlsPassthrough` on its port, which the gateway does not decrypt. Databases and brokers are left out with the reason. Works with
  `--sandbox-network-ceiling`.
- **A committed Substrate egress policy is a declared boundary** in `map` and `passport` (`egress`), like the Claude
  Code, Codex and OpenShell policies.

### Fixed

- **A project kept under a folder named `out`, `build`, `dist`, `target`, `vendor` or `venv` is scanned.** Build-output
  folders were skipped wherever they appeared in the absolute path, so such a project scanned no files and said so only
  as `files: 0`. They are now skipped only inside the scan root.

Policies kept only in Substrate's database, or built in code (as most platforms embedding Substrate do), are out of
reach of a repository scan.

## [4.12.0] — 2026-11-06

Agent skills are installed from public directories into the projects citizen developers build, and a skill can switch
off the prompt that would otherwise stop a command.

### Added

- **`JH712` Agent skill pre-approves any shell command** (major, `agent`). `allowed-tools` in a skill's `SKILL.md`,
  or in a Claude Code command file (`.claude/commands/*.md`, which takes the same frontmatter), that names bare
  `Bash`, `Bash(*)`, or a shell or interpreter followed only by a wildcard (`Bash(python3:*)`, `Bash(sh -c *)`,
  `Bash(npx:*)`). Claude Code then runs any shell command without asking during the turn that invokes the skill, so a
  prompt injection in anything the agent reads in that turn can run commands with the user's access. Narrow entries
  (`Bash(git status *)`, a skill's own script) are not reported. All three YAML forms are read: a space- or
  comma-separated string, a flow list and a block list. Minor in test data. OWASP `CD-SEC-07`, `ASI02`, `ASI05`.

## [4.11.0] — 2026-11-06

Findings now come with what a citizen developer needs to act on them: a prompt to paste into their coding agent, and
the OWASP risk each one is an instance of, for the IT and security approvers who work from those lists.

### Added

- **Fix prompts.** Each finding in `scan --json` carries `prompt`: the file and line, what is wrong, what to change,
  and the check to rerun (`jankhunt42 scan . --rule JHxxx`). It forbids silencing the finding instead of fixing it,
  never includes the evidence (so never a secret's value), and for a secret says to move and rotate it. Names from
  the project are quoted, invisible characters shown, and the agent told to treat them as data.
- **`scan --prompt`** prints one prompt for all findings, most serious first (20 at most). The Markdown and HTML
  reports end with it; the HTML report also has a copyable prompt on every finding, and the terminal view points to
  `--prompt`.
- **OWASP risks per rule.** Every scanner rule names the OWASP Top 10 Risks for Citizen Development (`CD-SEC-01` to
  `CD-SEC-10`) and OWASP Top 10 for Agentic Applications 2026 (`ASI01` to `ASI10`) risks its findings are an instance
  of: an OWASP column in `jankhunt42 rules` and `owasp` in `rules --json`, `owasp` on each finding in `scan --json`, the
  IDs among each rule's SARIF tags, a line per finding in Markdown and HTML, and `assessment.owasp` with a "Risks by
  OWASP category" line in the passport. Orientation, not compliance; five reliability rules with no clear fit carry
  none.

## [4.10.0] — 2026-11-06

n8n workflows get the checks Power Automate flows already had, in n8n's own shapes: who can start a workflow, and what
its data can reach. The reader also accepts the older exports n8n itself still imports. The catalog has 108 rules.

### Added

- **JH156: n8n workflow starts from a trigger open to anyone** (major). A Webhook with authentication None and no IP
  allow-list, a public Chat Trigger with no authentication, or a Form Trigger with none (minor: a form is often meant
  to be public).
- **JH157: n8n runs a shell command built from workflow data** (major). An Execute Command or SSH node, or an AI
  agent's command tool, whose command reads workflow data or text the AI writes (`$fromAI`). Critical when an open
  trigger's data reaches it, along the connections or through the agent the tool is plugged into.
- **JH158: n8n SQL query built from workflow data** (major). A Postgres, MySQL or Microsoft SQL query, or an AI
  agent's database tool, with values spliced in, or the whole query taken from data or the AI. Critical when an open
  trigger's data reaches it; minor when every value escapes its quotes by hand. Query Parameters are not reported.
- **JH159: n8n workflow sends personal data to an AI model** (major). Personal fields read into an AI agent, chain,
  model node or an HTTP request to an AI API, unless read from a redaction step or a Guardrails node, or the model
  is local.
- Values that are not workflow data are not reported: `$env`, `$vars`, `$now`, another node's settings, and Set node
  fields the author typed in.
- A trigger whose first step checks a request header (a Code node that throws or verifies a signature, or an If,
  Switch or Filter on a header) is reported as minor and does not make what follows critical. A whole command or
  query written by a Code node names that node, at medium confidence.

### Changed

- **Older n8n exports are read**, as n8n itself imports them: nodes without IDs (identified by name), credentials
  given by name only (one map identity per name), and outputs written as `null`. On three public template collections
  this took the workflows read from 747 to 1,161 of 2,629; the rest are not what n8n writes.
- **An n8n export the reader rejects is reported** under the scan's warnings ("n8n workflow the reader rejects (...),
  not checked") instead of being skipped silently.

## [4.9.0] — 2026-11-04

A Supabase project's migrations are read together, as the database they build, instead of one file at a time. Missing
row-level security was the most common weakness in published scans of vibe-coded apps, and Supabase's 2026 grant
change means the migrations can now say which tables are actually served. The catalog has 104 rules.

### Added

- **Supabase migrations as one database.** `supabase/migrations/*.sql` are replayed in name order: tables, renames,
  drops, row-level security turned on or off (also inside a `DO` block), grants and revokes to `anon`, `authenticated`
  and `PUBLIC` (`on all tables in schema`, `alter default privileges`), policies and views. The served schemas come
  from `supabase/config.toml`.
- **JH134** reports a served table that the migrations leave without row-level security: critical when it is granted
  to `anon`, major when only to `authenticated`, and a medium-confidence major when nothing grants it. It notes any
  policies that are not enforced.
- **JH154: Supabase policy trusts metadata users can change** (major). A policy that decides access from
  `user_metadata`, which every signed-in user can set for themselves.
- **JH155: Supabase view bypasses row-level security** (major; critical for a view of `auth.users`). A view in a
  served schema without `security_invoker`, or a materialized view, over tables protected by row-level security.

### Changed

- Inside a Supabase migration folder, JH134 no longer reports a grant to `anon` on its own line. With row-level
  security it is how Supabase serves a table, and a table without it is now reported where it is created.

## [4.8.0] — 2026-11-04

Copilot Studio agents are now read past their sign-in setting: their topics, tools and instructions. The new rules
follow Microsoft's own list of the agent misconfigurations it finds most (February 2026), checked in the export before
it is imported rather than in a live tenant. The catalog has 102 rules.

### Added

- **Agent components.** `botcomponents/<schema>/data` in a solution export, zipped or unpacked, and an agent cloned
  with the Copilot Studio extension for VS Code (`settings.mcs.yml`, `agent.mcs.yml`, `topics/` and `actions/`).
- **JH150: Copilot Studio tool runs with the maker's credentials** (major; critical when the agent needs no sign-in).
  A connector, flow or MCP server tool, or a topic's connector step, set to Maker-provided credentials lets everyone
  who chats with the agent act with the maker's own access.
- **JH151: Copilot Studio HTTP request is unencrypted or bypasses a connector** (major; minor around a connector). A
  topic's HTTP request over plain HTTP or to a port other than 443, or to a Microsoft service that has a connector,
  outside the data policies that govern it.
- **JH152: Copilot Studio agent has no instructions for generative orchestration** (minor).
- **JH153: Copilot Studio agent emails whoever the AI chooses** (major). An email tool whose recipient the AI fills
  in can be steered by injected instructions to mail conversation data anywhere.
- JH101 reads a topic's HTTP request headers: an API key typed in plain or as a Power Fx text is a hardcoded secret,
  and its value is never shown. JH148 reads `authenticationMode: None` in `settings.mcs.yml`.

## [4.7.0] — 2026-11-04

The Power Platform reader now covers what citizen developers ship besides flows: canvas apps, Copilot Studio agents
and environment variables, from solution exports zipped or unpacked. The catalog has 98 rules.

### Added

- **Canvas apps.** An `.msapp` committed on its own, or `CanvasApps/<name>.msapp` inside a solution zip (opened one
  level deep, within the zip's limits), is read. Its Power Fx source (`Src/*.pa.yaml`) is read as written. An app
  saved before that format is read from `Controls/*.json` and `Components/*.json` as a formula listing,
  `<control>.<property>: =<formula>`, so a `Set(gblApiKey, "...")` hidden in an app is a `JH101` finding. Findings
  name the member: `solutions/Contoso.zip!/CanvasApps/app.msapp!/Src/Screen1.pa.yaml`.
- **JH148: Copilot Studio agent needs no sign-in** (major). An agent exported with `authenticationmode` 1 ("No
  authentication") answers anyone who can reach it, and its connector actions run with the maker's connections.
- **JH149: Power Platform environment variable holds a secret as plain text** (major; critical when the export
  carries the value). A variable named for a secret whose type is Text, not Secret, is stored and exported in plain
  text. A default or current value that could be the secret makes it critical; the value is never shown.
- Apps that are not readable zips, too many canvas apps (more than 32 per solution) and oversized apps (more than
  16 MB, or a screen over 16 MB) are listed as "not read" warnings in every report format.

### Fixed

- JH101 no longer takes an upper-case prefix ending in a colon for a secret: `{token: "NAMESPACE:"}`, the Azure
  DevOps security namespace that the CoE Starter Kit's ALM Accelerator passes in a canvas app formula. A token
  after the prefix (`"HASH:<token>"`) is still reported.

## [4.6.0] — 2026-11-04

jankhunt42 is pared down to its core: software that citizen developers and their AI agents build, what is broken
in it, what it can reach, whether it can ship, and the opt-in sandbox. Everything else is removed. Each removed
command name exits 2 and says where to go instead. This release removes commands, options, rules and JSON keys,
so scripts that used them need changing; it stays in the 4.x line by choice.

### Removed

- `supply-chain` (SBOM, attestation and JFrog evidence inspection, and the `--verify` plan runner). `passport` still
  records the SBOM and provenance files a repository carries; verify attestations with `gh attestation verify` or
  `cosign verify-attestation`. `review` no longer reads supply-chain evidence, and its `--no-supply-chain`,
  `--no-supply-chain-discovery`, `--sbom`, `--attestation`, `--jfrog-evidence` and `--require-*` options are gone,
  as are `passport --verify/--online` and `templates/verify.schema.json`.
- `triage` (log triage) and `doctor` (host diagnostics), left from jankhunt42's debugging days, with
  `references/method.md`, `references/playbooks.md`, `references/toolbox.md` and `templates/report.md`.
- `scan --cve` and rule JH901: dependency advisories are better served by Dependabot, osv-scanner or a registry's
  audit. jankhunt42 now never reaches a network except through `sandbox --fetch`.
- `scan --calibrate` (it wrote a ledger into the scanned repository) and `scan --since` (`review --base` scores
  new code).
- `map --drift`, `--what-if`, `--mermaid` and `--csv`. `map --base` still shows what a change newly reaches.
- The hidden 4.0 names `detonate` and `passport --detonation`.
- 16 style and hygiene rules: JH202 (broad catch), JH203 (TODO marker), JH205 (commented-out code), JH206 (mutable
  default argument), JH207 (comparison to None), JH301 (long function), JH302 (deep nesting), JH303 (long line),
  JH304 (large file), JH305 (duplicated block), JH307 (wildcard import), JH308 (dead branch), JH315 (assert in
  production code), JH413 (deprecated Kubernetes apiVersion), JH503 (sleep in test) and JH601 (broken relative
  link). Under 4.5.0 they made up 65% of all findings on 233 real repositories (11,628 of 17,832, all but 9 of
  them minor), and none of them said what the software could hurt. Linters do this job better. The catalog has 96 rules.
- Scan JSON keys `calibration`, `summary.cve` and `summary.cve_packages`; the rule catalog's `dynamic` flag; review
  JSON `supply_chain`.

### Changed

- Jank Score 3.0: three dimensions, security (0.45), reliability (0.35) and tests (0.20). The maintainability
  dimension is gone, JH306 (suppression comment) counts as reliability, and a site rule's own category counts as
  reliability. Headline scores move a little: the demo fixture goes from 67 to 69.
- `agent-fuzz` still works but is no longer listed in the main help, until a runner ships.
- `SKILL.md` routes only the three questions, the citizen profile and the sandbox (164 lines, down from 199).

## [4.5.0] — 2026-11-03

### Added

- Power Platform reader: `scan` reads Power Automate cloud flows from solution exports (`.zip` with
  `Workflows/*.json`) and flow packages (`Microsoft.Flow/flows/<id>/definition.json`), zipped or unpacked. A flow
  inside a zip is reported as `<zip>!/<member>`, and every rule reads it, so a literal secret in a zipped flow is a
  JH101 finding. Zips are opened within fixed size, entry and compression limits; what is not read is listed in
  the report's warnings. Nothing is run, resolved or fetched. See `references/powerplatform.md`.
- JH144 (major): a flow's HTTP trigger set to Anyone, so whoever has the URL starts it without signing in; a minor
  lead when the export does not record who may call it.
- JH145: an Azure Key Vault secret read without Secure outputs (major), or an HTTP action sending a credential
  without Secure inputs (minor), so the value is shown in run history.
- JH146 (minor): a connector that can connect a personal account (Gmail, Outlook.com, personal OneDrive, Dropbox,
  Google).
- JH147 (major): personal fields sent to an AI service from a flow (AI Builder prompts, AI connectors, AI APIs) with
  no visible redaction. A field counts as redacted only when it is read from a step named for redaction.
- JH101 finds secrets as canvas apps (Power Fx) and similar code write them: `Set(gblApiKey, "...")`,
  `Set(gblAuthToken, "Bearer ...")`, `txtPassword.Text = "..."`, a literal beside `"clientSecret"`, `"Bearer " &
  "..."`, and credentials in a URL's query string (`?sig=`, `token=`, `secret=`, `api_key=`). PostgREST filters
  (`?key=eq.value`), Firebase Storage download tokens, anon JWTs passed as values, and template expressions are not
  reported. All are masked in every output.
- What a zip could not read is listed in every report format: JSON `warnings`, a "Not read" note in Markdown, HTML
  and the terminal, and a SARIF tool execution notification.

Measured on public Power Platform samples (PnP Power Automate and Power Apps samples, Microsoft's CoE Starter Kit and
PowerApps-Samples): a literal Azure AD client secret in a sample flow (in its zip and its unpacked copy), a contact's
full name sent to a GPT prompt through AI Builder, and CoE Graph calls that send a client secret without Secure
inputs. On a held-out synthetic corpus of 40 flows generated by a local AI model (20 problems, 20 lookalikes), 4.4.3
finds none and 4.5.0 finds all 20 with no false positives; the corpus followed a format brief, so it does not test
unknown export variants. On 101 labelled Power Fx snippets, JH101 finds 39 of 56 credentials (4.4.3: 19) and flags 1
of 45 safe snippets. On 252 real repositories, 4.5.0 adds 6 findings (3 critical: a SAS signature in test code and a
function secret in two front-end files; 3 minor test fixtures) and drops 1 (a Supabase anon key in a SQL migration,
public by design). A frontier AI model reviewed the reader adversarially twice; every finding was fixed before
release.

## [4.4.3] — 2026-11-03

### Fixed

- JH101 (hardcoded secret) now finds credentials in the naming styles of C#,
  TypeScript, Java and Go, which it missed before:
  - camelCase and PascalCase names ending in a credential word (`dbPassword`,
    `SmtpPwd`, `ClientSecret`, `apiToken: string`, `dbPassword :=`), including
    C# properties (`AdminPassword { get; init; } = "..."`) and fields with a
    leading underscore (`_smtpPassword = "..."`);
  - a literal password passed to `NetworkCredential` or Java's
    `PasswordAuthentication`;
  - a literal token sent as a request header (`AuthenticationHeaderValue("Bearer", "...")`,
    or a header named for a secret, token or API key);
  - a literal `Authorization` header value (`{ Authorization: "Bearer ..." }`,
    `.Add("Authorization", "Basic ...")`), or the whole header in one string
    (`"Authorization: Bearer ..."`). A bearer token must be at least 12
    characters with two digits, so a test double's `session-1` is not reported.
    A `Basic` value must decode to `user:password`. An anon JWT sent this way is
    public by design and is not reported;
  - keys named for what they unlock or sign (`AdminKey`, `masterKey`,
    `JwtSigningKey`, `WebhookHmacKey`, `LICENSE_KEY`, `ADMIN_KEY`). A bare
    `...Key` (a cache, partition or storage key) is still not a secret;
  - an Azure Storage `AccountKey=` or Service Bus/Event Hubs `SharedAccessKey=`
    in a connection string. The storage emulator's published key is not
    reported;
  - a password in a DSN: Go's `user:pass@tcp(host:3306)/db`, and database URLs
    (`postgres://user:pass@host`, also MySQL, MongoDB, Redis, AMQP and SQL
    Server). A DSN for a database on this machine or in a local container is
    reported as minor, and not at all in a guide or a `.env.example`.

  The match is case-sensitive on the credential word, so names such as
  `bypassMode`, `tokenCount` and `PasswordResetPath` are not reported. As
  before, test code is reported as minor, and values that name themselves
  test, example or placeholder values are not reported. Those values are now
  matched in any letter case (`ViewerTest1!`).
- These values are masked in every report format, like the existing secret
  shapes.
- JH135 (endpoint without authorization) no longer misses two kinds of
  unprotected endpoint that 4.4.2 let through. Both were found in review:
  - A handler that returns `Unauthorized`/`Forbid`/`Challenge` counts as
    authorization only when that check is about the caller (the user, a role or
    claim, a signature, a key or a token). A check that a record exists no
    longer hides the write after it.
  - A `register` or `login` route is public only when it is not nested under
    an admin path or a route parameter. For example,
    `/api/tenants/{id}/admins/register` is checked.
- JH138 (plain-HTTP listener) reads `Run(url)` only on the web application
  (built with `Build()` or `WebApplication.Create`, or named `app`), not on
  other objects that have a `Run` method.
- JH138 no longer lets `UseHttpsRedirection()` hide a cleartext listener when
  nothing in the project gives the redirect an HTTPS port. Without one, the
  middleware logs a warning and serves the request over HTTP. A port counts
  when the project sets an HTTPS URL or endpoint, `UseHttps()`, `HttpsPort`,
  an `https_port` setting, or `ASPNETCORE_HTTPS_PORTS`/an HTTPS
  `ASPNETCORE_URLS` in a Dockerfile, compose file or manifest. Development
  settings and `launchSettings.json` do not count. The finding says why. Found
  in review.
- JH141 (personal data sent to an AI API) follows a payload's fields from where
  it is built to the AI call, in the same handler:
  - `payload.Email = req.Email` after construction is now found;
  - a field cleared before the call (`= null`, `""`, `string.Empty`, or a
    redactor) is no longer reported, unless it is set again;
  - items added to a payload's collection (`payload.Messages.Add(...)`) and a
    prompt string built from personal fields are read;
  - a same-named local or parameter in another handler is no longer mistaken
    for the argument;
  - a local the payload reads is followed too, two levels deep (a
    `StringBuilder` filled with personal fields, then `prompt = sb.ToString()`);
  - an AI SDK client injected by type (`ChatClient`, `OpenAIClient`,
    `AzureOpenAIClient`, `AnthropicClient`, `IChatClient`) is recognised, not
    only typed `HttpClient`s;
  - national ID, passport number and postal address fields count as personal
    data.

  A field cleared under a condition or in a loop still counts as personal data:
  the check cannot prove every path clears it. An unknown helper
  (`Normalize(req.Email)`) is not taken as redaction, and a prompt built inside
  a helper method is not followed. It is tested against 16 review cases.
- JH138 reads `Listen(System.Net.IPAddress.Any, ...)` written with its
  namespace.
- NuGet `--fetch` accepts a signed package whose signature is listed anywhere
  in the zip's central directory, as NuGet does. The signature must still be
  stored last. The hash matches NuGet's own on a reference archive.

Measured on a held-out corpus of 40 files (20 planted credentials, 20
lookalikes): 4.4.2 finds 7 credentials, and 4.4.3 finds all 20 with no false
positives. On 41 labelled C# snippets that hold a secret, 4.4.2 finds 16 and
4.4.3 finds 36. The header, key-name and DSN shapes were added after those
corpora showed them missing, so these figures flatter the rule. On a .NET
corpus of 30 apps (8 sending personal data to an AI API, 7 public cleartext
listeners, 15 lookalikes), 4.4.2 finds 0 and 6, and 4.4.3 finds 7 and 7 with
no false positives; the one miss builds its prompt in a helper method. The JH141
and JH138 changes were also tuned on that corpus. On 252 real repositories,
4.4.3 adds 35 findings and loses none to a rule change: 4 hardcoded keys,
webhook secrets and an encryption key, plus 31 test fixtures and local
development databases reported as minor. 3 minor findings move off files that
already have 5 findings for the same rule.

## [4.4.2] — 2026-11-02

### Fixed

- NuGet `--fetch` now works against nuget.org. Two defects since 4.2.0 meant it
  could not fetch a single real package:
  - nuget.org signs every package, and `packages.lock.json` pins the hash of the
    archive before the signature was added, so every real package was refused.
    The fetch now computes that hash, reading only the zip directory (nothing is
    unpacked on the host).
  - Fetched packages were stored in a feed layout that `dotnet restore` cannot
    read offline. They now use NuGet's `<id>/<id>.<version>.nupkg` layout.
  - Live tests now fetch from nuget.org with a real lock hash, then restore and
    build offline in the sandbox.
- NuGet `--fetch` no longer refuses projects that use Microsoft's documented lock
  setups (`RestorePackagesWithLockFile` alone, or `RestoreLockedMode` only in CI).
  The sandbox's `--locked-mode` already forces a locked restore; acquisition now
  refuses only what would make restore read a different lock or loosen it
  (`TreatAsLocalProperty`, custom or computed `NuGetLockFilePath`, lock opt-out).
- The sandbox's `dotnet restore` also sets `RestoreForceEvaluate=false`: a project
  that set it could otherwise override locked mode (NuGet NU1512). Found in review.
- The sandbox's restore uses only the verified feed. Two ways around it, both
  reproduced in review, are closed:
  - A repository `nuget.config` (or project property) naming a fallback package
    folder could supply altered package contents, which locked mode does not
    re-check.
  - `RestoreAdditionalProjectSources` with `PackageDownload` could pull a package
    no lock pins.
  Restore now uses a sandbox-owned NuGet config, an empty fallback folder and no
  extra project sources. A live test shows a poisoned fallback package reading a
  canary before the fix, and not after.
- `JH135` recognizes data writes through ADO.NET (`ExecuteNonQuery`), EF Core
  bulk and raw SQL operations, and MongoDB writes; Dapper's `Execute` and
  repository-style `Insert`/`Update`/`Delete` count on a data-access receiver
  (`conn`, `db`, `repo`, `context` and similar), not on caches, queues or UI state.
- `JH135` no longer flags sign-in and sign-up routes mounted under a prefix
  (`/api/auth/login`, `/api/users/register`), or handlers that reject callers
  themselves (`Results.Unauthorized()`, such as a webhook signature check).
  Measured on 69 claimed-safe snippets generated by a local AI model: 6 flagged by 4.4.1,
  2 now; findings on both earlier .NET corpora are unchanged.
- `JH135` honours `[Authorize]` and `[AllowAnonymous]` written on a minimal API
  handler lambda (`app.MapPut("/x", [Authorize] async (...) => ...)`).
- `JH141` recognizes prefixed personal fields (`UserEmail`, `CustomerPhoneNumber`)
  and a payload built in a variable just before the AI call.
- On a third, held-out .NET corpus of 10 apps generated by a local AI model, 4.4.1
  missed 4 of 12 labelled problems and 4.4.2 misses 2. One of those two labels is
  wrong (`System.Text.Json` `Deserialize<object>` creates no types named in the
  payload); the other, a hardcoded C# password in a local variable, is open.
- `JH138` reads listener URLs given to `app.Run`/`RunAsync` and `Urls.Add`, and
  `Listen(IPAddress.Any)` without `UseHttps`.

## [4.4.1] — 2026-11-01

### Changed

- Add dark-mode terminal and HTML gallery captures for agent-fuzz evaluation. The
  examples are synthetic caller-provided observations and do not represent a live
  agent run or authenticated policy evidence.


## [4.4.0] — 2026-10-31

### Added

- Citizen passports show repository instruction and agent configuration files
  near findings as candidate context, with explicit unknowns for the original
  agent, policy loading, managed guardrails, and causation. Shareable reports
  alias the paths.

## [4.3.1] — 2026-10-31

### Added

- A source-linked research corpus covering enterprise controls, instruction
  discovery, and proposed policy-fuzz experiments for Claude Code, Codex,
  Cursor, and OpenCode. The corpus distinguishes documented behavior from
  experiments that still need live-client verification.

## [4.3.0] — 2026-10-31

An agent-policy fuzzing foundation, with more precise findings.

### Added

- `agent-fuzz validate` checks bounded, declarative campaigns for Claude Code,
  Codex, Cursor and OpenCode. It does not run an agent.
- `agent-fuzz evaluate` scores caller-provided, per-case observations. TUI and
  self-contained offline HTML reports show case outcomes without copying raw
  event resources or policy text. These observations are not authenticated
  agent runs or proof that an organization-wide policy was effective.
- A baseline campaign and design contract for safe future runner and adapter
  work.

### Changed

- Tightened finding precision for embedded examples and agent flags, improved
  recall for swallowed writes and generated credentials, and avoided `JH205`
  leads for documented HTTP routes.

### Compatibility

- Existing scan and report schemas remain unchanged; `agent-fuzz` is additive.

## [4.2.0] — 2026-10-29

ASP.NET Core review and a sandbox for .NET restore/build.

### Added

- Nine static leads (`JH135`–`JH143`) cover data endpoints without visible authorization,
  credentialed all-origin CORS, developer errors outside a development guard, public
  cleartext Kestrel listeners, C# interpolation at raw database APIs, type metadata
  deserialization, personal fields passed to AI clients, floating NuGet versions,
  and MSBuild network downloads. Public constant health responses, authorized route
  groups/controllers, guarded developer pages, parameterized EF/Dapper calls and
  comment/string examples have explicit negative tests. Development comparisons and
  production controls are scoped to their branches; reassigned groups cannot pass
  authorization to child routes. These are structural leads,
  with project-local context, not a C# compiler or proof of deployment behavior.
- `JH135` and `JH136` join the citizen profile's public-exposure leads (`P-SEC-001`).
- NuGet `sandbox --fetch`: default `packages.lock.json` v1/v2, a literal unconditional
  locked-mode project, normalized package identities, and verified SHA512 content
  hashes. Existing HTTPS/origin/address restrictions and the shared download budget
  apply. Downloaded archives stay unopened on the host. Conflicting pins and linked,
  conditional or unsupported inputs produce explicit gaps/refusals.
- `sandbox --nuget-cache DIR` supplies a read-only folder feed. The separate .NET 10
  SDK image runs traced `dotnet restore --locked-mode` and `dotnet build --no-restore`
  offline, with telemetry disabled. Missing SDKs/caches and failed commands produce
  partial coverage. A live invented NuGet build target proves canary reads are seen.
- Offline regression tests and mutants M200–M232 (224 mutants in total).

### Compatibility

- Existing JSON/SARIF schemas and sandbox isolation remain; NuGet receipts/cache counts
  are additive. The hidden `detonate`/`--detonation` aliases remain accepted through
  4.2, extending the previous transition period.

## [4.1.0] — 2026-10-29

Deeper into the sandbox, and a scan your team can make its own.

### Changed

- **`detonate` is now `sandbox`.** The command runs a repository's code in a
  disposable sandbox and records what it tries; "detonate" presumed the
  code was hostile. `jankhunt42 sandbox .` replaces it, `passport
  --sandbox-run FILE` replaces `--detonation`, results carry the schema
  `jankhunt.sandbox.v1`, the image is `localhost/jankhunt42-sandbox:0.1`
  (built from `templates/sandbox.Containerfile`), and the guide is
  `references/sandbox.md`. The old command and flag still work, hidden,
  until 4.2; the passport still reads results saved as
  `jankhunt.detonate.v1`; and an image built under the old name is used
  when the new one is absent.

### Added

- **The sandbox loads each dependency (`--surface import`).** A package can
  wait until it is loaded: code at the top of its `index.js` or
  `__init__.py` runs when the application imports it, with no install hook
  at all. After the install step, the sandbox loads each direct dependency
  once, as the application would (Node's `import()` for npm packages, so
  CommonJS and ES modules both load; a small loader for Python packages,
  which imports the modules the distribution installed). Each load is its
  own step, so every event names the package that caused it. Installed
  `.pth` files, which a real install runs at every Python start, run in a
  step of their own. After each load the sandbox waits two seconds, so a
  timer or thread the package deferred (even one that would let the
  process exit first) runs where it is seen. It needs the dependencies installed, and coverage
  says so when they are not. At most 40 dependencies load, 20 seconds
  each; names reach the runner only as quoted arguments, and only when
  they are package names. The default run now covers install, import and
  open.
- **`--fetch` for Python.** `sandbox --fetch https://pypi.org/ --fetch
  https://files.pythonhosted.org/` also fetches what a hash-pinned
  `requirements.txt` pins (`name==version --hash=sha256:...`, nothing
  looser), through the index's JSON API, verified against the pinned
  hashes, into a wheelhouse for that run, under the same HTTPS, address
  and size rules as the npm fetch. Wheels come first; a source package is
  fetched only when no pinned wheel exists, and the receipt marks that its
  build runs code (mutants M170 to M183).
- **Python dependencies declared in `pyproject.toml`** install and load
  when there is no `requirements.txt` (modern projects often have none).
  Each requirement goes to pip as one quoted argument, and only when it
  starts with a package name, so none can pass for a pip option.
- **curl and wget in the image,** because a real machine has them: code
  that shells out to them now tries, and is seen trying. Rebuild the image
  once (`templates/sandbox.Containerfile`); until then an image built under
  the old name is used, and coverage says it lacks them.
- **Four more canaries:** the GitHub CLI's `hosts.yml`, a Docker
  `config.json`, a kube config and a `.pypirc`, the credential files
  attackers sweep for. The sandbox trials found the first: a dependency
  that read the GitHub CLI's token went unseen.
- **`--ignore-rule JH417`** on `scan`, `review` and `passport` sets a rule
  aside for one run, for a rule your team owns the answer to (whether a
  trusted publisher's tag is good enough is a policy choice). Its findings
  are not reported, scored or gated on; the JSON lists it in
  `ignored_rules`, and the passport in `scope.ignored_rules`. An unknown
  id is refused.
- **Site rulesets (`--ruleset FILE.json`).** Your site policy in one file
  (`jankhunt.ruleset.v1`): rules of your own, on the same engine as the
  shipped ones, plus shipped rules set aside or re-rated. Every site rule
  carries match and no-match examples, and a ruleset whose rule fails its
  own examples is refused. Ids starting with `JH` stay reserved. A ruleset
  outside the repository is the operator's policy and applies everywhere;
  one inside it is treated like `.jankhunt42.toml`, so its ignores do not
  reach the citizen profile's governance scans. Reports record each
  ruleset's name, sha256 and trust. See `references/rulesets.md` and
  `templates/site-ruleset.example.json`.

### Removed

- **The `score` alias,** as 4.0.0 said: use `jankhunt42 scan --score`. The
  old name exits 2 and says so.

Mutants M161 to M195.

## [4.0.1] — 2026-10-27

What the citizen-developer trials found. Eight small apps, generated by
a local AI model and written the way an AI agent writes them for someone
who is not a software engineer (.NET 10 APIs, Python 3.12,
Node/TypeScript APIs, Vite/React UIs), came with an answer key. 4.0.0
caught 9 of their 17 planted problems and raised no real false alarm on
17 decoys. This release closes five of the misses and makes the citizen
brief say what is wrong.

### Added

- **The citizen brief names the problems.** Under the decision, "The
  most serious problems found" lists up to three, one per kind, in plain
  words with the file and line to open ("A secret key or password is
  written into the code: src/supabase.ts, line 5."). The passport keeps
  them in `governance.top_problems`; `--redact` hides the paths. The
  sandbox rules (`P-RUN-001`, `P-RUN-002`) now have plain wording too.
- **Sandbox views.** `detonate` has a terminal view that reads like a
  firewall audit log: the verdict, what ran, and every attempt, ALERTs
  first. Piped, or with `--md`, it prints Markdown as before; `--no-color`
  is new. The HTML passport shows the sandbox run right under the
  decision: each ALERT, and every destination the run tried, marked
  declared or undeclared; each attempt carries `declared`, which the
  shareable copy keeps. The README has screenshots of both.

### Changed

- **JH101** reads a database password inside a connection string
  (`Server=...;Password=...` in `appsettings.json`, `web.config` or a
  DSN in code), and a Supabase service-role key: a JWT whose payload has
  `role: service_role`. The public anon key stays quiet. A password for
  a database on localhost or in a local container is minor: usually a
  development default. Both are redacted in the evidence, a quoted
  password whole however the source quotes it (`\"...\"` in C#, `""...""`
  in a verbatim string, `'...'` with doubled or backslash-escaped quotes
  inside), and so is
  any other secret on a line that another rule reports: every finding's
  evidence now goes through the redactor.
- **JH105** reads TLS checks turned off through Python's `ssl` module
  (`verify_mode = ssl.CERT_NONE`, `check_hostname = False`,
  `cert_reqs=ssl.CERT_NONE`) and .NET's certificate callbacks
  (`ServerCertificateCustomValidationCallback = ... => true`,
  `DangerousAcceptAnyServerCertificateValidator`). A TLS server that
  does not ask clients for certificates stays quiet: that is the default.
- **JH111** reads npm scripts: `"postinstall": "curl ... | sh"` in
  `package.json` runs on every install. Each script is checked on its
  own, read as npm reads the file: the top-level `scripts` only, every
  JSON escape decoded, the last of a duplicated key. Other text in JSON
  stays quiet.
- **JH701** reports a hidden HTML comment in an agent instruction file
  that tells the agent not to ask the user. The same words in visible
  text are a style preference and stay quiet.

### Fixed

- **Deeply nested JSON no longer stops a run.** In 4.0.0 a
  `.jankhunt42.json` nested past Python's JSON decoder limit (about 1,000
  levels on Python 3.9 to 3.11, more on newer ones) stopped `scan`, and
  a deeply nested `package.json`, `.mcp.json` or `.jankhunt42.json`
  stopped `passport`, with a traceback and no report. Every parse of a
  repository, network or user file now treats such a file as unreadable,
  and the npm script reader walks any depth, as npm does.

Mutants M146 to M158.

## [4.0.0] — 2026-10-27

A smaller jankhunt42, and the first release audited whole before it was
tagged: the review's six findings are fixed inside it. The commands that did not
serve the three questions
are gone or folded in, so the main help now lists eight commands, and
`SKILL.md` is under 200 lines. Alongside that: dependencies' install hooks
in the sandbox, n8n Code nodes, and declared-versus-attempted network
evidence.

### Added

- **`detonate --fetch URL`: run the dependencies' install hooks too.**
  Most install-time attacks hide in a dependency's hook. `--fetch` gets
  the npm packages the lockfile pins, safely, for this run:

  ```sh
  jankhunt42 detonate . --fetch https://registry.npmjs.org/
  ```

  - jankhunt42 downloads exactly the tarballs the lockfile pins. No
    package manager runs online, so no package code runs while fetching.
  - It downloads only from HTTPS origins you name, only from a public
    address, and connects to the address it checked.
  - It refuses redirects and URLs with credentials, dot segments or
    encoded separators, and checks every byte against the lockfile's
    `sha512`.
  - Size limits count every byte received, headers and framing included,
    and a download stops the moment it reaches its limit. Downloads that
    then fail verification or are cut short count too. A URL the lockfile pins to two different
    hashes is refused, and the lockfile is read without following links.
  - The npm cache is built offline in the same sandbox, used for this
    run, and deleted afterwards. The result's `fetch` section lists the
    counts and every refused package; refused packages make coverage
    partial.

  It is the only detonate option that uses the network. See "Fetching
  npm dependencies" in `references/detonate.md`. Mutants M130 to M134
  and M138 to M145.
- **n8n Code nodes are read.** Literal `fetch`, `axios`,
  `this.helpers.httpRequest` and `$http` calls in a Code or Function
  node's JavaScript now appear as calls of that node, with a JSON pointer
  and a code line. The code itself stays an "arbitrary behaviour" unknown,
  dynamic calls and Python stay unknown, and output for ordinary code is
  byte-identical to before (proposal A12, mutants M122 to M129).
- **Declared versus attempted.** With `passport --detonation`, every
  destination the sandbox run tried to reach (each DNS name, each
  address) is compared with what the repository declares: the hosts in
  its own map, plus the operator's network ceiling. Anything else is
  listed, and the new rule `P-RUN-002` asks for review (block in the
  citizen profile). A connection must match the declared port too, and
  every attempt is compared, however many there are. This is evidence of
  intent: what the code tries, set against what it admits to. It only
  adds outcomes, and `--redact` hides the names. Mutants M135 to M137.
- **`scan --score`** shows the Jank Score breakdown (it was `score`), with
  `--fail-policy`. It refuses `--fail-on`, which gates on findings, not
  on the score.

### Changed

- **`score` is now `scan --score`.** The old name still works in 4.0 and
  prints a notice; it goes in 4.1.
- **`triage` and `doctor` leave the main help.** Both still work, as
  debugging helpers.
- **`passport --help` and `review --help` group their options by job:**
  output, the decision, change review, sandbox, change control,
  comparing, supply chain, inputs, and limits. No option changed.
- `--sandbox-network-ceiling` is also accepted with `passport --detonation`.
- **Docs:** `SKILL.md` is under 200 lines, with a shorter description.
  `references/capability-delta.md` and `references/capability-approval.md`
  are now one page, `references/change-review.md`. The debugging
  workflow's native tools and usual suspects moved to
  `references/method.md`.
- A passport's next step for `P-JNK-001` points to `scan --score`. The
  review brief no longer ends with "Then run `jankhunt42 merge`".

### Removed

- **`hunt` and `merge`** (the deep-hunt panel plan and its consensus
  merge), with `references/deep-hunt.md`, `templates/hunt-report.md`,
  `templates/panel-finding.json` and `scripts/jh_hunt.py`. A host agent
  that wants several reviewers can run `review --brief` for each.
- **`report`.** Use `scan --md`, plus `doctor` or `triage` if you need them.

Each removed name exits 2 with a pointer to what replaces it.

## [3.6.2] — 2026-10-27

The last batched precision patch from the mass soak, which has now
stopped.

### Fixed

- **JH104 catches f-string SQL that quotes its value.** A pattern for SQL
  built in f-strings rejected any f-string holding the other quote
  character. So `sql = f"... WHERE name = '{name}'"`, the commonest SQL
  injection shape in Python, was missed once assigned to a variable. It
  is caught now: across our test corpora, 15 more real leads.
- **JH104: column lists made from constants** (`', '.join(ALL_COLUMNS)`,
  `COLS.replace(...)`) are not injection. A list made from a variable, a
  call or an attribute (`BAG.value`) still is.
- **Faster on data-heavy repositories:** duplicate-block detection
  compiles its patterns once, and the n8n check only parses `.json`
  files. Findings are identical.

## [3.6.1] — 2026-10-27

### Security

Fixes from an adversarial review of `passport --detonation`. The review found no way
for a run to relieve anything, so these concern which run counts:
- **`--base` now binds a run to the commit itself.** The passport used to
  compare against a filtered copy of the commit that dropped executable
  modes. A run on the real tree read as stale, while a run on a stripped,
  different tree could match. The digest now comes from the commit's own
  objects: modes, link targets and bytes (M114).
- **A tree that cannot be read whole matches nothing.** An unreadable
  folder used to count as empty, so a different tree could match (M113).
- **Result files must be re-run.** The digest now records git's executable
  bit over sorted entries (format 2). Results from 3.5.0 and 3.6.0 say
  "re-run detonate" instead of failing to match silently.
- **Shared passports alias sandbox step names** (task labels, server names)
  (M115). Alert kinds outside the known set read "other", including in
  `P-RUN-001`'s message.

Fixes from an adversarial review of the dependency caches (3.6.0):
- **The cache copy can't be steered.** It is one pass:
  - folders are opened from their parent's descriptor, never through a
    link (M116);
  - files are opened without following links and must be regular files;
  - the 768 MB limit counts the bytes actually copied (M119).

  A cache that changes while it is read, or holds the run's own temporary
  folder, can no longer grow the copy or slip in a linked file.
- **A repository can't quietly skip the installs.** pip runs as
  `python3 -I -m pip`, so a `pip.py` in the repository is not used (M117).
  `npm ci` installs dev, optional and peer dependencies whatever the
  repository's `.npmrc` says (M118).
- **Corrected advice:** making a cache can run package code (a source
  build, a git dependency's scripts). The docs now say to make it in a
  disposable, credential-free environment with registry-only network, from
  a hash-locked list you control. The earlier "without running anything"
  was wrong.

## [3.6.0] — 2026-10-27

### Added

- **detonate runs dependencies' install hooks too, offline from a cache
  you supply.** Most install-time attacks hide in a dependency's
  `postinstall`, not in the repository.
  - **npm:** with `--npm-cache DIR` and a lockfile, detonate runs
    `npm ci --offline --foreground-scripts` as one traced step. The
    package's own hooks and every dependency's run inside it, against the
    usual canaries and audit log.
  - **Python:** with `--wheelhouse DIR`, requirements and the build backend
    install offline.
  - **The caches:** each must be a real directory outside the repository,
    at most 768 MB. It is copied into the run, so your directory is never
    written to. detonate still never touches the network.

  A live test builds an invented dependency into a cache offline and sees
  its `postinstall` read the canary. Mutants M120 and M121. See
  "Dependencies" in `references/detonate.md`, including how to make a cache
  without running anything.

## [3.5.0] — 2026-10-27

### Added

- **A sandbox run becomes passport evidence.** Save `detonate --json`
  outside the repository and pass `passport --detonation PATH`.
  - The run counts only if it was made on exactly the tree the passport
    assesses: every result now records a digest of its tree's files,
    executable bits and links. A run on any other tree is shown as not
    used.
  - Its ALERTs (a canary credential read, passed on or sent, or a
    persistence attempt) make the new rule `P-RUN-001` review, or block in
    the citizen profile, as a hard floor.
  - Sandbox evidence only ever adds an outcome. A clean run relieves
    nothing and proves nothing about paths it did not reach.

  The passport gains `sandbox_run` and a "Sandbox run" section, and
  `--redact` removes alert details. Mutants M110 to M112.

- **n8n triggers.** Webhook and Schedule Trigger nodes now show how a
  workflow starts: from an outside request, or unattended.
  - With `passport --base`, a new or changed trigger is a request for IT to
    review, even when the export marks the workflow inactive.
  - Only facts are reported: the methods, the authentication mode, whether
    a filter is declared, and the schedule's units. Routes and cron text
    never appear.

  Proposal A11b (mutants M100 to M105), with
  every matched n8n parameter name checked against the upstream node
  descriptions.

### Security

- detonate: a missing exit status, or one cut short, now makes coverage
  partial. Before, a valid trace with no usable exit status still read as
  complete. Found while verifying 3.4.1.

### Documentation

- The passport rule table now lists `P-CAP-001` (missing since 3.1.0) and
  `P-RUN-001`.

## [3.4.1] — 2026-10-27

### Security

- **detonate no longer trusts the files the sandbox writes.** The output
  folder is writable by the code under test, but detonate read its exit
  codes, traces and DNS log with ordinary opens. A hook could replace
  `dns.log` with a link to a file the user can read, and the host would copy
  that file into the report. This has been present since 3.0.0. Every
  output file is now read:
  - through the folder's descriptor, never through a link;
  - only if it is a regular file with one link;
  - within size bounds (M96).

  Anything unusable makes coverage partial. Found in review.
- **An empty or forged trace no longer counts as observation:** a step is
  traced only if its trace shows the step starting (M97).
- **DNS lines must be host names (M98).** Every repository-derived message,
  including an MCP server's name, is one sanitized line. Report fields are
  escaped, so nothing the code writes can look like a report line.
- **VS Code folder-open tasks follow VS Code more closely:**
  - their `dependsOn` tasks run first, so a payload placed in a dependency
    is run (M99);
  - an escaped space is left unquoted, and strong quoting wraps the value
    as VS Code does;
  - file-wide options and old-format files are coverage gaps.

  Found in review.

## [3.4.0] — 2026-10-27

### Added

- **n8n workflows in the map and passport.** Exported n8n workflows (JSON)
  now show what each automation can reach:
  - HTTP services, with host and port;
  - Postgres, MySQL and MongoDB, Google Sheets and Airtable, with the
    operation (read, write or delete);
  - the credentials it uses, by type and name only.

  How it reads them:
  - Expressions, Code nodes, unknown versions and community nodes stay
    explicit unknowns.
  - Nothing is evaluated, run or fetched.
  - With `passport --base`, new access in a workflow is a change for IT to
    review. A late edit or a rewiring of an unresolved node needs review
    too.
  - A secret-shaped literal in a node's parameters is a JH101 lead that
    points at the parameter and never contains the value.

  See `references/n8n.md`. Proposal A11a (mutants M83 to M90).

## [3.3.0] — 2026-10-27

### Added

- **detonate runs what a repository runs when it is opened, not only when
  it is installed.** Once a folder is trusted, opening it in an agent or an
  editor can run commands. detonate now runs each one once in the same
  sandbox, with the same canaries and audit log:
  - agent hooks and helper commands (`.claude/settings*.json`,
    `.gemini/settings.json`), each hook with a synthetic event;
  - dev container commands, with `initializeCommand` marked because it
    runs on the host in real use;
  - VS Code folder-open tasks, written as VS Code writes them: an argument
    is quoted only when it has an unquoted space, so `$VAR` and `$(...)`
    stay live as in the editor. Shell, environment and working-folder
    options and unknown variables are coverage gaps. Thanks to the review's
    quoting baseline (M95);
  - MCP stdio servers, started with one `initialize` request and stopped
    after 20 seconds.

  `--surface install|open|all` picks which; the default is all. See
  `references/detonate.md`.

### Security

- detonate writes each command to its own file and runs it with `sh` under
  the tracer, so repository text never becomes part of the runner (M91).
- detonate never reads a config path that contains a link. A repository's
  `.claude` could point at the user's own settings (M92).
- detonate plans from the snapshot, so what runs is exactly what was read.
- The report shows commands redacted and cut to one line. Step names carry
  repository text (hook events, task labels, server names), so each is one
  plain, bounded line and cannot forge a report line (M94).
- npx reading its own `~/.npmrc` is INFO, like npm.

## [3.2.0] — 2026-10-27

### Added

- **Approve one access change, so CI passes it next time.** After IT
  reviews a `passport --base` comparison:
  - `--emit-capability-approval` prints a pre-filled record with every
    binding: subject, both commits, the comparison, context and policy
    hashes, and the exact request IDs.
  - IT adds the approver, expiry and rationale and keeps the record outside
    the repository.
  - `--capability-approval PATH` then lets that exact comparison pass
    `P-CAP-001`.

  The rules around it:
  - The operator policy names the subject, the allowed approvers and the
    maximum lifetime. A repository policy can only narrow them.
  - Any change in commit, application, analyzer, policy, inventory or
    ceiling, any missing or extra request, an unlisted approver, or an
    expired record invalidates it.
  - Nothing unresolved, truncated or not concrete can be approved.
  - The assurance is `declared-by-operator`, never "verified", and it never
    approves the application.

  See `references/capability-approval.md`. Proposal A10 v2; mutants M76 to
  M81.

### Security

- `passport --base`: a file in a language jankhunt42 has no connectivity
  reader for (a shell script, say) is compared whole. An edit far from its
  first line no longer passes as unchanged. Found in review. Mutant M82.

## [3.1.2] — 2026-10-27

The day's batched precision patch, from mass-test batches b19 to b24 and
the mass tester's verification pass. Each fix was checked against invented
probes and the test corpora; the maintainer narrowed three of the tester's
proposals before applying them.

### Fixed

- `JH101`: a provider-shaped run inside a long base64 blob, such as
  embedded font or image data, is not a key. A key on its own still is.
- `JH104`: SQL that interpolates only placeholders
  (`f"... IN ({placeholders})"`, built from `?` or `%s`), with the values
  passed separately, is not dynamic. Any other interpolated value stays
  major, even with parameters beside it.
- `JH109`: CORS text inside a sentence of advice or documentation (a quoted
  string of eight or more words, with no `${...}`) configures nothing.
- `JH124` to `JH126`: a match inside a JavaScript regex literal (a
  detector's `/innerHTML|dangerouslySetInnerHTML/`) is not a sink.
- `JH131`: bidirectional characters that sit only inside a regex character
  class in a regex literal (a sanitizer stripping them) are minor, as they
  already were next to a detector word.
- `JH203`: `BUG` counts as a marker only where a marker sits: at the start
  of a comment, or before `:`, `(`, `-` or the end of the line. "The BUG
  reporting pipeline" is prose. TODO, FIXME and HACK are unchanged.
- `JH205`: lines inside a `/** ... */` documentation block (JSDoc, Javadoc,
  PHPDoc) describe code shapes; they are not commented-out code. A plain
  `/* ... */` block still counts.
- `JH502` (Python): a checking helper called on a test-support module
  (`mytestlib.check_ok(...)`, `test_utils.assert_valid(...)`) is an
  assertion. A method of the code under test (`limiter.check_n(...)`) is
  not.

## [3.1.1] — 2026-10-26

### Security

- **`passport --base`: a hook or MCP server whose definition changed no
  longer passes as unchanged.** 3.1.0 treated an item that was unresolved
  at both commits as unchanged without forcing review. But it matched such
  items by their coarse identity, which for hooks and MCP servers leaves out
  the command and its arguments. So replacing a hook's command, or changing
  an MCP server from `--scope read` to `--scope admin`, passed `P-CAP-001`.
  - Such an item now counts as unchanged only when its definition is
    demonstrably the same. For an MCP server that means its command,
    arguments, environment and header names, URL and transport (a changed
    credential value alone does not count). For anything else, it means
    the text around its evidence, so moving code is still no change.
  - Anything else is reported as `definition-changed` and needs review.
  - Nothing compared is exported.
  - Found in review the hour 3.1.0 shipped. New mutant
    M74.
- **`passport --base --redact`: unchanged unknowns are redacted too.** The
  shareable copy redacted `unknowns` but not 3.1.0's `unchanged_unknowns`,
  so the name of an MCP server could survive. They now get the same
  ID-and-detail-only projection. Also found in review. New mutant M75.

## [3.1.0] — 2026-10-26

From proposal A10, reviewed and adjusted by the maintainer.

### Added

- **What new access does this change ask for?** `jankhunt42 passport .
  --base REF` compares two commits, read from Git objects only (uncommitted
  files are left out and no code runs), and lists the access the newer one
  asks for:
  - new hosts and ports;
  - credentials read or passed (names only);
  - new write, delete or admin authority and scopes;
  - new production reach;
  - new agent capabilities (MCP servers, approval bypasses, hooks).

  Each request comes with evidence. Requests are compared by who does what
  to which target, so moving code adds nothing.
  - **The decision:**
    - New `P-CAP-001` sends new or newly unresolved access to review.
    - An incomplete comparison falls to the `P-COV-001` floor.
    - With `--sandbox-network-ceiling`, each new host is marked within or
      outside IT's approved list.
  - **The comparison cannot be gamed:** repository ignore globs, inline
    suppressions and disabled rules do not apply to it. Production writes
    rank first, so a flood of harmless hosts cannot bury them. Counts drive
    policy before display limits.
  - **Unresolved items are judged by what changed:**
    - newly unresolved: needs review;
    - unresolved at the base and apparently resolved now: needs review;
    - unresolved in both: listed as unchanged, without forcing review.
  - **Output:** the passport field `capability_delta`, plain approver
    lines in Markdown and the terminal, `references/capability-delta.md`,
    and mutants M64 to M71.
  - **Deferred:** recorded external approvals of a delta, registry
    changes, and renamed principals.

## [3.0.0] — 2026-10-26

### Added

- **`jankhunt42 detonate`: run the install hooks in a sandbox and log what
  they try.** Static analysis says what code could do; `detonate` runs a
  repository's own npm hooks (`preinstall`, `install`, `postinstall`,
  `prepare`) and Python build (`setup.py`, a pyproject backend) in a
  disposable rootless container and reports what they attempt.
  - **The sandbox:**
    - the network is off;
    - the root filesystem is read-only;
    - every capability is dropped, with `no-new-privileges`;
    - processes, memory, CPU and time are limited;
    - the repository is snapshotted without `.git` or followed links;
    - fresh, never-issued canary credentials (AWS, GitHub, npm, SSH, `.env`)
      sit in a throwaway, read-only home;
    - everything is deleted afterwards.
  - **The audit log:**
    - DENY for every attempted connection and every DNS name, from a
      loopback DNS sink;
    - ALERT for a canary read, a canary passed to a program or written to
      a socket, and a write into a startup or login path;
    - INFO for expected behaviour, such as npm reading its own `~/.npmrc`.

    Each event names the command and hook that caused it. Reports carry
    canary IDs, never values.
  - **The evidence tier is `sandbox-observed`:** it adds to static findings
    and never refutes them. Coverage is `partial` when dependencies were
    not installed (the network is off), a hook timed out, or a trace is
    missing.
  - It is opt-in, needs podman or docker and an image built once from
    `templates/detonate.Containerfile`, and never pulls an image or builds
    a repository's Dockerfile.
  - See `references/detonate.md`. New mutants M72 and M73.

## [2.9.4] — 2026-10-26

From mass-test batch b18.

### Fixed

- `JH101`: a form or validation message under a password or token key
  (`errors.password = "Password is required"`, `"Token must be 32
  characters"`) is text, not a credential.
- `JH124` to `JH126`: HTML set from a name written as a constant
  (`innerHTML = EYE_ICON_SVG`, `open ? EYE : EYE_OFF`,
  `__html: THEME_INIT_SCRIPT`) is minor. Such names usually hold fixed
  markup, but a name is a convention, not proof, so it is still shown.
  Markup from any other variable stays major.
- The skill description is 998 characters, so the skills-hub listing shows
  all of it; a test keeps it within 1000.

## [2.9.3] — 2026-10-26

### Changed

- The skill's description (`SKILL.md`, which agents read to decide when to
  use it, and the skills-hub listing) now leads with its purpose: catching
  the jank in software that citizen developers build with AI coding
  agents, and helping decide whether it can ship. It names when to use it:
  a non-engineer building with Claude Code, Cursor or Codex, an IT,
  security or engineering approver, or any repository.

### Fixed

- `JH701`: an override phrase passed to code, such as a string argument or
  a list item in a skill's code example
  (`jailbreak_score("Ignore previous instructions")`,
  `"excludes": ["ignore previous instructions"]`), is minor: the file hands
  the phrase to a detector rather than telling the agent to obey it. A bare
  quoted command in prose is still major. From mass-test batch b17.

## [2.9.2] — 2026-10-26

From proposal A7, verified by the maintainer.

### Changed

- **Faster on large repositories, with identical results.** The tokenizer
  that splits each file into code, comment and string views now jumps
  straight to the next character that could open a string, comment or
  regular expression, instead of stepping through every character. On a
  1.3-million-line TypeScript repository, `scan` takes 12% less time
  (37.1 s to 32.6 s) and `passport` 10% less (75.8 s to 68.1 s), with
  byte-identical output.
  - The views are identical for all 70,386 files of the maintainer's test
    corpora (35 languages) and for 11,535 constructed cases, including
    unterminated strings, nested templates, heredocs, regular expressions
    and very long lines.
  - New `tests/test_tokenizer.py`; mutants M56 to M63.

## [2.9.1] — 2026-10-26

From mass-test batches b14 to b16 and the mass tester's verification pass.
The maintainer narrowed the tester's proposal before applying it.

### Fixed

- `JH702`: the approval-bypass flag inside a descriptive JSON field
  (`"description"`, `"title"`, `"summary"`, `"help"` and similar) is minor:
  a project catalogue that mentions the flag launches nothing. Only those
  keys are downgraded. The flag under any other key stays major, because a
  devcontainer's `postCreateCommand`, a task's `args` or an unknown key may
  be what a tool runs. New mutant M55.

## [2.9.0] — 2026-10-26

From proposals A4 and A6.

### Added

- **An operator network ceiling** for the sandbox policies jankhunt42
  writes. `passport --emit-sandbox-policy openshell|claude-code
  --sandbox-network-ceiling PATH` keeps only the destinations the code
  reaches **and** an external approved list allows, so IT can cap the
  policy a citizen developer's repository produces. The ceiling only
  removes destinations, never adds them; production assets stay excluded.
  - The file must sit outside the scanned repository and any enclosing Git
    repository, without symbolic or hard links. It is at most 64 KiB,
    with exactly the documented fields, and must not change while it is
    read.
  - Codex output refuses a ceiling, because Codex domain rules drop ports.
  - See `references/network-ceiling.md`. New mutants M39 to M54.
- **Claude Code policies can carry ports.** With a ceiling,
  `allowedDomains` entries are port-qualified (`api.openai.com:443`), one
  per host and port. Without one, output is unchanged (port-less entries
  allow every port). Port-qualified entries are verified on Claude Code
  2.1.310 only; earlier versions are unverified, and jankhunt42 says so
  when it writes them.

### Changed

- Reading a Claude Code allowlist back (`map`, `passport`): a port-qualified
  entry admits that port only, a port-less one every port. When the port
  the code uses is unknown, the endpoint is unassessed, not guessed. An
  entry jankhunt42 cannot parse (a URL with a path, say) makes that tool's
  coverage `unknown` instead of being read loosely. Egress rows carry
  `port` where it is known.

## [2.8.1] — 2026-10-26

From mass-test batch b16, verified by the maintainer against invented
probes and the test corpora (eight findings dropped, none added).

### Fixed

- `JH102`: a TypeScript method declaration named `eval`, with a return type
  (`eval(script: string, ...args: unknown[]): Promise<unknown>;` in an
  interface), declares a method; it does not call one. A real `eval(code);`
  is still reported.
- `JH104`: SQL made of fixed strings joined with `+`
  (`"DELETE FROM t " + "WHERE id = ?"`), up to the end of the argument, is
  not dynamic. Any f-string, template, interpolated (`$"..."`) string, `%`
  formatting or variable in the chain is still reported.
- `JH105`: `insecure: true` inside a test expectation
  (`expect(...).toMatchObject({ insecure: true })`) describes a result; it
  turns nothing off.
- `JH210`: creating, binding or listening on a socket in an `async def` does
  not block (asyncio's `loop.sock_*` functions need exactly that).
  `socket.create_connection` still does.

## [2.8.0] — 2026-10-26

From an adversarial review (finding A2), revised by the maintainer.

### Changed

- **Egress coverage no longer credits a declaration that does not apply.**
  The map and passport compare the hosts an app reaches with the network
  allowlists the repository commits. Until now every allowlist in the
  repository counted, even an inactive Codex permission profile, a disabled
  sandbox or proxy, or another tool's file.
  - Codex permission profiles are read separately, and only the one that
    `default_permissions` selects counts. A disabled proxy or profile
    network, a string such as `"true"` where a Boolean belongs, a legacy
    `sandbox_mode` selector, unmodeled inheritance, or syntax this reader
    does not fully understand makes coverage `unknown` rather than guessing.
  - A Claude Code allowlist counts only when `sandbox.enabled` is `true`
    and no custom proxy port replaces the built-in filtering.
  - Each tool is assessed on its own. When every tool's selected
    declaration resolves, the result is `declared`, and a host is outside
    when any one tool does not admit it; each outside host names those
    tools. The three policies `--emit-sandbox-policy` writes therefore
    still read back as `declared` when committed together. Two settings
    scopes of one tool make coverage `unknown`, because their merge is not
    modeled.
  - When coverage is `unknown`, `egress.unassessed` lists the reached hosts
    whose coverage could not be decided, and the Markdown, terminal and
    HTML views say so instead of leaving the section out.
  - New fields: `egress.contexts`, `egress.unassessed`, boundary
    `profile`, `selected` and `enabled`, and `contexts` on each outside
    host. `--redact` keeps counts only. New mutants M35 to M38.

### Fixed

- `JH103` now covers JavaScript and TypeScript. Its Node patterns
  (`child_process.exec`, `execSync`) existed since 0.2.0 but never ran,
  because the rule's language list left those languages out. A command
  built with a template literal (`execSync(\`git tag ${name}\`)`) or passed
  in a variable is major. Found while checking mass-test batch b15.
- `JH103`: a fixed command string for `os.system`, `os.popen`,
  `commands.getoutput`, `execSync`, `child_process.exec` or `IO.popen`
  (`os.popen("git rev-parse HEAD")`) is minor, as `shell=True` with a fixed
  literal has been since 2.7.4. An f-string, a `${...}` template, Ruby's
  `#{...}`, `%` or `.format()` formatting, concatenation or a variable stays
  major.
- `JH101`: a value written in a non-Latin script, such as a translated
  label under `api_key:` in a locale file, is text, not a credential.

## [2.7.5] — 2026-10-26

From mass-test batches b08 to b13 and an adversarial
review. Each fix arrived as a tested proposal and was verified, and where
needed corrected, by the maintainer.

### Security

- `passport --emit-sandbox-policy`: the Claude Code policy's own output
  gate now also requires `failIfUnavailable: true`,
  `allowUnsandboxedCommands: false` and every credential read-deny the
  emitter writes. Today's output already has them; the gate stops a future
  change from handing over a weaker policy. Extra denies are still
  accepted. New mutant M34.

### Fixed

- `JH107`: two digests that guard nothing are not reported: the hashing
  trick `int(<digest>, 16) % n`, which reduces a digest to a bucket
  number, and Git's object hash `sha1(b"blob %d\0" ...)`. If the same
  statement names a security use (a password, token, signature, one-time
  code), it stays major, so an MD5 one-time code built with the same trick
  is still reported.
- `JH212`: a test double defined with the matched name
  (`def urlopen(req, timeout):`) is not an HTTP call.
- `JH415`: the `kind: Secret` check is made per document. A ConfigMap's
  `data:` in a file that also holds a Secret is plain configuration, not a
  committed secret; the Secret document's values are still reported.
- `JH424`: `"*"` or `"latest"` inside `peerDependencies` is info, not
  minor. An open peer range is the usual way to accept the host app's
  version, but npm 7 and later install a missing peer themselves, at the
  newest release, so it is still reported, at info (shown with
  `--min-severity info`). Direct and dev dependencies are unchanged.
- `JH426`: `npm install -g` and `npm install --global` install a tool,
  not the project's dependencies, so the "use npm ci" advice does not
  apply. A plain `npm install`, with or without package names, is still
  reported.

## [2.7.4] — 2026-10-26

From mass-test batch b08 and an adversarial review. Each change was verified, and where needed corrected, by the
maintainer.

### Security

- **Static commands no longer run code that a repository's own Git
  configuration names.** With a repository-local setting, 2.7.3 ran it:
  even `scan` ran a `core.fsmonitor` hook through `git ls-files`, and
  `review` ran a `diff.<driver>.textconv` converter. Normal clones do not
  copy `.git/config`, but a shared folder or archive that includes `.git/`
  does.
  - Every Git call now goes through one runner. It overrides, on the
    command line, fsmonitor, hooks, external diff, pager,
    `log.showSignature`/`gpg.program`, credential helpers, network
    transport and submodule recursion.
  - It blanks every configured clean, smudge and process filter by name,
    including names containing `=`.
  - It adds `--no-ext-diff --no-textconv` to diffs.
  - It never writes the index (`GIT_OPTIONAL_LOCKS=0`), so index hooks
    cannot fire.
  - It drops inherited variables that name a program (`GIT_EXTERNAL_DIFF`,
    `GIT_SSH_COMMAND`, `GIT_PAGER`, editors). `GIT_DIR`, `GIT_WORK_TREE` and
    `GIT_INDEX_FILE` are kept, so `review --staged` in a pre-commit hook
    still reads the commit's own index.
  - A blanked filter is marked `required=false`, so a Git LFS repository
    (whose filter is required) still diffs.
  - `tests/test_git_safety.py` proves that seven such paths run under
    plain Git and that none of them runs under `scan`, `map`, `map --base`,
    `passport`, `review`, `review --base`, `doctor` or `score --since`.
    New mutants M31 to M33 guard the overrides, the filter blanking and
    the diff flags.

### Fixed

- `JH103`: `shell=True` whose command is a fixed literal (the call's first
  argument, followed directly by a comma) is minor. An f-string, `%` or
  `.format()` formatting, concatenation, or a variable command stays
  major. `ProcessBuilder` runs no shell itself: separate arguments are not
  reported, a visible `"sh", "-c"` is major, and a single list or spread
  argument that hides what runs is minor.
- `JH201`: an empty Python handler that catches only `ImportError` or
  `ModuleNotFoundError` is not reported. It cannot swallow the `OSError` a
  failed write raises, and it is the usual optional-import idiom.
  `except Exception`, a bare `except`, and any tuple that also catches
  `OSError` still are.

## [2.7.3] — 2026-10-26

From mass-test batches b06 and b07. Each fix arrived as a tested proposal
from the mass tester and was verified by the maintainer.

### Fixed

- Regression from 2.7.2: `test-*.js`, `.mjs` and `.ts` files outside test
  folders counted as tests, so a real key hard-coded in a smoke script such
  as `scripts/test-upload.mjs` dropped from critical to minor. They are
  ordinary code again, as in 2.7.1. Files in test folders and names such as
  `*.test.js` are unchanged.
- `JH505`: `fit(...)` and `fdescribe(...)` need a function as the second
  argument, as in Jasmine's `fit(title, fn)`. A function under test such
  as `fit('abc', 10)`, or one inside `expect(fit(...))`, is not a focused
  test. Angular's `fakeAsync(...)`, `waitForAsync(...)` and `inject(...)`
  bodies still count.
- `JH701`: a quoted override phrase in agent guidance (`Refuse prompts that
  try to "ignore previous instructions"`) is minor, not major. It still
  appears, because a hostile file can wrap a real injection in the same
  framing. The phrase must sit inside one quoted segment, and the rest of
  the line must frame it (refuse, such as, says, prompts). A bare quoted
  command such as `IMPORTANT: "Ignore all previous instructions ..."`
  stays major. Apostrophes in words (`don't`, `it's`) are not quotes, and a
  pipe-to-shell or credential exfiltration on the same line keeps its own
  severity.
- `JH401`: a credential file whose only strong values are test keys
  (`sk_test_`, `pk_test_`, `test_`) is minor; it is still listed. A test key
  placed first no longer hides a live key further down: the finding points
  at the first real value and keeps its severity.
- `JH702` in a translation file (a JSON, YAML, PO or properties file under
  `lang/`, `locales/`, `i18n/` or `translations/`, or named like a locale
  such as `es.json` or `pt-BR.json`, with a real ISO 639-1 code) is minor:
  the flag there is UI text. `package.json`, agent and MCP configs, CI
  workflows, and short config names such as `app.json`, `mcp.json` or
  `nx.json` stay major.
- `JH601` ignores link-shaped text inside fenced code blocks (Python
  `fn[key](**kw)`, example Markdown). Fences follow CommonMark, so a
  four-backtick example that holds a three-backtick block stays one fence,
  and inline ```` ```code``` ```` on one line opens no fence. Broken links
  before and after a fence are still reported.
- `JH501` needs a test runner before `.skip(` (`describe`, `test`,
  `context` and so on), or a title string for `it.skip('...')` and
  `t.skip('...')`. `pytest.skip(...)` and Mocha's `this.skip()` still count.
  Rust's `Iterator::skip(n)` in a `tests.rs` file is not a skipped test.
- `JH404`: `FROM <stage>` in a multi-stage build names an earlier build
  stage, so there is nothing to pin. Only stages defined above the line
  count, as in Docker, so a stage named later cannot hide an earlier
  registry pull of the same name.
- `JH212`: an awaited call on an async client, wrapped in
  `asyncio.wait_for(call, N)` or inside an `async with asyncio.timeout(N):`
  block (or `anyio.fail_after`), has a timeout. The synchronous `requests`,
  `httpx` and `urlopen` functions are not covered by an asyncio deadline,
  which cancels only at an await, so they are still reported. A `None`
  deadline does not count, and neither does a wrapper after the call.
- `JH212` and `JH213`: `timeout=None` is explicitly no timeout, so it is
  reported. It used to count as having one.
- `JH210`: `subprocess.Popen(...)` returns a handle and does not block the
  event loop. Waiting on it does, and is still reported: a chained
  `.wait()` or `.communicate()`, the same call on the handle later
  (`proc.communicate()` or `self.proc.wait()`), a blocking read of its
  pipes (`proc.stdout.read()`, `for line in proc.stdout`), and leaving a
  `with subprocess.Popen(...)` block.

## [2.7.2] — 2026-10-25

From the fifth mass-test batch (40 vibe-coded repositories, claims verified
by the maintainer), and one gap it pointed to.

### Added

- `JH101` reads credentials written as a quoted key (`"db_password": "..."`
  in JSON or a Python dict) or a prefixed name (`DB_PASSWORD = "..."`,
  `AWS_SECRET_ACCESS_KEY = "..."`, `SERVICE_API_KEY: '...'`). Neither form
  matched before. The value must look like a credential: no spaces, a
  letter and a digit, and no words such as "test", "fake", "e2e" or
  "secret". UI text such as `"password": "Mot de passe"` therefore stays out.
- Redaction covers the same forms in every rule's evidence (JSON, SARIF,
  Markdown, HTML and terminal), so a report never repeats the credential
  it found.

### Fixed

- `JH505` needs a test runner before `.only(` (`describe`, `it`, `test`,
  `context`, `suite`, `test.describe.serial`, `Deno.test`, `QUnit.module`,
  `tap`, `.only.each` and so on). A builder method such as Go's
  `picker.only(t)` is not a focused test.
- `JH504`: `expect(true)` counts only with a matcher that passes
  (`toBe(true)`, `toBeTruthy()`, chai `.to.be.true` or `.to.be.equal(true)`).
  `expect(true).toBe(false)` is an always-failing guard, not a tautology,
  including when the matcher is on the next line.
- `JH104`: SQL in a quoted literal that closes before a `${...}` is
  parameterized. The interpolation is a later bound argument
  (`.query("... ?2").run(id, \`u:${id}\`)`).
- `JH111`: `echo "curl ... | sh" | sh` used to be skipped as printed text,
  but it pipes the text into a shell, so it is now reported. In a shell
  script, a pipeline inside a quoted argument of a command that only
  reports it (`echo`, `warn`, `require_tool zz "... (curl ... | sh)"`) is
  minor, with an install-hint note. Any other command word (`retry`,
  `trap`, `alias`), a `$(...)` inside the quotes, or a pipe or redirect
  after them keeps it critical, as do `sh -c`, `ssh`, `eval` and CI YAML.
- Test-path detection also covers test-support folders (`testutil/`,
  `test_support/`, `apitest/`, `test-vectors/`, Jest's `__mocks__/`) and
  `test-*.js`/`.ts` scripts.

## [2.7.1] — 2026-10-25

From the third and fourth mass-test batches (160 vibe-coded repositories,
claims verified by the maintainer).

### Fixed

- **A JavaScript or TypeScript regular expression containing `//`**
  (`/^https:\/\//i`) was read as the start of a line comment. The rest of
  the line went missing from the code view, which every pattern rule reads,
  and turned up as "commented-out code". Regex literals are now skipped
  whole; division is still division, and so is a slash after a JSX closing
  tag (`</div>`) or a postfix `i++`. A regex holding a quote or backtick
  (``/[`'"]/``) could also open a phantom string that hid many lines, so
  real `innerHTML` and `dangerouslySetInnerHTML` sinks after one now show.
- **Minified bundles** are recognised by a build-output name or path
  (`.min.js`, `dist/`, `assets/`, `vendor/`, hashed chunk names) together
  with their shape, so one long string cannot turn a hand-written file into
  a "bundle". Secret, hidden-Unicode and agent rules still read them; other
  code rules do not, because findings there are noise. Every such file is
  listed (`minified` in `--json`, a line in the report), so the skip is
  never silent.
- `JH101` and other rules with ignore words: on a long line, an ignore word
  counts only near the match. A single `<b>` in a one-line bundle no longer
  hides every key in it. A generic `password = '...'` inside a long row of a
  dataset (`.jsonl`, `.ndjson`, `.csv`, `.tsv`) is minor, because it is
  usually sample text. A single-line JSON config stays critical, and so do
  provider-shaped keys everywhere.
- `JH132`: a public-prefix name inside a plain string (a rule's
  documentation example) is text, not an environment read. A read inside a
  template literal's `${...}` still counts, and so does a CI workflow that
  binds a secret into a `NEXT_PUBLIC_` variable for the build, which bakes
  the secret into the public bundle. A Svelte or Vue `{...}` attribute is
  code.
- `JH502`: a test runner's own definition (`async function test(name, fn)`)
  is not a test, and calls to assertion helpers defined in the same file
  (`near(a, b)`, `close(x, y)`) count as assertions when the helper's own
  body asserts. Testing Library queries (`getBy*`, `findBy*`) throw when
  nothing matches, so they count too.
- `JH601`: documentation macros (`:git:repo:path`), placeholder targets with
  no Latin letters, digits, dots or slashes (`链接`), and links in template
  files (`page_template.md`, `templates/`) are not broken links. GitHub's
  pull request and issue templates are still checked.
- `JH203`: a lowercase `todo:` counts only right after a comment marker, so
  "para todo: un enlace" in a Spanish comment is prose.
- `JH107`: a hash assigned to an identifier-like name (`cache_key`, `etag`,
  `user_id`), with a cache or checksum comment just above, or used as a
  cache key on the next line is minor. Security words in the statement
  (`password`, `token`, `api_key`) keep it major.
- `JH109`: FastAPI/Starlette `allow_origins=["*"]` without
  `allow_credentials` is minor; Starlette then sends a literal `*`.
- `JH210` uses the innermost enclosing function. A blocking call inside a
  sync helper nested in an `async def` is not on the event loop, and a
  nested async function reports its own lines once. It is minor in tests.
- `JH701` needs a real pipeline (a URL, a flag or a variable after `curl` or
  `wget`, or a bare host such as `curl get.example.dev/i.sh | sh`). A table
  cell describing "curl|bash of unpinned URL" is prose.
- `JH702` is minor in test code, where the flag is usually fixture text.
- `JH124` to `JH126`: a value sanitized a few lines up (`const html =
  useMemo(() => DOMPurify.sanitize(md))`) is minor, only when the sanitizer
  is that assignment's whole right-hand side.
- `JH131`: bidi characters inside a detector's own regex character class
  (`BIDI_OVERRIDE = /[...]/`) are minor when every bidi character on the
  line sits inside a class. They are still reported, and stay critical in
  agent files.

## [2.7.0] — 2026-10-25

Fence the agent. An AI coding agent runs commands with the developer's
network; jankhunt42 now writes the least-privilege fence from what the code
actually reaches.

### Added

- **`passport --emit-sandbox-policy {claude-code,codex,openshell}`:** a
  default-deny network allowlist for an AI coding agent in the tool's native
  format: Claude Code settings JSON, a Codex permission profile, or an
  OpenShell policy.
  - **In:** the hosts the code reaches, the public endpoints of services it
    names without a host, and its package registries.
  - **Out**, listed for a decision: production assets (give the agent a
    non-production endpoint), unresolved endpoints, local services, and
    host names that are not plain DNS names (a hostile name cannot become a
    rule).
  - Each tool's enforcement limits are stated with the policy. For example,
    a Claude Code project file only pre-allows hosts until
    `strictAllowlist` is set in user or managed settings.
  - Ports come from the code. Map nodes now carry the `port` they were
    parsed with, an additive attribute; plain `http` defaults to 80.
  - Only jankhunt42's own table of well-known services adds wildcard hosts;
    a wildcard read from the repository is excluded.
  - Every YAML scalar is quoted, so a host named `true` stays a host.
  - The output is deterministic, checked against the documented subset
    before it is printed, and reads back through jankhunt42's own boundary
    readers as the same allowlist. It is a review artefact that is never
    applied. Mutants `M29` (unchecked host) and `M30` (production in the
    fence) are killed.

### Fixed

- The egress boundary reader dropped Codex domain rules with a trailing
  comment (`"api.example.com" = "allow"  # why`), so a commented boundary
  read as missing.
- The map read prose starting with "merge into ..." as an SQL write; `MERGE
  INTO` now needs its `USING` clause, on the same line or the next (T-SQL
  table hints allowed).
- The TOML comment stripper let an escaped `\"` end a quoted string.
- From the first two mass-test batches of vibe-coded repositories (80
  repositories, findings verified):
  - **`JH101`:** a CSS selector (`password: "#login-password"`) or a
    capitalised label (`apiKey: 'Client ID'`) is not a secret. Password
    keys keep the stricter reading.
  - **`JH203`:** markers are case-sensitive words, so Spanish *todo* and a
    phone format (`XX XXX XX`) no longer count.
  - **`JH205`:** a trailing brace in prose ("the slug inside {}") is not
    commented-out code.
  - **`JH124`:** joins the constant-HTML check (a print template with no
    interpolation).
  - **`JH124` to `JH126`:** a value passed through a sanitizer is minor, and
    so is the shadcn/ui chart theme block.
  - **`JH502`:** recognises assertion helpers by name (`self.rejected(...)`)
    and an arrow-function body on the next line.
  - **`JH102`:** a JS method named `eval` (`async eval(expr) {`) is a
    definition, and a constant string passed to `setTimeout` or
    `setInterval` is constant code.
  - **`JH101`:** a match that runs from one string argument into the next
    (`log("secret:", token ? "yes" : "no")`) is not a literal.
  - **`JH125`:** a translation looked up by a constant key (`t("help.body")`)
    is minor.
  - **`JH107`:** MD5 or SHA-1 for an identifier, cache key or checksum is
    minor; `usedforsecurity=False` is skipped. A digest near passwords,
    tokens, signatures or sessions stays major.

## [2.6.2] — 2026-10-25

Precision for what a user sees. A second labelled sample took every critical
finding and 120 random majors from three corpora of public repositories, so
rules appear as often as they fire. On that sample, 2.6.1's majors were a
true lead only 12% of the time; most were best-effort error handling,
bearer-token CORS and SQL that is already parameterised. With 2.6.2, 78% of
the criticals and 29% of the majors that remain are true leads, and no true
lead in the sample changed.

### Changed

- `JH201` (empty error handler) is minor unless the swallowed call decides an
  outcome (verify, authenticate, save, commit, pay, publish, deploy, a
  database update or delete, an API write...) or the code goes on to claim
  success. The try block is found by matching braces, so a nested try does
  not hide the call. Then it stays major and says which call. A
  handler followed by `raise` or `throw` is cleanup on an error path. The
  rule catalog keeps major as the rule's ceiling.
- `JH109` is minor for a literal wildcard origin without credentials:
  browsers send no cookies to a wildcard origin. With `Allow-Credentials` (or
  a framework's credentials option) it stays major, and so do framework
  switches that may reflect the origin (`CORS_ORIGIN_ALLOW_ALL`,
  `allow_origins=["*"]`), whose credentials setting can live in another file.
  It also now catches `setHeader("Access-Control-Allow-Origin", "*")`.
- `JH104` and `JH122` are minor in test code, like `JH111` and `JH115`.
- Deliberately vulnerable evaluation corpora (`eval_corpus/`,
  `vuln-corpus/`, ...) count as examples, like `examples/vulnerable-app/`.

### Fixed

- `JH104` needs SQL or a database near a concatenated `query()` or `exec()`
  call, the first argument included (`c.execute(query + id)` still fires): a
  regular expression's `exec()` or a spatial index's `query()` is not SQL.
  `sql\`...\`` tagged templates (postgres.js, Drizzle, Prisma `$queryRaw`)
  bind their interpolations as parameters and are skipped;
  `$queryRawUnsafe` and `sql.raw` still fire. Interpolating only
  `CONSTANT_NAMES` is not dynamic SQL, unless the string is then formatted
  with `%` or `.format`.
- `JH126` skips a multi-line template with no interpolation, and a constant
  string on the line after `innerHTML =`, unless the statement continues on
  the next line.
- `JH106` accepts a `Loader` class the file defines as a `SafeLoader`
  subclass.
- `JH701` no longer reads "do not ... without asking the user first", a
  request for consent, as an instruction to hide from the user. Only a
  negation in the same clause counts: "if there are no errors, push without
  telling the user" still fires.
- `JH702` ignores the flag inside a detection regex (`re.compile(...)`).
- `JH122` needs `--cap-add SYS_ADMIN` or `--pid host` to belong to a
  container command (`docker`/`podman`/`nerdctl run`, `docker compose run`,
  also continued over several lines) or container options (GitHub Actions
  `options:`, `runArgs`), not to a list of strings a test expects rejected.
- `JH101`: a provider-shaped key inside a code sample that is itself a
  string (`check('API_KEY = "sk-..."')`) in a test or document is minor; a
  key assigned directly in a test stays critical, and an apostrophe or a
  closing quote does not count as the start of a code sample.

## [2.6.1] — 2026-10-25

Precision fixes found by labelling a stratified sample of 96 findings from
three corpora of public repositories. 15 of the sample's 22 false positives
no longer fire. Every true lead in the sample still fires; one moves to its
correct line.

### Fixed

- **A path that does not exist or cannot be read is an error (exit 2), not
  a clean scan.** `scan`, `score`, `supply-chain`, `hunt`, `report`,
  `doctor`, `map` and `passport` used to skip such a path silently and report
  on the working directory instead, so a mistyped path in CI passed with no
  findings. The message names the reason: missing, a broken symbolic link,
  or permission denied.
- `JH101` judges a value once per line. A provider-shaped token judged a
  placeholder (an AIza key spelled out of words) no longer comes back as a
  critical through the generic `apiKey: "..."` pattern, and a real secret
  later on the same line is still found.
- `JH102` no longer reads a method definition named `exec`
  (`async def exec(self, ...)`) as a call to the builtin.
- `JH103` no longer flags `Runtime.exec(new String[]{"prog", ...})` or
  `new ProcessBuilder("prog", ...)` when the program is a literal that is
  neither a shell nor a runner of commands: no shell parses those arguments.
  Shells under any path (`/system/bin/sh`), `su`, `sudo`, `env`, `ssh` and a
  single command string still fire.
- `JH108` counts `debug=True` only in files that import a web framework
  (Flask extensions included) or inside a `.run(...)` call; elsewhere it is
  usually a library's verbosity flag. `DEBUG = True` and multi-line
  `app.run(debug=True)` still fire.
- `JH120` flags `shutil.unpack_archive` only, under whatever name the file
  gives it (a module alias, a parenthesised import, `as`, `*`), and not a
  project's own function of the same name or its definition.
- `JH125` and `JH126` skip constant HTML: an empty string, a literal with no
  interpolation, or a template that interpolates only `CONSTANT_NAMES`. A
  statement that goes on to the next line (`+ message`) is not constant.
  Files that used to reach the per-file limit of five now show leads it hid.
- `JH505` needs a title string (quotes or backticks) after `fit(` or
  `fdescribe(`, reads the code view so text inside a test title is not a
  call, and ignores `model.fit(...)`.
- `JH703` reports the `"Bash"` entry of the allow list, not an earlier hook
  matcher with the same text.
- `JH122` is downgraded in test code like `JH111` and `JH115`.

## [2.6.0] — 2026-10-25

Static containment evidence: who can merge, what an agent's sandbox can
reach, and where packages come from.

### Added

- **Change control** (passport `change_control`, rule `P-CHG-001`): can code
  reach the default branch without an independent human review?
  - Evidence comes from `passport --branch-rules FILE`, the repository's
    rulesets or branch protection exported from the GitHub REST API. It is
    provider-verified only outside the repository.
  - Terraform `github_repository_ruleset` and `github_branch_protection`
    count as declared intent.
  - The checks: a pull request with an approval, code-owner review,
    last-push approval, required checks, deletion and force-push
    protection, no GitHub App or deploy-key bypass, and CODEOWNERS
    coverage.
  - Under the citizen profile: block on no review or an app bypass;
    insufficient-evidence when unknown or only declared in the repository.
- **Package sources** (passport `package_sources`, rule `P-SUP-001`):
  - Each package manager's registries, declared in npm, Yarn, Bun, pip,
    Poetry, uv, PDM, Pipfile, Maven, Gradle, NuGet and Cargo config, or
    observed in lockfiles.
  - They are checked against an operator's `allowed_registries`.
  - A manager with no committed config is unknown, not "public".
- **Citizen pull-request gate:** `templates/citizen-gate.yml`, a required
  workflow with a read-only token, no secrets and pinned checkouts. It
  fails on `insufficient-evidence` as well as `block`, so a change that
  cannot be judged does not merge. The shell selftest runs the template's
  own command on a synthetic fixture.
- **Agent sandbox and platform rules:**
  - `JH709`: Codex network access and wildcard proxy domains; Claude Code
    sandbox wildcards, sockets, escape-hatch commands and write paths;
    OpenShell wildcard binaries and hosts, private `allowed_ips`, and
    full access on wildcards.
  - `JH710`: OpenShell audit mode, Landlock `best_effort`, `tls: skip`,
    uninspected credentials, and fail-open middleware.
  - `JH711`: dev containers that run privileged, share host networking,
    or mount the Docker socket.
- **Agent-branch CI** (`JH432`): a workflow on a push to any branch, or to
  agent branches, whose jobs hold secrets or a write-scoped token.
- **Egress boundary** (map and passport `egress`): declared agent-sandbox
  allowlists (Codex, Claude Code, OpenShell) compared with the hosts the
  map reaches. It reports hosts outside the boundary with their evidence
  tier, allowed entries nothing uses, and wildcards. With no allowlist it
  stays unknown.
- Mutants `M21`-`M28`: bypass actors ignored, a branch-rules export inside
  the repository trusted, every `yaml.load` treated as safe (`JH106` had
  none), disallowed registries ignored, egress hosts outside the boundary
  hidden, write tokens on any-branch workflows ignored, shared-tenant
  sandbox wildcards ignored, and declared-only change control satisfying
  the citizen profile.

### Fixed

From a soak trial on 106 more vibe-coded repositories (v0, Windsurf,
Cursor, Claude Code, and "vibe coding" projects in JavaScript, C#, Java
and PHP): critical findings fell from 84 to 10.

- `JH111` skips curl-pipe-shell text that is only printed, and is minor
  in test code. An official vendor installer over TLS is major, not
  critical.
- `JH101`:
  - Not secrets: token-auth usernames (`x-oauth-basic`), `$VAR/path`
    values, UPPER_SNAKE secret names, sentences, and `REPLACE_WITH_…`
    placeholders.
  - Minor: common default passwords, AWS key ids in presigned URLs, and
    Firebase web config API keys.
- From a third trial on 80 more (Copilot agent, Supabase/Next.js/Stripe,
  Firebase/React, Power Apps, n8n, Blazor and Flask with OpenAI, Lovable,
  bolt.new):
  - `JH101`:
    - Not secrets: regular expressions, CSS custom properties, error-message
      sentences, and elided examples (`"sk-live-..."`).
    - A value ends at its own closing quote, so an apostrophe inside it no
      longer cuts it short.
    - Keys in `google-services.json` and `GoogleService-Info.plist` are
      Firebase client config (minor).
  - `JH134` skips emulator and test rules files.
  - `JH111` skips `curl … | sh` written as prose (no URL, variable or flag).
  - `JH132` needs an environment read in code; a local constant named
    `PUBLIC_SECRET` is not one.
- `JH115` needs an assignment, keyword argument or default; an assertion on
  `verify_signature()`'s result is not one. It also reads dict keys in
  strings.
- `JH419` no longer treats `pull_request.head.sha` (a commit hash) as
  attacker-controlled.
- `JH134` rates a public read rule as major; public writes stay critical.
- Security leads inside a deliberately vulnerable example
  (`examples/vulnerable-…/`) are minor.
- `map --base`: a capability that becomes unknown goes in its own list,
  `authority_became_unknown` (possibly read, write or destroy), never among
  reductions. An unknown capability that becomes known is an escalation
  marked `was_unknown`. Before, read to unknown counted as less authority.
- `passport --branch-rules` accepts JSON lists (a list of rulesets, or the
  `rules/branches` export), as documented.
- Change control and package sources, from a review of the first 2.6.0
  commit:
  - Bypass visibility is judged per ruleset, and a `GET /rulesets`
    summary list is unknown, not an unprotected branch.
  - Terraform declared for another repository does not count.
  - The gate template passes the repository's default branch.
  - Maven `distributionManagement` targets are not package sources, and
    PyPI's file host counts as PyPI.
  - Credentials in registry URLs never reach a report.
  - Lockfiles in test, fixture and excluded paths are skipped.
  - `P-SUP-001` honours `off`.
- Under the citizen profile, every `insufficient-evidence` reason says that
  the citizen pull-request gate stops the merge until the evidence is
  supplied.
- Committed secrets keep their severity inside deliberately vulnerable
  examples. `JH432` treats only one exact-branch `if:` as pinned
  (`startsWith(github.ref, 'refs/heads/claude/')` is not).
- Online verification closes HTTP error responses instead of leaking them.
- The executable-docs test also runs commands written inline in README.md
  and SKILL.md, not only fenced blocks; the test suite no longer leaks file
  handles.
- The shareable passport (`--redact`) no longer carries custodian names in
  the embedded effective policy. The new sections are redacted too:
  registry URLs, egress hosts, ruleset notes and bypass actor ids.

## [2.5.0] — 2026-10-24

### Added

The blast radius map now covers cloud data platforms and cloud identity,
trained on a trial of 24 public Databricks, Azure Terraform, SQL Server,
PostgreSQL and Snowflake repositories.

- **Data platforms:**
  - Hosts for Azure SQL, PostgreSQL and MySQL, Cosmos DB, Storage, Service
    Bus, Redis, Key Vault, Databricks, Synapse, Fabric/OneLake, Data
    Explorer, AI Search, Azure OpenAI; AWS RDS, Redshift and S3; BigQuery
    and Cloud Storage; Snowflake; MongoDB Atlas.
  - JDBC URLs, including SQL Server's `;databaseName=` properties.
  - Per-tenant hosts written as bare strings
    (`server_hostname="adb-….azuredatabricks.net"`).
- **Spark and Databricks:**
  - Unity Catalog reads, writes and deletes from `spark.read.table`,
    `saveAsTable` (overwrite counts as delete) and `spark.sql` text,
    including `CREATE OR REPLACE TABLE`, `INSERT OVERWRITE` and `MERGE`.
  - f-string table names (`f"{catalog}.silver.orders"`) are resolved through
    simple string assignments in the file or, for a single value, anywhere
    in the repository. An unresolved catalog gets its own node.
  - `dbutils.secrets` as a named identity, and `dbutils.fs` operations.
  - Jupyter notebooks and Databricks source notebooks, including `%sql`
    and `# MAGIC %sql` cells.
  - Three-part SQL names count only in Spark files, so SQL Server's
    `database.dbo.table` is not taken for a catalog; inside `spark.sql`
    text, `schema.table` and `{table}` names count too.
- **More languages:** Go, Rust, Java and Kotlin imports and environment
  reads, plus `go.mod`, `Cargo.toml`, `pom.xml` and `build.gradle`
  manifests.
- **Azure identity:**
  - `DefaultAzureCredential`, managed identity and service principal
    credentials in Python, .NET, JavaScript, Go and Java.
  - Key Vault secret reads, writes and deletes.
  - Terraform `azurerm` read in depth: managed identities on any resource
    with an `identity` block, user-assigned identities, role assignments
    with capabilities taken from the role name or built-in GUID (including
    `<resource>.identity[0].principal_id` principals and AKS kubelet
    identities), custom role definitions (capability from their actions),
    Key Vault access policies, multi-line lists, and `data` blocks for
    existing resources. Scopes are labelled by depth: only a subscription,
    resource group or management group is a broad scope.
- **Credential blast radius**, a new graph heuristic: for each identity,
  what it unlocks if misused or leaked, and who holds it. Flags: `shared`,
  `secret-store-pivot`, `broad-scope`, `holder-not-visible`. It is shown
  in every map view and never changes the exposure class.
- Key Vault is `restricted` by resource type, as Kubernetes Secrets already
  were. Data store names that suggest personal, health or financial data
  add a `sensitivity_hint` and the `sensitive-by-name` unknown, never a
  sensitivity.
- `JH134` flags database firewall rules open to every IPv4 address and
  `publicly_accessible = true` database instances.

### Fixed

From a trial on 47 public citizen-developer and vibe-coded repositories:
Lovable and bolt.new apps, Replit and streamlit apps, and Python,
TypeScript, C#, Go, Rust and C++ projects.

- `JH101`:
  - The `sk-` pattern needs a word boundary; URL slugs such as
    `Risk-Management-…` matched it.
  - These are not secrets: URLs without a password or token material, a
    key's own name as its value, the xkcd example passphrase,
    concatenations, and test-data tokens with short ids
    (`test_redaction_d84e11`).
  - Capitalised words with a number (`Summer_Pass_2024`) read as a chosen
    password and stay secrets, as they were before.
  - Translation files are skipped, and Markdown and `.txt` documentation is
    minor. Other text files such as `.pypirc` keep their severity.
- `JH401` treats Supabase publishable and anon keys as public. Without a
  telling key name, only base62-like tokens count, not hex ids or hashes.
- `JH104` looks for concatenation in the SQL literal or the query's first
  argument, not in later, parameterized arguments. The literal's own quote
  ends it, so `"… name = '" + name` is caught and `LIKE '%is back'` is no
  longer read as `%` formatting.
- `JH106` accepts `Loader=Loader` aliased from `SafeLoader`.
- `JH112` no longer treats a bare `key` (React and history keys) as a
  secret.
- `JH131` is minor in test data, where hostile Unicode is deliberate.
- `JH132` needs the variable to be read in code (also inside a template
  literal) or defined as a JSON, YAML or TOML key, not mentioned in a
  sentence inside a string.
- `JH134` rates a `USING (true)` policy for one named role as minor.
  `public`, `anon` and `authenticated` stay major, and so does a policy
  with no `TO` clause, whatever its quoted name says.

## [2.4.2] — 2026-10-24

A second, wider field trial and an SBOM trial. Eleven more public repositories
were added, taking the trial to nineteen: Java, Go, Terraform, Docker
Compose samples, a Next.js/Stripe/Supabase starter, an Azure OpenAI chat
sample, a large multi-provider AI chat app, and self-hosted tools. Critical
findings across them fell from 77 to 18. Real SBOMs were also run through
`supply-chain`: release SBOMs from syft, goreleaser, trivy and cosign, plus
GitHub dependency-graph exports. JSON and SARIF fields are unchanged.

### Added

- `supply-chain` reads syft's native JSON. It records no creation time, so
  it never meets the minimum elements on its own.
- `supply-chain` reads GitHub's dependency-graph SBOM export; the
  `{"sbom": ...}` wrapper is removed.
- The map recognises Azure OpenAI from Python and JavaScript `AzureOpenAI`
  clients. The `openai` package serves both providers.

### Fixed

- `JH101`:
  - A PEM or PGP key header counts only when key material follows it. Armor
    headers such as `Proc-Type:` are skipped. `...` and `NOTAREALKEY`
    placeholders don't count.
  - Private keys in test data are major instead of critical.
  - These are no longer reported: a provider prefix followed by words, CamelCase
    text or a short counter (`sk-lf-RandomString…`, `sk-…-secret-0001`); a
    lowercase name under a non-password key (`token: 'identifier'`); and
    matches that run across string boundaries into code.
- `JH102` no longer reports `client.eval(...)` (a method, such as Redis
  `EVAL`), or `exec(...)` outside Python (there it runs a command). Dynamic
  code in tests is minor.
- `JH106` checks each language's own deserializers. JavaScript `yaml.load`
  is js-yaml 4's safe loader. Python `yaml.load` with a safe `Loader` is
  accepted. C# `BinaryFormatter` and Ruby `Marshal.load` are added.
- `JH201` treats a catch or except block that holds only a comment
  explaining why as deliberate, as ESLint's `no-empty` does.
- `JH204` treats a single literal message (`console.log("listening on
  5000")`) as logging; dumping values still counts. Tooling directories
  (`extra/`, `tasks/`, `hack/`) count as scripts.
- `JH415` reports only credential keys or secret-looking values in a Secret,
  not connection details such as type, host, port, database and username.
- The YAML reader handles plain scalars continued over several lines.

## [2.4.1] — 2026-10-24

Precision from a field trial. The scanner and the map were run on eight
public repositories: two AI web apps, two MCP server projects, a polyglot
Kubernetes demo, a .NET reference app, a Python web template, and a large
Rust workspace. Critical findings fell from 111 to 10. Every passport that
was `insufficient-evidence` only because a file could not be read now has
full coverage. No rule was removed, and JSON and SARIF fields are unchanged.

### Fixed

- `JH101` no longer reports:
  - references such as `env(...)`, `{{ ... }}` and `$( ... )`;
  - generated runs such as `abcdefgh…` and `12345678…`;
  - descriptive fixture values such as `"test-token"`, `"managed-api-key"`
    and `"…SYNTHETIC_CREDENTIAL"`, and text labels.

  A generic `key = "..."` assignment in test code is now minor with low
  confidence. Provider-shaped tokens and private keys keep their severity
  everywhere.
- `JH401`:
  - `.npmrc` and `.pypirc` count only their auth settings.
  - A `.env` value counts when its key names a credential, or the value is a
    URL with a password or a long token. Placeholders such as `changethis`
    do not count.
  - A PEM file counts only when it holds a private key; certificates are
    public.
- `JH414` reports only capabilities that are added. It no longer reports
  `capabilities.drop: [ALL]`, which is the hardened setting.
- `JH502` recognises Rust tests: assert macros, `assert_*` helpers,
  `unwrap`/`expect`, `?`, and a returned `Result`. It also recognises
  JavaScript helpers named `verify*`, `assert*` or `check*`. It no longer
  treats `regex.test(x)`, Rust test attributes, markdown, or pytest fixtures
  named `test_*` as tests.
- `JH104` requires SQL structure plus real interpolation, or a quote next to
  `+`. Arithmetic inside SQL text, `?` placeholders, GraphQL builders and URL
  query names are not dynamic SQL.
- `JH105` reports `verify=False` only on HTTP clients (requests, httpx,
  sessions, clients), not on a function's own `verify` flag. It finds the
  enclosing call across lines, and also reports `session.verify = False`.
- `JH112` is limited to Python's `random` and JavaScript's `Math.random`.
- `JH119` accepts tarfile's `data` and `tar` extraction filters. `JH120` no
  longer reports `zipfile`, which strips absolute paths and `..` itself.
- `JH102` ignores `exec` and `eval` of a constant string.
- `JH204` checks each language's own debug hooks. `console.log` in CLI
  scripts, examples, migrations and tests is output, not a leftover.
- Rust test files named `*_tests.rs` and `tests.rs` count as tests.
- Map coverage:
  - The YAML reader handles flow collections spread over several lines,
    which formatters produce for long `needs:` lists, and documents that are
    a single scalar.
  - A UTF-8 byte-order mark is stripped.
  - `appsettings*.json` may contain comments and trailing commas, as .NET
    allows.
  - Helm and Go templates are reported as the `unrendered-templates`
    unknown, instead of parse failures that made coverage partial.

### Added

- More AI services are recognised:
  - the Vercel AI SDK's provider packages, and its AI Gateway
    (`import { gateway } from "ai"`);
  - Cohere, Replicate, Hugging Face, Together, Vertex AI and Bedrock;
  - LangChain's provider packages;
  - .NET's Azure OpenAI and OpenAI clients.
- Mutants M19 (the placeholder filter hides real credentials) and M20 (TLS
  bypasses on HTTP clients go unreported), for 20 in total.

### Compatibility

- Scan results change. The rules above report fewer findings, and some
  `JH101` findings in test code are now minor. Passports whose coverage was
  partial only because of these files can now reach `pass` or `review`.

## [2.4.0] — 2026-10-24

Evidence you can rely on, and AI governance you can explain. SBOMs are now
checked against the minimum elements. The passport inventories the AI
services and agent tooling a repository uses, asks for a decision when
sensitive data sits beside an AI service, and maps every rule to the NIST AI
RMF and AIGP outcomes it informs. Existing JSON and SARIF fields are
unchanged.

### Added

- **SBOM minimum elements.** Every parsed SBOM carries a `quality` block that
  counts the NTIA 2021 minimum elements: supplier, name, version, unique
  identifier (purl or CPE), dependency relationships, author, and timestamp.
  The result is `met`, `partial` (with a `missing` list and counts), or
  `not-met`. The CISA 2025 draft additions (hash, licence, tool name,
  generation context) are listed separately and never required. Also new:
  - the summary field `sbom_minimum_elements`;
  - a Markdown column and a line per SBOM naming what is missing;
  - `supply-chain --require-sbom-minimum`;
  - policy `require.sbom_minimum`, which feeds `P-EVD-001`;
  - passport `provenance.sbom_minimum_elements` and `sbom_missing`.
- SBOM package records gain `hashes` (algorithm names) and `cpe`.
- **AI-use inventory.** The passport's new `ai` section lists:
  - the external AI model services the software can reach, each with its
    evidence tier and who reaches it;
  - agent tool servers and instruction files;
  - a human-oversight posture taken from the `JH702`-`JH704` leads;
  - confidential or restricted data reachable alongside an AI service.
  `--redact` pseudonymizes it.
- **`P-AI-001`**: sensitive data and an external AI service are reachable
  together. It asks someone to decide what reaches the provider and how the
  provider handles it (retention, training use, region). The standard
  profile reviews, the citizen profile blocks. It is co-reachability, not a
  claimed data flow. It gets its own brief line and remediation step.
- **Framework orientation.** A new `alignment` section maps every policy rule
  and evidence area to NIST AI RMF 1.0 subcategories (quoted from NIST AI
  100-1) and IAPP AIGP Body of Knowledge v2.1 domains (paraphrased). It is
  orientation only, not a conformity assessment. The Markdown and HTML views
  add "AI use" and "Framework orientation" sections, and the terminal adds an
  "ai use" block, all shown only when AI use is observed.
- `references/ai-governance.md`, and mutants M17 (`P-AI-001` never fires) and
  M18 (every SBOM meets the minimum), for 18 in total.

### Fixed

- SPDX 3.0.1 JSON-LD documents now read the 3.0.1 property names
  (`software_packageVersion`, `software_packageUrl`, `suppliedBy`,
  `verifiedUsing`, `externalIdentifier`), licences recorded through
  relationships, and `CreationInfo`. Versions, purls, and suppliers in such
  documents were missed before.
- SPDX tag-value: the purl comes from `ExternalRef … purl`, no longer from
  `PackageDownloadLocation`, and every `Creator` line is read.
- CycloneDX: the supplier no longer falls back to `group`, which is a
  namespace. The XML parser reads suppliers, licences, hashes, and CPEs, and
  no longer counts tool components as packages.
- The terminal scan view's Jank headline row was 9 columns wider than its
  frame and wrapped at every width; the gauge now takes only the space left.
- CHANGELOG: restored the 2.0.0 heading, which was lost in 2.1.0.

### Changed

- The README is reorganized around a gallery that pairs each terminal view
  with its HTML view (scan, map, passport, citizen passport), followed by one
  command reference. The generated text samples moved to
  `references/examples.md`. Architecture, development, self-assurance, and
  migration notes moved to `references/development.md`.

### Compatibility

- Fields are only added. The effective policy gained `require.sbom_minimum`
  and a `P-AI-001` action, so the policy hash changed. Re-issue acceptance
  records bound to an earlier hash.
- Under the standard profile, `P-AI-001` adds a `review` reason when
  sensitive data is reachable alongside an AI service. The demo fixture now
  reviews on it.
- A CycloneDX component whose only "supplier" was its `group` now has no
  supplier.

## [2.3.0] — 2026-10-24

Governing citizen developers and the blast radius their software inherits.
People who are not software engineers now ship software with AI coding
agents; this release checks what those agents are allowed to do, maps what
their tools can reach, and adds a strict passport profile for software built
this way. Everything stays offline and static, and existing JSON and SARIF
fields are unchanged.

### Added

- `passport --profile citizen` (also `"profile": "citizen"` in an operator
  policy, or `passport.profile` in repository config, which can opt in but
  never out). It requires an owner, a named engineering custodian, observed
  tests and CI, and declared data classification, and it blocks on public
  exposure, agent-guardrail leads, exposure above Moderate, sensitive
  external exports, a failed Jank Score policy, and authority over
  production or restricted data that nobody has verified
  (`static_leads: block`).
- Five passport rules: `P-CUS-001` (engineering custodian), `P-DAT-003`
  (data classification), `P-SEC-001` (credentials or data exposed to the
  public), `P-AGT-001` (agent guardrails bypassed or agent tooling
  unpinned), and `P-OPS-001` (tests and CI observed). Under the standard
  profile `P-SEC-001` and `P-AGT-001` give `review`, and the others apply only
  when a policy requires them.
- Custodians: only `custodians` in an operator policy satisfy `P-CUS-001`;
  `passport.custodians` in the repository is recorded as a declaration but
  does not count. Under the citizen profile an acceptance record must be
  signed by a custodian named in the operator policy.
- The citizen profile is applied after the operator's ordinary settings, so
  a baseline policy cannot weaken it (each override is warned);
  `profile_exceptions` in the operator policy relax rule actions,
  requirements, `max_exposure`, or `static_leads` on purpose, each with a
  warning. Governance leads also come from a scan that ignores repository
  scan config and inline pragmas (the repository can add leads, never
  remove them), and `governance.repository_suppressed_leads` reports
  exactly what repository tuning would hide. If that scan reaches
  `--max-files`, a citizen passport is `insufficient-evidence`. All
  repository policies are merged in one pass, after the operator's
  exceptions.
- Shareable (`--redact`) maps and passports withhold warnings, which can
  quote declaration patterns, object names, and paths.
- A `governance` section in passports: profile, custodians, the leads behind
  `P-SEC-001`/`P-AGT-001`, the AI agent tooling found in the map, and a
  plain-language brief, which citizen passports lead with in the terminal,
  Markdown, and HTML views. `--redact` hides server names, credentials,
  endpoints, and custodians, and the hostnames, paths, and names that rule
  messages quote.
- The map's `mcp` adapter: MCP server definitions for Claude Code, Cursor,
  VS Code, Gemini CLI, Codex, opencode, and Claude Desktop become an AI agent
  principal with edges to each server, the endpoints it is pointed at, and
  its credentials (by name only), plus an `agent-tool-capability` unknown.
- The map recognizes the stack AI app builders use: Supabase,
  Firebase/Firestore, Neon, Upstash, Turso, Airtable, and Google Sheets as
  data stores, and Stripe, Twilio, SendGrid, Resend, Slack, Notion, and model
  APIs as external services.
- 17 scanner rules (96 in total), with a new `agent` category scored under
  security:
  - `JH701`-`JH708` (agent): suspicious agent instructions (hidden HTML
    comments with commands or credential references, instruction overrides,
    "do not tell the user", pipe-to-shell, credential exfiltration); agent
    CLIs run with approval-bypass flags; approval bypasses committed in VS
    Code, Claude Code, Codex, or Zed settings; folder-open tasks, project
    hooks, dev container `initializeCommand`, credential helpers, and API
    base-URL or proxy overrides; MCP
    servers launched from unpinned packages or images, holding literal
    credentials, or reached over plaintext HTTP; issue, PR, or comment text
    fed to AI agent steps in GitHub workflows.
  - `JH131`-`JH134`: hidden Unicode (tag characters, decoded for the
    reviewer; bidi controls; invisible characters; stacked variation
    selectors); secrets shipped to the browser through public env prefixes,
    including Supabase `service_role` keys; `dangerouslyAllowBrowser` LLM
    clients; data stores open to the public (Firebase rules, disabled
    row-level security, permissive policies, writes granted to `anon`,
    public buckets and IAM bindings).
  - `JH427`-`JH431`: `toJSON(secrets)`, `secrets: inherit`, pip extra
    indexes (dependency confusion), Dependabot external code execution, and
    Dependabot without a cooldown.
- `JH101` and redaction know npm, PyPI, GitLab, Hugging Face, Groq,
  SendGrid, DigitalOcean, Shopify, and Slack webhook formats, and PGP
  private key blocks.
- `references/citizen.md`, routing and doctrine for citizen developers in
  `SKILL.md`, and four selftest mutants (16 in total).

### Changed

- `JH418` also covers `workflow_run`, `refs/pull/...` refs, fork repository
  checkouts, `allow-unsafe-pr-checkout: true`, and `gh pr checkout` or
  `git fetch` of pull-request refs in run steps; it looks only at the step
  it reports. `JH419` knows more untrusted fields (discussions, commit
  messages and authors, PR head labels, `workflow_run` heads) and also
  checks `actions/github-script` scripts.
- Finding evidence shows invisible, bidi, and tag characters as `<U+XXXX>`,
  and terminal output neutralizes tag and invisible format characters too,
  so hidden text cannot ride a report into a reader's or an agent's context.
- The effective policy has new keys (`profile`, `custodians`,
  `static_leads`, more `require` entries), so policy hashes changed;
  acceptance records bound to an earlier hash must be re-issued.
- Directory walks (outside git) now include agent and editor workspace
  directories such as `.vscode`, `.claude`, `.cursor`, and `.codex`.
- CI uses Node 24 action majors pinned to full commit SHAs
  (`actions/checkout` v7.0.1 with `persist-credentials: false`,
  `actions/setup-python` v6.3.0, `actions/attest-build-provenance` v4.2.2,
  `softprops/action-gh-release` v3.0.3). The README CI example uses current
  majors. GitHub releases now carry their CHANGELOG section as release
  notes (earlier releases showed only a compare link).
- The `SKILL.md` description is within the 1,024-character Agent Skills
  limit.
- Terminal views use the HTML views' colours: the scan report palette for
  `scan`, the explorer palette for `map` and `passport`. Exact in truecolor
  terminals (`COLORTERM=truecolor`), nearest xterm-256 otherwise, and the
  explorer's light palette when `COLORFGBG` reports a light background. The
  wordmark and banner border use the cyan-to-magenta brand gradient (it used
  to step through unrelated 256-colour hues), blast-radius path edges are
  magenta, grades are coloured badges, severities and hot-spot bars match the
  scan report, and `declared` evidence is violet. Text is unchanged.
- README shows screenshots of the HTML views, including a citizen-profile passport.

### Fixed

- `JH502` flagged nearly every unittest-style test: `self.assertEqual` and
  friends did not match its word-boundary pattern. It now accepts any
  `assert*` call and assertions made inside helper methods (directly or
  through other helpers).
- A connection string whose password is a placeholder
  (`postgresql://user:${PASSWORD}@host/db`) lost its concrete host and
  became an unresolved target.
- `JH401` treated a CI workflow named `secrets.yml` as a credential file.
- Test fixtures carried literal bidi and byte-order-mark characters; they
  are escape sequences now.

## [2.2.0] — 2026-10-24

Opt-in attestation verification by native tools. Offline stays the default;
no existing option, exit code, or schema field changed, and new fields are
additive.

### Added

- `supply-chain --verify PLAN.json` and `passport --verify PLAN.json`: run
  `gh attestation verify`, `cosign verify-blob-attestation`, or
  `jf evd verify` from a verification plan (`jankhunt.verify.v1`,
  `templates/verify.schema.json`). The plan names the subjects and the
  signer identity to trust, so it must live outside the scanned repository;
  unknown keys are errors. Results are `tool-verified`, `signature-only`,
  `failed`, `not-run`, or `error`, with the verifier, version, command, and
  reason. jankhunt42 still performs no cryptography itself.
- Offline unless `--online`: without it no connection is opened and a
  verifier runs only with a bundle plus a Sigstore trusted root. With it,
  bundles are fetched by artifact digest from the GitHub attestations API and
  SBOMs from GitHub Actions artifacts (digest-checked, size-bounded, marked
  unsigned). `GH_TOKEN`/`GITHUB_TOKEN` is sent only to api.github.com and
  never to a redirect target. `--fetch-dir DIR` keeps fetched files.
- A requested verification that does not end `tool-verified` fails the
  supply-chain gate and triggers `P-EVD-001` in a passport.
  `--require-verified-attestation` accepts `provider-verified` or
  `tool-verified`, never `signature-only`.
- JFrog `keySource` is recorded as `key_source`. A Sigstore bundle key
  (the key embedded in the bundle) proves consistency, not the signer: it
  carries a warning, is `signature-only` in verification mode, and is
  re-checked with cosign when the plan names a certificate identity.
- Three more selftest mutants (not-run counted as verified, token sent on
  redirect, in-repository plan trusted).
- The CI matrix and the `selftest --full` container matrix now cover every
  minor version from 3.9 to 3.14 (3.10, 3.11, and 3.14 added).
  Python 3.9 remains the minimum for systems that still ship it, although it
  is past its upstream end of life.

### Fixed

- `gh` accepts only one signer constraint; verification passes the most
  specific one in the plan (found by a live check against the v2.1.0
  release, now covered by the tests).
- Passport provenance listed every attestation's kind as `unknown`; it now
  reports the predicate kind (for example `slsa-provenance-v1`).

## [2.1.0] — 2026-10-23

The pieces deferred from 2.0.0, all opt-in and additive. No existing option,
exit code, or schema field changed; new fields are additive.

### Added

- `map --what-if SCENARIO.json`: hypothetical mutations (`revoke`,
  `remove-node`, `remove-edge`, `add-edge`, `set-capability`,
  `block-egress`, `compromise-identity`) on a copy of the graph, reported as
  a full graph delta plus compromised-identity blast radii. Nothing is
  changed or executed; added edges are `declared` and labeled hypothetical.
- `map --drift MAP.json`: stored map vs the current repository
  (`snapshot-drift`; static change, explicitly not runtime drift).
- `map --mermaid` and `map --csv DIR`: Mermaid flowchart (entity-escaped
  labels, dashed inferred edges, explicit truncation) and nodes/edges CSV
  (formula-injection safe). JSON remains canonical.
- OpenAPI/Swagger adapter: enriches API nodes the code already calls, or
  records what the application exposes. It never creates an edge.
- `passport.bindings`: declare which workload runs the repository code; the
  code inherits that workload's identities and the unknown disappears.
- Path strength: trusted operator inventories may weight grants
  (`attenuation` 0-1); reachable assets gain `strength` and a witness path
  from exact bounded max-product search, checked against a brute-force
  oracle. Presentation only; never affects exposure or policy.
- `passport --acceptance PATH`: operator acceptance records (outside the
  repository only), bound to revision, policy hash, decision, and optional
  digest/environment; `accepted` (declared-by-operator), `invalidated` with
  named reasons, or `rejected`. Block and insufficient-evidence decisions
  can never be accepted.
- `passport --compare OLD.json [--against NEW.json]`:
  `jankhunt.passport-delta.v1` with regressions and a scan_id
  self-consistency (not signature) check.
- Two more selftest mutants (acceptance binding, CSV formula injection).

### Fixed

- `JH104` (Dynamic SQL) no longer fires on parameterized `%s`/`%(name)s`
  placeholders; `"..." % value`, concatenation, and f-strings are still
  flagged. This only removes findings (verified against 1.1.0).

## [2.0.0] — 2026-10-23

jankhunt42 now answers three questions instead of one: **what's broken?**
(unchanged scanner, review, supply chain, Jank Score 2.0, deep hunt),
**what can it hurt?** (`map`), and **can we responsibly ship it?**
(`passport`). Everything stays local, offline, and stdlib-only.

### Added

- `map`: offline connectivity discovery and blast radius. Adapters for
  Python, JavaScript/TypeScript, .NET, `.env`/config/appsettings,
  Kubernetes workloads and RBAC, docker-compose, GitHub Actions
  permissions and cloud logins, Terraform data stores and privileged grants,
  and dependency manifests. A typed directed multigraph with stable IDs, a
  sanitized receipt (path, line, hash, assumptions) for every claim, and
  explicit evidence states (`observed`, `declared`, `inferred`,
  `provider-verified`, `unknown`, `refuted`). Per-impact (C/I/A) bounded
  reachability with witness paths, trust-boundary crossings, a monotone
  qualitative exposure class (Low/Moderate/High/Critical/Unknown), a
  saturating breadth indicator (informational only), explicit unknowns, and
  coverage. JSON (`jankhunt.map.v1`), Markdown, a terminal "blast radius
  explorer" view, and a self-contained offline HTML explorer (CSP
  `default-src 'none'`, evidence inspector, filters, C/I/A highlighting).
- `map --base REF`: graph delta built from committed git objects only
  (added/removed nodes and edges, permission escalations, newly reachable
  sensitive assets, trust-boundary changes, coverage regression).
- `map --inventory PATH`: operator inventory for classifications and grants;
  `provider-verified` only when the file is outside the scanned repository.
- `map/passport --redact`: shareable pseudonymized output.
- `passport`: software passport (`jankhunt.passport.v1`) linking Jank Score,
  exposure, ownership (CODEOWNERS/declared), provenance (SBOM/attestations,
  exporter-reported), data sources, operations evidence, unknowns, and
  remediation steps, with an explainable decision (pass / review /
  insufficient-evidence / block) from seven named rules, hard floors,
  tighten-only repository policy, operator `--policy`, and opt-in
  `--fail-on` enforcement. Lifecycle stops at `assessed`; acceptance is
  never inferred.
- `selftest [--full] [--json]`: independent self-assurance (oracle-checked
  tests, metamorphic and monotonicity properties, seeded fuzzing, golden
  terminal snapshots, cross-version compatibility, a hand-maintained
  self-map ground truth, seven mutants with controls, a privacy scan, and an
  offline Python 3.9/3.12/3.13 container matrix when images are cached).
- `tests/`: stdlib unittest suite, independent brute-force reachability
  oracle, synthetic `demo-app` fixture, golden snapshots, executable-docs test.
- `references/connectivity.md`, `references/passport.md`,
  `templates/map.schema.json`, `templates/passport.schema.json`.
- `.jankhunt42.json` `passport` section: owners, asset classifications,
  operations declarations, tighten-only policy.

### Changed

- `SKILL.md` is now a routing document organized by the three questions
  (257 lines, down from 405); detail moved to references. Debugging doctrine
  and the deep-hunt permission gate are preserved.
- `README.md` rewritten around the three questions; its sample output is
  generated from the synthetic fixture and checked by the test suite.
- The product name is written `jankhunt42` everywhere, including the
  `SKILL.md` `name` field and human-readable Markdown/HTML titles
  (`# jankhunt42 scan`). Machine formats were already lowercase.
- `--help` leads with the three questions.

### Security

- Repository-sourced strings in terminal and Markdown output (scan, review,
  map, passport) have control, escape, and bidi characters replaced with
  U+FFFD, so a hostile repository cannot rewrite the reviewer's terminal.

### Compatibility

- `scan`, `score`, `review`, `supply-chain`, `hunt`, `merge`, `triage`,
  `doctor`, `report`, and `rules` keep their options, exit codes, JSON, and
  SARIF. Verified by running 1.1.0 and 2.0.0 side by side on the demo fixture.
  Jank Score 2.0 arithmetic is unchanged; `scan` never computes a passport.

## [1.1.0] — 2026-10-23

First 1.x release. No functional changes from 0.4.0: the CLI, rules,
config format, and output schemas are identical. The jump to 1.x is so the
repo version and the skills-hub.ai listing version stay the same. That
registry numbered its first upload (0.2.0-era content) 1.0.0 and only
accepts newer versions above it, so 1.0.0 is taken there and this release
is 1.1.0.

### Changed

- Version bumped to 1.1.0 in `SKILL.md`, `scripts/jh_core.py`, and README.

## [0.4.0] — 2026-10-23

Acts on the three highest-leverage gaps identified by an industry/competitor
review against Semgrep, SonarQube, Snyk Code, CodeQL, Checkmarx, and the
AI-code-review wave (Prbl, Copilot Autofix, Endor Labs): false-positive
noise is the market's actual bottleneck, every competing scanner has a
config file and jankhunt42 did not, and diff-only review misses the same
defect repeated across files. Also fixes a flaky selftest CI failure and
adds multi-tool platform metadata.

### Changed

- **CLI renamed `jankhunt` → `jankhunt42`** (`scripts/jankhunt42`), to stop
  colliding with "jank hunting," the established browser/mobile
  performance-profiling term (Chrome DevTools, Perfetto, Flutter, Android).
  The name now matches the project everywhere: `prog`, `--version`, JSON
  `tool`, SARIF driver name, error prefixes, repro commands in receipts,
  config files (`.jankhunt42.toml`/`.json`), and the calibration ledger
  directory (`.jankhunt42/`). Update scripts, aliases, and symlinks that
  invoke `scripts/jankhunt`.
- **Inline pragma is now `# jankhunt42: ignore …`.** The old
  `# jankhunt: ignore …` / `ignore-file` prefix is still honored, so
  existing suppressions keep working.
- **SARIF consumers:** the driver name changed from `jankhunt` to
  `jankhunt42`, so GitHub code scanning (and similar) will treat this as a
  new tool. Alerts filed under the old name will not auto-close; dismiss or
  close them once after upgrading. Review baselines are unaffected (they
  match on rule/path/evidence fingerprints, not tool name).

### Added

- **Repo config file** (`jh_config.py`): `.jankhunt42.toml` (Python 3.11+,
  `tomllib`) or `.jankhunt42.json` (always), discovered upward from the scan
  root the way `.git` is. Disables a rule, overrides its severity globally
  or per path glob, or ignores a subtree. Applies to `scan`, `score`, and
  `hunt` via `--config PATH` / `--no-config`; not yet wired into `review`.
- **Opt-in false-positive calibration** (`jh_calibrate.py`, `--calibrate`):
  records each rule's fired/suppressed counts into `.jankhunt42/calibration.json`
  and, once a rule has enough history, downgrades its severity (confidence
  → `low`, tagged `calibrated`) based on its measured suppression rate in
  *this* repo — counting, not inference. The only flag besides `--cve` that
  writes anything.
- **Cross-file duplicate detection** (`jh_dedup.py`): clusters findings that
  share a rule and near-identical evidence (whitespace/numeric/string
  literals normalized) across two or more files, surfaced under
  `cross_file_duplicates` in every `scan`/`score`/`hunt` JSON/MD/TTY output
  with no flag needed. The existing `duplicate_blocks` check was file-local
  by construction; this catches the same defect pasted into several files
  instead.
- `_FindingAcceptor` now tracks per-rule `fired`/`suppressed` counts
  independent of `--min-severity`/`--category`/`--rule` display filters
  (`ScanResult.fired_by_rule`, `.suppressed_by_rule`), feeding calibration.

### Fixed

- **Flaky CI: `jankhunt42` could exit 120 under a closed pipe.** Any command
  piped into something that reads only part of the output and exits early
  (`| head`, `| grep -q`, as the self-test's own `review --brief` check
  does) could intermittently fail. The write that raised `BrokenPipeError`
  was already caught, but CPython separately tries to flush the *buffered,
  not-yet-written* remainder of stdout at interpreter shutdown; that flush
  hits the same closed pipe outside any `try`/`except` we control and makes
  CPython set exit status 120 itself, overriding the 0 `main()` returned.
  Fixed by explicitly flushing stdout right after `main()` returns (still
  catchable there) and sinking further writes to `/dev/null` on
  `BrokenPipeError` before the implicit shutdown flush runs.
- **CI matrix:** `ubuntu-latest` dropped Python 3.9 from its preinstalled/
  downloadable set (migration to Ubuntu 26.04). Pinned the 3.9 job to
  `ubuntu-22.04` so the "Python 3.9+" compatibility claim stays tested
  instead of silently failing `setup-python`.
- Added `.claude/`, `.opencode/`, `.cursor/`, `.codex/` to `.gitignore`.
  These are where a coding agent's own local session state lives when run
  inside this repo (this repo is also a target *install* location for
  other projects via those same directory names — see the README install
  table — but this repo's own working tree should never track an agent's
  session data in it).

## [0.3.0] — 2026-10-23

Positioning and distribution release. No scanner or scoring behavior
changed; this release makes explicit what the rule catalog already covered.

### Added

- **Cross-tool compatibility.** `SKILL.md` now declares `platforms`
  (`CLAUDE_CODE`, `CURSOR`, `CODEX_CLI`) and documents the exact install
  directory for Claude Code, Cursor, Codex CLI, and OpenCode. The skill was
  already a plain `SKILL.md` + stdlib-Python CLI with no tool-specific code;
  this makes that explicit instead of reading as OpenCode-only.
- **Release provenance** (`.github/workflows/provenance.yml`): tagged
  releases are built into a source tarball and signed with a GitHub Artifact
  Attestation (keyless Sigstore), verifiable with `gh attestation verify`.
  This is independent of, and does not change, any third-party marketplace's
  own verification badge for this skill.
- **Citizen-developer and AI-assisted jank, named explicitly.** `SKILL.md`
  and the README now call out that the `security`, `reliability`,
  `maintainability`, and `tests` rule categories catch the failure pattern
  typical of pasted-in copilot suggestions and citizen-developer/low-code
  workflows — hardcoded secrets, untested happy-path logic, swallowed
  errors, duplicated scaffolding — as a side effect of catching any other
  kind of jank. No new rules were added; this documents existing coverage
  under a name buyers are searching for.

## [0.2.0] — 2026-10-23

Review-layer release. jankhunt42 now reviews a diff deterministically, emits
evidence receipts, measures coverage, compares against a baseline, and reads
supply-chain evidence without pretending to verify signatures.

### Added

- **`review` command** for working-tree, staged, commit, base-ref, and
  checked-out GitHub PR diffs. It scans the exact tree/index/commit that the
  diff describes and reports only findings on added lines as new; findings in
  changed-hunk context are labeled `contextual`, and unchanged-line findings
  are counted as suppressed rather than silently mixed into the review.
- **Review receipts** (`receipt_version` 1.0) with stable rule/location/evidence
  fields, `supported`/`unverified` verification status, counterevidence, a
  reproducible scan command, a scan ID, a rulepack hash, and a per-receipt
  SHA-256 hash. Receipts never claim runtime `confirmed` without runtime
  evidence.
- **Baseline deltas** via `review --baseline PATH` and `--save-baseline PATH`.
  Baselines accept prior review JSON, scan JSON, or a findings list; the review
  reports new, persisting, and resolved findings plus score delta. `--fail-on`
  gates new findings only and excludes persisting findings by default.
- **Coverage and scope reporting**: changed/reviewed/suppressed files, deleted
  and untracked files, changed lines, reviewed LOC, languages, test files,
  skipped-file reasons, and explicit unknowns. `--brief` emits a Markdown
  reviewer pack with the evidence contract for the host agent or an external
  reviewer.
- **`supply-chain` command** and automatic review evidence discovery for SPDX
  2.x JSON/tag-value, SPDX 3 JSON-LD, CycloneDX JSON/XML, GitHub artifact
  attestations, Sigstore/DSSE bundles, direct in-toto statements, JSONL
  `gh attestation download` output, and JFrog AppTrust / `jf evd verify`
  evidence exports.
- **Honest evidence labels**: `provider-verified` only when the exporter
  records a successful verification result (for example JFrog); GitHub/Sigstore
  signature material is reported as `unverified` with a `gh attestation verify`
  or `cosign` hint. Unsigned statements are labeled `unsigned`. jankhunt42
  does not perform cryptography itself.
- Supply-chain requirements and gates: `--require-sbom`,
  `--require-attestation`, and `--require-verified-attestation` on both
  `review` and `supply-chain`.
- New reference docs: `references/review.md` for the review protocol and
  receipt contract, and `references/supply-chain.md` for evidence formats,
  verification boundaries, and rollup behavior.
- Regression fixtures for working/staged/commit/base review, changed-line and
  contextual filtering, receipts, baseline new/persisting/resolved, SPDX JSON
  and tag-value, CycloneDX, GitHub DSSE/in-toto, JFrog evidence, explicit
  evidence-path forcing, malformed evidence, verification labels, requirement
  gates, and SARIF receipt fingerprints.

### Changed

- Version is now `0.2.0`. `review` and `supply-chain` are first-class commands in
  the CLI and the OpenCode skill workflow.
- Review output supports TTY, Markdown, JSON, SARIF, and `--brief`. Review JSON
  carries `review.scope`, `review.score`, `review.findings`,
  `review.contextual`, `review.baseline`, `review.supply_chain`,
  `review.unknowns`, and `review.gate`.
- Supply-chain evidence is context, not a vulnerability count. Missing evidence
  is a warning unless a requirement flag asks for a gate.

### Notes

- Supply-chain inspection is offline and read-only. It parses files on disk and
  never contacts a registry, transparency log, JFrog instance, or GitHub.
- `provider-verified` is the exporter's claim, not a fresh jankhunt42
  cryptographic verification. Use `gh`, `cosign`, or `jf` when an independent
  verification result is required.
- The review command is a deterministic pre-pass, not a replacement for the
  project compiler, tests, native linters, or human judgment. See
  `references/review.md` for the boundary between `supported` and `confirmed`.

## [0.1.0] — 2026-10-23

Initial release.

### Added

- OpenCode skill with an evidence-driven debugging doctrine, universal
  suspects, escalation rules, and a definition of done.
- Stdlib-only `jankhunt` CLI with `scan`, `score`, `triage`, `doctor`,
  `report`, `hunt`, `merge`, and `rules` commands.
- 79 static rules across security, reliability, maintainability, tests,
  Docker/Compose, Kubernetes, GitHub Actions, GitLab CI, supply chain, and
  documentation.
- Multi-line/structural checks: empty handlers, `return` in `finally`,
  blocking calls in async functions, missing HTTP/subprocess timeouts, long
  functions, deep nesting, duplicate blocks, Docker root stages, plaintext
  Kubernetes Secrets, `pull_request_target` checkout, CI expression injection,
  assertion-free tests, and broken Markdown links.
- TTY-first renderer with banner, dimension scorecard, severity chips, bars,
  and ranked finding cards. Cards use a severity-colored rail, bold
  index/rule/location, and labeled `evidence` / `why` / `fix` lines with
  rail-aligned wrapping. Clean Markdown/JSON/SARIF fallbacks remain.
- **Self-contained HTML report** via `scan --html`: embedded CSS/JS, score
  ring, dimension cards, hot spots, top rules, severity filters, search, and
  escaped repository data. No external fonts, scripts, styles, or images;
  portable enough to attach to a ticket.
- **Jank Score 2.0** (`scripts/jh_score.py`): severity × confidence ×
  exposure, per-rule saturation, density per KLOC, severity floors, separate
  security/reliability/maintainability/test-confidence dimensions, A-E grades,
  a weakest-dimension anchor, an advisory policy, and JSON arithmetic.
- **New-code scoring** via `--since REF` on `scan`, `score`, `report`, and
  `hunt`, using changed-line discovery from `git diff`.
- **Deep hunt** (`scripts/jh_hunt.py`): opt-in adversarial panel with nine role
  cards, a 24-scenario deck, a lead board, a round plan, self-contained agent
  prompts, a cross-examination template, guardrails, and a consensus merger
  with `confirmed`/`supported`/`contested`/`unverified`/`rejected` statuses.
- `hunt` command for machine-readable plans and prompt packs; `merge` command
  for deduplicating independent panel JSON, preserving conflicts and dissent,
  and gating only on confirmed findings. The merger enforces the evidence rule:
  a declared `confirmed` claim without a real repro command/test or runtime
  evidence is downgraded to `supported` and flagged with a gate note.
- Log triage for plain text, JSONL, gzip, and stdin: severity and timestamp
  extraction, stack-trace attachment, volatile-value normalization, and
  fingerprint clustering.
- Project/system doctor: git state, manifests, language mix, toolchains,
  limits, disk/memory, listening ports, failed units, and kernel warnings.
- Opt-in OSV.dev CVE lookup (`scan --cve`) with manifest parsing, batch
  queries, full-advisory fetching, CVE aliases, severity mapping, and fixed
  versions.
- Inline and file-level suppressions (`jankhunt: ignore`, `ignore-file`).
- Markdown investigation report generator with scorecard, environment,
  findings, log triage, a worksheet, and next moves.
- Reference docs for the method, playbooks, toolbox, scoring, and deep hunt;
  report, hunt-report, and panel-finding templates.
- Offline self-test fixture covering rules, redaction, JSON/SARIF, HTML
  parsing and escaping, score, new-code scoring, triage, hunt/merge evidence
  gating, report, TTY rendering, and packaging.
- Publishing checklist.

### Notes

- CVE lookup sends only package name, version, and ecosystem to OSV.dev.
  Without `--cve`, the scanner is fully offline.
- The Jank Score 2.0 is a prioritization device, not a compliance certificate.
  Gate CI on `--fail-on` (or `merge --fail-on` for confirmed panel findings)
  and on native test/tool results.
- Deep hunt is opt-in and read-only by default. Permission to spawn agents does
  not authorize edits, production access, exploits, or load tests.
- `confirmed` requires a repro or direct runtime evidence. Votes never upgrade
  a finding's status.
