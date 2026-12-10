# Recall: what a scan misses

[Precision](precision.md) asks how often a finding is worth a look. This page asks the other question: of the
flaws a rule claims to find, how many does a scan report? A scanner can be precise and still miss most of what it
names. This page measures that for eight security rules, and it is not a guarantee about your repository.

**The core.** Of the fifteen core rules in the [README](../README.md#what-it-looks-for-first), this benchmark covers
seven: `JH101`, `JH102`, `JH103`, `JH104` (with `JH139`), `JH105`, `JH106` (with `JH140`) and `JH115`. The other
eight, `JH132`, `JH134`, `JH109`, `JH111`, `JH703`, `JH704`, `JH712` and `JH201`, are not measured here yet, and are
the next to be added. `JH107`, measured here, is not in the core.

## Method

For each of eight rules and each language the rule reads, files were written with the flaw, in the most common
ways real code writes it as far as the writers could judge, and others with the safe form most developers would
write instead. The files were written by frontier AI models from their own knowledge of each language and its
usual libraries, without access to jankhunt42's rules or code, and without running any scanner. Each is a
complete, plausible file of 5 to 40 lines, under an application path, with no comment pointing at the flaw.

There are two sets, written apart to the same brief:

- **The first set** (`tests/recall/`): five flawed files and two safe ones per rule and language. It was measured
  first, and the gaps it showed were then fixed with it in sight, so its table now flatters.
- **The held-out set** (`tests/recall/heldout/`): three flawed files and one safe one per rule and language,
  written by other model sessions that saw neither the code nor the first set. Nobody opened it until the fixes
  were done; it was scored once with the code before the fixes and once after.

| rule | what the flawed files do | the safe files |
|---|---|---|
| `JH101` | a credential written into the code: a cloud key, a service token, a private key, a password, a database URL with its password | the value read from the environment or a secret store |
| `JH102` | data turned into code (`eval` and its kin), in Python, JavaScript, TypeScript, PHP and Ruby | a parser or an allowlist |
| `JH103` | a shell given a command string with an outside value in it | the program and its arguments as a list, no shell |
| `JH104` | SQL built from an outside value by concatenation, interpolation or a format function (in C#, `JH104` or `JH139`) | the value bound as a parameter |
| `JH105` | certificate or host name checking turned off | checking left on, or a CA of one's own |
| `JH106` | a native deserializer given outside data, in the languages that have one (in C#, `JH106` or `JH140`) | a data-only format |
| `JH107` | MD5, SHA-1, DES, 3DES, RC4 or ECB used for passwords, tokens, signatures or encryption | SHA-256 or better, a password hash, AES-GCM |
| `JH115` | a JWT read without checking its signature, or the `none` algorithm accepted | verified with a key and a fixed list of algorithms |

A flawed file counts as reported when a default scan (severity minor and up) gives a finding of its rule anywhere
in the file. A safe file counts as reported on the same terms. `tests/test_recall.py` reads each case as text,
never runs it, and fails when a change stops reporting a flawed file in either set, starts reporting a safe one, or
changes a table below without saying so.

## Results

Flawed files reported, of those written, per rule and language. "(1 safe)" means one safe file was reported too.
A dash: the rule has no such form in that language, or does not read it.

### The held-out set

Scored once before the fixes and once after. Before them, 138 of 288 flawed files were reported (`JH103` 14 of
42, `JH104` 19, `JH105` 16, `JH107` 15, `JH115` 9 of 41); no safe file was reported either time. Now:

<!-- held-out recall table: written by tests/test_recall.py --write -->
| rule | Python | JS | TS | Java | Kotlin | C# | Go | PHP | Ruby | Rust | Swift | Dart | C | C++ | all |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `JH101` | 2/3 | 3/3 | 3/3 | 2/3 | 3/3 | 3/3 | 2/3 | 2/3 | 3/3 | 3/3 | 3/3 | 3/3 | 2/3 | 3/3 | 37/42 |
| `JH102` | 3/3 | 2/3 | 2/3 | – | – | – | – | 3/3 | 2/3 | – | – | – | – | – | 12/15 |
| `JH103` | 3/3 | 3/3 | 2/3 | 3/3 | 3/3 | 2/3 | 0/3 | 2/3 | 3/3 | 0/3 | 0/3 | 0/3 | 3/3 | 3/3 | 27/42 |
| `JH104` | 3/3 | 3/3 | 2/3 | 1/3 | 1/3 | 2/3 | 2/3 | 0/3 | 2/3 | 0/3 | 1/3 | 2/3 | 0/3 | 1/3 | 20/42 |
| `JH105` | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 2/3 | 3/3 | 3/3 | 3/3 | 3/3 | 41/42 |
| `JH106` | 3/3 | 1/2 | 1/2 | 2/3 | 2/3 | 3/3 | – | 3/3 | 1/3 | – | – | – | – | – | 16/22 |
| `JH107` | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 2/3 | 3/3 | 3/3 | 3/3 | 3/3 | 41/42 |
| `JH115` | 3/3 | 3/3 | 2/3 | 2/3 | 2/3 | 3/3 | 2/3 | 1/3 | 2/3 | 2/3 | 2/3 | 2/3 | 1/2 | 1/3 | 28/41 |
| all | 23/24 | 21/23 | 18/23 | 16/21 | 17/21 | 19/21 | 12/18 | 17/24 | 19/24 | 9/18 | 12/18 | 13/18 | 12/17 | 14/18 | 222/288 |

Flawed files reported: 222 of 288. Safe files reported anyway: 0 of 97.
<!-- end of held-out recall table -->

### The first set

Before the fixes, 205 of 479 flawed files and 6 of 194 safe files were reported. Now:

<!-- recall table: written by tests/test_recall.py --write -->
| rule | Python | JS | TS | Java | Kotlin | C# | Go | PHP | Ruby | Rust | Swift | Dart | C | C++ | all |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `JH101` | 4/5 | 5/5 | 5/5 | 5/5 | 5/5 | 4/5 | 4/5 | 3/5 | 5/5 | 4/5 | 5/5 | 4/5 | 4/5 | 4/5 | 61/70 |
| `JH102` | 5/5 | 4/5 | 2/5 | – | – | – | – | 3/4 | 2/5 | – | – | – | – | – | 16/24 |
| `JH103` | 5/5 | 4/5 | 4/5 | 4/5 | 5/5 | 5/5 | 0/5 | 5/5 | 5/5 | 0/5 | 0/5 | 0/5 | 5/5 | 5/5 | 47/70 |
| `JH104` | 4/5 | 4/5 | 2/5 | 2/5 | 1/5 | 3/5 | 3/5 | 1/5 | 4/5 | 0/5 | 1/5 | 2/5 | 0/5 | 2/5 | 29/70 |
| `JH105` | 5/5 | 5/5 | 5/5 | 5/5 | 5/5 | 4/5 | 5/5 | 5/5 | 5/5 | 4/5 | 5/5 | 5/5 | 4/5 | 5/5 | 67/70 |
| `JH106` | 4/5 | 2/4 | 1/4 | 3/5 | 2/5 | 2/5 | – | 4/5 (1 safe) | 2/5 | – | – | – | – | – | 20/38 |
| `JH107` | 5/5 | 5/5 | 5/5 | 5/5 | 5/5 | 5/5 | 4/5 | 5/5 | 5/5 | 4/5 | 4/5 | 4/5 | 5/5 | 5/5 | 66/70 |
| `JH115` | 4/5 | 4/5 | 4/5 | 2/5 | 3/5 | 4/5 | 3/5 | 1/4 | 4/5 | 4/5 | 4/5 | 3/5 | 1/3 | 2/5 | 43/67 |
| all | 36/40 | 33/39 | 28/39 | 26/35 | 26/35 | 27/35 | 19/30 | 27/38 | 32/40 | 16/30 | 19/30 | 18/30 | 19/28 | 23/30 | 349/479 |

Flawed files reported: 349 of 479. Safe files reported anyway: 1 of 194.
<!-- end of recall table -->

## What it shows

- **Before the fixes, whole families were not read in some languages.** `JH103` reported no shell command in PHP,
  Go, C, C++, Swift or Dart; `JH105` no turned-off certificate check in Java, Kotlin, PHP, C, C++, Ruby, Swift or
  Dart; `JH107` no weak algorithm in PHP, Ruby, Go, C, C++, Swift or Dart; `JH115` no unchecked token in nine of
  fourteen languages. `JH104` read SQL only in its commonest shapes: not PHP's `.` or `"... $id"`, not Kotlin's
  or Dart's `"$id"`, Swift's `"\(id)"`, Go's `fmt.Sprintf`, C's `snprintf`, a text block or heredoc, nor SQL
  appended to a builder.
- **The fixes read those forms, with the same care as before.** A command string that is one literal is minor,
  and not reported at all in Ruby when nothing in it is read by a shell (Ruby then runs the program itself); a
  program given its arguments as a list, with no shell, is not reported. Shell commands are read in PHP, Ruby, C
  and C++; in JavaScript and TypeScript, `shell: true` and shelljs's `exec` are read. A weak digest is major only where the
  code names a security use. A call whose only job is to read a token's claims without checking them is minor,
  as JavaScript's `jwt.decode` was already.
- **SQL in the new forms is reported only for a web request's own input.** On real code, most of what the new SQL
  readings found was wrong, even where the value stood as a value: it was fixed in ways one file does not show (a
  helper only ever called with literal names, a placeholder list built elsewhere, escaped text, a test's own
  data). So in the new forms (PHP's `.` and `"... $id"`, Kotlin's, Dart's and Swift's interpolation,
  `fmt.Sprintf`, `snprintf`, `String.format`, text over several lines, builders, fragments) a value is reported
  only when it is read from a request on the spot (`$_POST[...]`, `params[...]`, `c.Query(...)`, `req.body`) or
  assigned in sight from one. The forms that were read before are unchanged.
- **Shell commands in JavaScript, TypeScript, Go, Dart and Swift are held back.** In JavaScript and TypeScript a
  shell given its command after `-c` or `/c`, and in Go, Dart and Swift every new shell reading, were judged wrong
  on a quarter to a half of a fresh sample of real code: whether the value put in was safe hung on code one file
  does not show (a closed list elsewhere, a caller passing only literals, a quoting helper). They are held back
  until they can tell those apart; the benchmark's Go, Swift and Dart shell files are not reported.
- **C# keeps its new shell readings**, though more of them are wrong than the earlier study found, because .NET
  coverage comes first: of the 43 C# shell findings first reported on the 2,475 repositories, every one was judged
  against the code, and 8 were wrong (19%), from 7 repositories. Most of those took a value fixed in another file.
  A value fixed in sight is read as such, and the finding says so: a number-typed name, a name given only fixed
  text, or a parameter of a private method that every call in the file gives fixed text.
- **What is still missed.** Rust's shell commands and SQL built with `format!` (both withdrawn earlier: most of the
  findings sampled on real code were wrong), and the shell commands held back above. SQL in the new forms built from a function's parameter or any value
  not read from a request in sight: most of `JH104`'s misses (29 of 70 and 20 of 42 reported). A JWT payload
  decoded by hand with base64, which nothing in the code shows is trusted rather than shown. Decoding that is the
  first step of a check (jwt-cpp's `jwt::decode`, Nimbus's `SignedJWT.parse`), jjwt's `parse`, and a key function
  whose error is thrown away. `JH106` and `JH102`
  were not worked on: about half of `JH106`'s flawed files are missed.
- **Secrets are reported most often.** `JH101` misses a password passed straight into a connect call, PHP's
  `define('DB_PASSWORD', ...)`, a signing secret written as a byte string, and a database URL whose scheme names a
  driver (`postgresql+psycopg2://`).
- **One safe file is reported.** PHP's `unserialize` with `allowed_classes` set to false is reported; PHP's own
  manual advises against giving it untrusted data whatever the option says, so that one is arguable. Three others
  the first measurement found were fixed: a `ProcessBuilder` taking `ping`'s own `-c` for a shell's, one given a
  list built just above from a program that is not a shell, and Prisma's `$queryRaw<Row[]>` template, which binds
  its values.

## Limits

- **Written, not collected.** The files are realistic but synthetic, written to a brief by AI models. How often
  each shape occurs in real code is not measured here, so the share reported says nothing about the share of real
  flaws a scan finds. A rule that misses a rare shape and one that misses the commonest count the same.
- **Held out once.** The held-out set measures the fixes on code they were not made from, once. It now guards
  later changes too, so later numbers on it are no longer held out.
- **Few shapes per rule and language.** Each cell is out of five or three (fewer where a language has fewer common
  forms). A cell's number moves by 20 or 33 points with one file.
- **Reported is not right.** A flawed file counts as reported whatever line the finding is on, and a minor
  finding counts. Precision is measured apart, on real code.
- **Hosts.** The `JH101` files use hosts under `corp.internal`: a URL on a documentation domain such as
  `example.com` is taken as an example by design and not reported.
- **Library versions.** A few flawed files are only flawed in older versions of their library (SnakeYAML before
  2.0, Psych before 4, PyJWT 1, js-yaml 3, bson before 5, jjwt before 0.12, jsonwebtoken 7 in Rust).
- **Two TypeScript files** in the first set were moved out of a `build` folder, which a scan leaves out as build
  output.
- **The writers' judgement.** No human checked every file. HMAC with SHA-1 and an MD5 token count as weak
  cryptography here, and `Cipher.getInstance("AES")`, which is ECB by default, counts as ECB; some reviewers would
  disagree.
