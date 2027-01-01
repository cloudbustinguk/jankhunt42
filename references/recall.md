# Recall: what a scan misses

[Precision](precision.md) asks how often a finding is worth a look. This page asks the other question: of the
flaws a rule claims to find, how many does a scan report? A scanner can be precise and still miss most of what it
names. This page measures that for eight security rules, and it is not a guarantee about your repository.

## Method

For each of eight rules and each language the rule reads, five files were written with the flaw, the five most
common ways real code writes it, as far as the writers could judge, and two with the safe form most developers
would write instead. The files were written by frontier AI models from their own knowledge of each language and
its usual libraries, without access to jankhunt42's rules or code, and without running any scanner. Each is a
complete, plausible file of 5 to 40 lines, under an application path, with no comment pointing at the flaw.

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
in the file. A safe file counts as reported on the same terms. The cases are in `tests/recall/`, one file per
language; `tests/test_recall.py` reads each case as text, never runs it, and fails when a change stops reporting a
flawed file, starts reporting a safe one, or changes the table below without saying so.

## Results

Flawed files reported, of those written, per rule and language. "(1 safe)" means one of the two safe files was
reported too. A dash: the rule has no such form in that language, or does not read it.

<!-- recall table: written by tests/test_recall.py --write -->
| rule | Python | JS | TS | Java | Kotlin | C# | Go | PHP | Ruby | Rust | Swift | Dart | C | C++ | all |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `JH101` | 4/5 | 5/5 | 5/5 | 5/5 | 5/5 | 4/5 | 4/5 | 3/5 | 5/5 | 4/5 | 5/5 | 4/5 | 4/5 | 4/5 | 61/70 |
| `JH102` | 5/5 | 4/5 | 3/5 | – | – | – | – | 3/4 | 2/5 | – | – | – | – | – | 17/24 |
| `JH103` | 5/5 | 2/5 | 3/5 | 4/5 (2 safe) | 5/5 (2 safe) | 3/5 | 0/5 | 0/5 | 1/5 | 0/5 | 0/5 | 0/5 | 0/5 | 0/5 | 23/70 |
| `JH104` | 5/5 | 5/5 | 2/5 (1 safe) | 2/5 | 1/5 | 3/5 | 1/5 | 0/5 | 2/5 | 0/5 | 1/5 | 2/5 | 0/5 | 2/5 | 26/70 |
| `JH105` | 5/5 | 4/5 | 4/5 | 0/5 | 0/5 | 4/5 | 4/5 | 0/5 | 0/5 | 5/5 | 0/5 | 0/5 | 0/5 | 0/5 | 26/70 |
| `JH106` | 4/5 | 2/4 | 1/4 | 3/5 | 2/5 | 2/5 | – | 4/5 (1 safe) | 2/5 | – | – | – | – | – | 20/38 |
| `JH107` | 3/5 | 5/5 | 3/5 | 2/5 | 2/5 | 5/5 | 0/5 | 0/5 | 0/5 | 4/5 | 0/5 | 0/5 | 0/5 | 0/5 | 24/70 |
| `JH115` | 2/5 | 3/5 | 3/5 | 0/5 | 0/5 | 2/5 | 0/5 | 0/4 | 0/5 | 3/5 | 0/5 | 0/5 | 0/3 | 0/5 | 13/67 |
| all | 33/40 | 30/39 | 24/39 | 16/35 | 15/35 | 23/35 | 9/30 | 10/38 | 12/40 | 16/30 | 6/30 | 6/30 | 4/28 | 6/30 | 210/479 |

Flawed files reported: 210 of 479. Safe files reported anyway: 6 of 194.
<!-- end of recall table -->

## What it shows

- **Whole families are not read in some languages.** `JH103` reports no flawed file in PHP (`shell_exec`,
  `system`, backticks), Go (`exec.Command("sh", "-c", ...)`), C and C++ (`system`, `popen`), Rust, Swift or Dart,
  and one in Ruby. `JH105` reports none in Java and Kotlin (a trust manager that trusts everything, a host name
  check that returns true), PHP, C and C++ (curl's `CURLOPT_SSL_VERIFYPEER` set to 0), Ruby (`VERIFY_NONE`), Swift
  or Dart. `JH107` reports none in PHP, Ruby, Go, C, C++, Swift or Dart. `JH115` reports none in Java, Kotlin, Go,
  PHP, Ruby, Swift, Dart, C or C++.
- **SQL is reported only in its most common shapes.** `JH104` misses PHP's `.` concatenation and `"... $id"`,
  Kotlin's and Dart's `"$id"`, Swift's `"\(id)"`, Go's `fmt.Sprintf`, and, in several languages, SQL built in one
  statement and run in a later one.
- **Secrets are reported most often.** `JH101` misses a password passed straight into a connect call, PHP's
  `define('DB_PASSWORD', ...)`, a signing secret written as a byte string, and a database URL whose scheme names a
  driver (`postgresql+psycopg2://`).
- **Some safe code is reported.** In Java and Kotlin, a `ProcessBuilder` given a program and its arguments
  separately is reported at major when one argument is `-c` (as in `ping -c 3`), and at minor when it is given one
  list built elsewhere, by design, since the list hides what runs. Prisma's `$queryRaw` template, which binds its
  values, is reported as SQL built from values. PHP's `unserialize` with `allowed_classes` set to false is
  reported; PHP's own manual advises against giving it untrusted data whatever the option says, so that one is
  arguable.

## Limits

- **Written, not collected.** The files are realistic but synthetic, written to a brief by AI models. How often
  each shape occurs in real code is not measured here, so the share reported says nothing about the share of real
  flaws a scan finds. A rule that misses a rare shape and one that misses the commonest count the same.
- **Five shapes per rule and language.** Each cell is out of five (fewer where a language has fewer common
  forms). A cell's number moves by 20 points with one file.
- **Reported is not right.** A flawed file counts as reported whatever line the finding is on. Precision is
  measured apart.
- **Hosts.** The `JH101` files use hosts under `corp.internal`: up to 4.24.1 a URL on a documentation domain such
  as `example.com` was taken as an example and not reported. Since 4.24.2 the host excuses nothing.
- **Library versions.** A few flawed files are only flawed in older versions of their library (SnakeYAML before
  2.0, Psych before 4, PyJWT 1, js-yaml 3, bson before 5).
- **Two TypeScript files** were moved out of a `build` folder, which a scan leaves out as build output.
- **The writers' judgement.** No human checked every file. HMAC with SHA-1 and an MD5 token count as weak
  cryptography here; some reviewers would disagree.
